// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service;

import com.certmanagement.entity.CredentialReferenceEntity;
import com.certmanagement.entity.DomainCredentialConfigEntity;
import com.certmanagement.entity.Organization;
import com.certmanagement.enums.IssuanceKeyType;
import com.certmanagement.exception.KeyTypeConflictException;
import com.certmanagement.repository.CertDeploymentConfigRepository;
import com.certmanagement.repository.CertificateRepository;
import com.certmanagement.repository.CertificateRepository.CertificateKeyRow;
import com.certmanagement.repository.CredentialReferenceRepository;
import com.certmanagement.repository.DomainCredentialConfigRepository;
import com.certmanagement.repository.OrganizationRepository;
import com.certmanagement.service.deployment.config.DeploymentConfigEnvelope;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The key type an organization's issuance and renewal commands carry: one that every deployment target of the
 * certificate accepts. Not cached: a change applies to the next order.
 *
 * <p>Each target accepts a set of key types (see {@link #accepted}); a target not listed there accepts all of them.
 * The resolver intersects the sets of the certificate's targets and takes, in order, the organization's choice, the
 * strongest key of the same family (RSA 3072, 4096, 2048; ECDSA P-256, P-384, P-521) and then of the other family.
 * When the intersection is empty it throws {@link KeyTypeConflictException} naming the targets that constrain it.
 *
 * <ul>
 *   <li>An ACM-backed target accepts only the key of the domain's issued certificate (owner decision D-679): ACM
 *       cannot reimport another key type or size, and a new ACM certificate's ARN is not one whatever uses the old ARN
 *       follows. A key that was not recorded is RSA 2048, what every certificate got before the setting. A recorded
 *       key no key type generates, or no issued certificate yet, leaves the target unconstrained.</li>
 *   <li>Azure Front Door accepts RSA keys only.</li>
 *   <li>A Google Cloud target-proxy target on a global location accepts ECDSA P-256 and RSA 2048 (global classic SSL
 *       certificates), unless its last deployment went through a Certificate Manager certificate map.</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class IssuanceKeyTypeResolver {

    /** Azure Front Door rejects elliptic curve certificates. */
    static final String RSA_ONLY_TARGET = "AZURE_AFD";
    /** Targets that import into ACM and reimport into the same ARN on renewal. */
    static final Set<String> ACM_TARGETS = Set.of("AWS_ACM", "AWS_ALB", "AWS_NLB", "AWS_CLOUDFRONT",
            "AWS_API_GW_HTTP", "AWS_API_GW_REST");
    /** Targets the agent deploys as Compute SSL certificates on a target proxy, unless the proxy has a map. */
    static final Set<String> GCP_PROXY_TARGETS = Set.of("GCP_ALB", "GCP_API_GW", "GCP_CLOUD_CDN", "GCP_PROXY_NLB");
    /** A certificate that was issued: its key is what the target holds. */
    static final List<String> ISSUED = List.of("ACTIVE", "RENEWING", "EXPIRED", "REVOKING", "REVOKED",
            "REVOCATION_FAILED");

    static final Set<IssuanceKeyType> RSA_KEYS =
            EnumSet.of(IssuanceKeyType.RSA_2048, IssuanceKeyType.RSA_3072, IssuanceKeyType.RSA_4096);
    static final Set<IssuanceKeyType> GLOBAL_GCP_KEYS =
            EnumSet.of(IssuanceKeyType.ECDSA_P256, IssuanceKeyType.RSA_2048);
    private static final List<IssuanceKeyType> RSA_PREFERENCE =
            List.of(IssuanceKeyType.RSA_3072, IssuanceKeyType.RSA_4096, IssuanceKeyType.RSA_2048);
    private static final List<IssuanceKeyType> ECDSA_PREFERENCE =
            List.of(IssuanceKeyType.ECDSA_P256, IssuanceKeyType.ECDSA_P384, IssuanceKeyType.ECDSA_P521);

    private final OrganizationRepository organizationRepository;
    private final DomainCredentialConfigRepository domainCredentialConfigRepository;
    private final CredentialReferenceRepository credentialReferenceRepository;
    private final CertificateRepository certificateRepository;
    private final CertDeploymentConfigRepository certDeploymentConfigRepository;
    private final ObjectMapper objectMapper;

    /** A deployment target that does not accept every key type, and what it accepts. */
    record Constraint(String target, Set<IssuanceKeyType> accepts, String why) {}

    /** The key type for the certificate's configured deployment targets. */
    public IssuanceKeyType resolve(Long organizationId, Long userDomainCertId) {
        return resolve(organizationId, userDomainCertId, configuredTargets(userDomainCertId));
    }

    /**
     * The key type for these deployment targets (credential xrefs), for a caller that has not stored them yet.
     *
     * @throws KeyTypeConflictException when no key type is accepted by every target
     */
    public IssuanceKeyType resolve(Long organizationId, Long userDomainCertId, List<String> deploymentTargets) {
        IssuanceKeyType chosen = organizationId == null ? IssuanceKeyType.DEFAULT
                : organizationRepository.findById(organizationId)
                        .map(Organization::getIssuanceKeyType)
                        .orElse(IssuanceKeyType.DEFAULT);
        List<Constraint> constraints = constraints(organizationId, userDomainCertId,
                targetCredentials(organizationId, deploymentTargets));
        Set<IssuanceKeyType> acceptable = EnumSet.allOf(IssuanceKeyType.class);
        constraints.forEach(c -> acceptable.retainAll(c.accepts()));
        return preference(chosen).stream()
                .filter(acceptable::contains)
                .findFirst()
                .orElseThrow(() -> conflict(constraints));
    }

    /** The organization's choice, then the same family strongest first, then the other family. */
    static List<IssuanceKeyType> preference(IssuanceKeyType chosen) {
        List<IssuanceKeyType> sameFamily = chosen.ecdsa() ? ECDSA_PREFERENCE : RSA_PREFERENCE;
        List<IssuanceKeyType> otherFamily = chosen.ecdsa() ? RSA_PREFERENCE : ECDSA_PREFERENCE;
        Set<IssuanceKeyType> order = new LinkedHashSet<>();
        order.add(chosen);
        order.addAll(sameFamily);
        order.addAll(otherFamily);
        return List.copyOf(order);
    }

    private List<Constraint> constraints(Long organizationId, Long userDomainCertId,
                                         List<CredentialReferenceEntity> targets) {
        List<Constraint> constraints = new ArrayList<>();
        IssuanceKeyType kept = null;
        boolean keptLoaded = false;
        for (CredentialReferenceEntity target : targets) {
            String provider = target.getProvider();
            if (ACM_TARGETS.contains(provider) && !keptLoaded) {
                kept = issuedKey(userDomainCertId);
                keptLoaded = true;
            }
            Constraint constraint = accepted(organizationId, userDomainCertId, target, kept);
            if (constraint != null) {
                constraints.add(constraint);
            }
        }
        return constraints;
    }

    /** The target-capability table: what a target accepts, or null when it accepts every key type. */
    private Constraint accepted(Long organizationId, Long userDomainCertId, CredentialReferenceEntity target,
                                IssuanceKeyType kept) {
        String provider = target.getProvider();
        String name = provider + " (" + target.getCredentialXref() + ")";
        if (ACM_TARGETS.contains(provider)) {
            return kept == null ? null
                    : new Constraint(name, EnumSet.of(kept), "keeps its current " + label(kept) + " key");
        }
        if (RSA_ONLY_TARGET.equals(provider)) {
            return new Constraint(name, RSA_KEYS, "accepts RSA keys only");
        }
        if (GCP_PROXY_TARGETS.contains(provider) && isGlobal(target)
                && !deploysThroughCertificateMap(organizationId, userDomainCertId, target.getCredentialXref())) {
            return new Constraint(name, GLOBAL_GCP_KEYS,
                    "is global without a certificate map and accepts ECDSA P-256 or RSA 2048 only");
        }
        return null;
    }

    private static KeyTypeConflictException conflict(List<Constraint> constraints) {
        String targets = constraints.stream()
                .map(c -> c.target() + " " + c.why())
                .collect(Collectors.joining("; "));
        boolean globalGcp = constraints.stream().anyMatch(c -> c.accepts().equals(GLOBAL_GCP_KEYS));
        return new KeyTypeConflictException("No key type is accepted by every deployment target of this certificate: "
                + targets + ". Remove one of these targets from the certificate"
                + (globalGcp ? ", or deploy to Google Cloud through a regional load balancer or a Certificate "
                        + "Manager certificate map" : "") + ".");
    }

    static String label(IssuanceKeyType keyType) {
        return switch (keyType) {
            case RSA_2048 -> "RSA 2048";
            case RSA_3072 -> "RSA 3072";
            case RSA_4096 -> "RSA 4096";
            case ECDSA_P256 -> "ECDSA P-256";
            case ECDSA_P384 -> "ECDSA P-384";
            case ECDSA_P521 -> "ECDSA P-521";
        };
    }

    /** Global when the credential's location is blank or "global", as the agent reads it. */
    private boolean isGlobal(CredentialReferenceEntity target) {
        String location = jsonText(readTree(target.getConfigJson()), "location");
        return location == null || location.isBlank() || "global".equalsIgnoreCase(location.trim());
    }

    /**
     * Whether this certificate's last deployment to the target went through the proxy's certificate map; the agent
     * records the map in the deployment result. Unknown before the first deployment, so a new certificate is held to
     * what a global SSL certificate accepts.
     */
    private boolean deploysThroughCertificateMap(Long organizationId, Long userDomainCertId, String credentialXref) {
        if (organizationId == null || userDomainCertId == null) {
            return false;
        }
        return certDeploymentConfigRepository
                .findActiveByCertAndCredentialXref(organizationId, userDomainCertId, credentialXref)
                .map(c -> DeploymentConfigEnvelope.read(objectMapper, c.getConfigJson()).result())
                .map(result -> jsonText(result, "certificateMap"))
                .filter(map -> !map.isBlank())
                .isPresent();
    }

    private JsonNode readTree(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return objectMapper.readTree(json);
        } catch (Exception e) {
            return null;
        }
    }

    private static String jsonText(JsonNode node, String field) {
        if (node == null || !node.isObject()) {
            return null;
        }
        JsonNode value = node.get(field);
        return value == null || !value.isString() ? null : value.asString();
    }

    /**
     * The key of the domain's newest issued certificate. Null when it has none yet (a new certificate), or when its
     * recorded key is one no key type can generate (RSA 1024, say); that certificate cannot be renewed in place, so
     * it gets the organization's choice and the ACM reimport reports the mismatch.
     */
    private IssuanceKeyType issuedKey(Long userDomainCertId) {
        if (userDomainCertId == null) {
            return null;
        }
        CertificateKeyRow key = certificateRepository.findFirstByUserDomainCertIdAndStatusInOrderByCreatedAtDescIdDesc(
                userDomainCertId, ISSUED).orElse(null);
        if (key == null) {
            return null;
        }
        if (key.getPublicKeyAlgorithm() == null || key.getKeySize() == null) {
            // Unrecorded: RSA 2048, what every certificate got before the setting, unless it is recorded as EC.
            return IssuanceKeyType.of(key.getPublicKeyAlgorithm(), 256) == IssuanceKeyType.ECDSA_P256
                    ? IssuanceKeyType.ECDSA_P256 : IssuanceKeyType.RSA_2048;
        }
        IssuanceKeyType kept = IssuanceKeyType.of(key.getPublicKeyAlgorithm(), key.getKeySize());
        if (kept == null) {
            log.warn("Certificate for user domain cert {} has a {} {} key that no key type generates; "
                    + "using the organization's key type", userDomainCertId, key.getPublicKeyAlgorithm(),
                    key.getKeySize());
        }
        return kept;
    }

    private List<String> configuredTargets(Long userDomainCertId) {
        if (userDomainCertId == null) {
            return List.of();
        }
        return domainCredentialConfigRepository.findByUserDomainCertId(userDomainCertId)
                .filter(c -> !Boolean.TRUE.equals(c.getIsDeleted()))
                .map(DomainCredentialConfigEntity::getDeploymentTargets)
                .orElse(List.of());
    }

    private List<CredentialReferenceEntity> targetCredentials(Long organizationId, List<String> targets) {
        if (targets == null || targets.isEmpty()) {
            return List.of();
        }
        return credentialReferenceRepository.findByCredentialXrefIn(targets).stream()
                .filter(c -> organizationId == null || organizationId.equals(c.getOrganizationId()))
                .filter(c -> c.getProvider() != null)
                .collect(Collectors.toList());
    }
}
