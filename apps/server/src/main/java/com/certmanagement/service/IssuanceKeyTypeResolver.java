// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service;

import com.certmanagement.entity.CredentialReferenceEntity;
import com.certmanagement.entity.DomainCredentialConfigEntity;
import com.certmanagement.entity.Organization;
import com.certmanagement.enums.IssuanceKeyType;
import com.certmanagement.repository.CertificateRepository;
import com.certmanagement.repository.CertificateRepository.CertificateKeyRow;
import com.certmanagement.repository.CredentialReferenceRepository;
import com.certmanagement.repository.DomainCredentialConfigRepository;
import com.certmanagement.repository.OrganizationRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The key type an organization's issuance and renewal commands carry. Not cached: a change applies to the next
 * order.
 *
 * <ul>
 *   <li>A certificate deployed to an ACM-backed target keeps the key of its issued certificate: ACM cannot
 *       reimport another key type or size, and a new ACM certificate's ARN is not one whatever uses the old ARN
 *       follows. A key that was not recorded is RSA 2048, what every certificate got before the setting. A
 *       recorded key no key type generates is not kept.</li>
 *   <li>Otherwise a certificate deployed to Azure Front Door, which rejects elliptic curve keys, gets RSA 3072.</li>
 *   <li>Otherwise the organization's choice.</li>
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
    /** A certificate that was issued: its key is what the target holds. */
    static final List<String> ISSUED = List.of("ACTIVE", "RENEWING", "EXPIRED", "REVOKING", "REVOKED",
            "REVOCATION_FAILED");

    private final OrganizationRepository organizationRepository;
    private final DomainCredentialConfigRepository domainCredentialConfigRepository;
    private final CredentialReferenceRepository credentialReferenceRepository;
    private final CertificateRepository certificateRepository;

    public IssuanceKeyType resolve(Long organizationId, Long userDomainCertId) {
        IssuanceKeyType chosen = organizationId == null ? IssuanceKeyType.DEFAULT
                : organizationRepository.findById(organizationId)
                        .map(Organization::getIssuanceKeyType)
                        .orElse(IssuanceKeyType.DEFAULT);
        Set<String> targets = targetProviders(organizationId, userDomainCertId);
        boolean rsaOnly = targets.contains(RSA_ONLY_TARGET);
        if (targets.stream().anyMatch(ACM_TARGETS::contains)) {
            IssuanceKeyType kept = issuedKey(userDomainCertId);
            if (kept != null && !(kept.ecdsa() && rsaOnly)) {
                return kept;
            }
        }
        return rsaOnly && chosen.ecdsa() ? IssuanceKeyType.RSA_3072 : chosen;
    }

    /**
     * The key of the domain's newest issued certificate. Null when it has none yet (a new certificate), or when its
     * recorded key is one no key type can generate (RSA 1024, say); that certificate cannot be renewed in place, so
     * it gets the organization's choice and the ACM reimport reports the mismatch.
     */
    private IssuanceKeyType issuedKey(Long userDomainCertId) {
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

    private Set<String> targetProviders(Long organizationId, Long userDomainCertId) {
        if (userDomainCertId == null) {
            return Set.of();
        }
        List<String> targets = domainCredentialConfigRepository.findByUserDomainCertId(userDomainCertId)
                .filter(c -> !Boolean.TRUE.equals(c.getIsDeleted()))
                .map(DomainCredentialConfigEntity::getDeploymentTargets)
                .orElse(List.of());
        if (targets == null || targets.isEmpty()) {
            return Set.of();
        }
        return credentialReferenceRepository.findByCredentialXrefIn(targets).stream()
                .filter(c -> organizationId == null || organizationId.equals(c.getOrganizationId()))
                .map(CredentialReferenceEntity::getProvider)
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());
    }
}
