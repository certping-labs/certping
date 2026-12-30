// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.entity.EndpointTlsCheckEntity;
import com.certmanagement.entity.EndpointTlsTargetEntity;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository.CbomIotRow;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Handshake;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Result;
import com.certmanagement.repository.CertificateRepository;
import com.certmanagement.repository.CertificateRepository.CbomCertificateRow;
import com.certmanagement.repository.DiscoveredCertRepository;
import com.certmanagement.repository.DiscoveredCertRepository.CbomDiscoveredRow;
import com.certmanagement.repository.EndpointTlsCheckRepository;
import com.certmanagement.repository.EndpointTlsCheckRepository.ServedEndpoint;
import com.certmanagement.repository.EndpointTlsTargetRepository;
import com.certmanagement.service.cbom.InventoryAlgorithms.Assessed;
import com.certmanagement.service.cbom.pqc.AlgorithmCatalog;
import com.certmanagement.service.cbom.pqc.AlgorithmFamily;
import com.certmanagement.service.cbom.pqc.AlgorithmInfo;
import com.certmanagement.service.cbom.pqc.QuantumClassifier;
import com.certmanagement.service.cbom.pqc.CertificateAlgorithms;
import com.certmanagement.service.pqc.PqcScore;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.crypto.CipherSuite;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.ProtocolProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.crypto.enums.ProtocolType;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.OutputStream;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The organization's CBOM, CycloneDX 1.6, for the certificates the PQC readiness report counts and the TLS
 * endpoints CertPing checks.
 *
 * <ul>
 *   <li><b>Certificates:</b> one {@code certificate} component per managed certificate (the current one of each
 *       domain), discovered certificate CertPing does not manage (once per serial number) and IoT device
 *       certificate, exactly the {@code total} of {@link PqcReadinessService#summary}. Each names its issuer's
 *       signature algorithm ({@code signatureAlgorithmRef}) and its public key ({@code subjectPublicKeyRef}).</li>
 *   <li><b>Public keys:</b> one {@code related-crypto-material} component of type {@code public-key} per
 *       certificate, naming its key algorithm ({@code algorithmRef}).</li>
 *   <li><b>Algorithms:</b> one {@code algorithm} component per distinct signature algorithm (for RSA with the
 *       issuer's key size, when the agent reported it), per distinct public
 *       key algorithm (family, parameter set or curve, size) and per hybrid TLS group, kept apart because a
 *       certificate's key and its issuer's signature are different algorithms. Primitive, parameter set, curve
 *       and NIST quantum level come from the {@link AlgorithmCatalog} the classifier uses.</li>
 *   <li><b>Protocols:</b> one {@code protocol} component per endpoint whose last check completed a handshake:
 *       the TLS version, the cipher suite and the hybrid post-quantum groups the server accepted; and one per
 *       other endpoint TLS endpoint discovery read, with the group it negotiated.</li>
 *   <li><b>Dependencies:</b> a certificate depends on its signature algorithm and public key, a public key on
 *       its algorithm, a protocol on its groups and, when it is in the inventory, the certificate it served.</li>
 * </ul>
 *
 * <p>The document streams: certificates are scrolled once for the components and once more for the
 * dependencies, inside one repeatable-read transaction so both passes see the same rows. Memory is bounded by
 * the fetch size, the distinct algorithms and the endpoints; nothing per certificate is retained.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CbomProjectionService {

    static final String SOURCE = "certping:source";
    static final String QUANTUM_STATUS = "certping:quantumStatus";
    private static final Pattern ML_KEM_LEVEL = Pattern.compile("MLKEM(512|768|1024)$", Pattern.CASE_INSENSITIVE);
    private static final Pattern SHA256_HEX = Pattern.compile("^[0-9a-f]{64}$");
    /** The hybrid groups the endpoint check tests beyond X25519MLKEM768 (its third handshake). */
    static final List<String> OTHER_HYBRID_GROUPS = List.of("SecP256r1MLKEM768", "SecP384r1MLKEM1024");

    private final CertificateRepository certificateRepository;
    private final DiscoveredCertRepository discoveredCertRepository;
    private final IotDeviceCertificateRepository iotCertificateRepository;
    private final EndpointTlsTargetRepository endpointTargetRepository;
    private final EndpointTlsCheckRepository endpointCheckRepository;
    private final PqcReadinessService readiness;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    /**
     * One certificate of the inventory, whatever table it came from.
     *
     * @param signatureKeySize bits of the issuer's RSA key; null when not known
     */
    record InventoryCertificate(String bomRef, String name, Assessed assessed, Integer signatureKeySize,
                                String subjectDn, String issuer, String serialNumber, String fingerprintSha256, OffsetDateTime notBefore,
                                OffsetDateTime notAfter, List<Property> properties) {

        String publicKeyRef() {
            return bomRef + "/public-key";
        }
    }

    /**
     * An endpoint whose last check completed a handshake, or one TLS endpoint discovery read.
     *
     * @param endpointXref     the check's target; null for an endpoint only discovery read
     * @param keyExchangeGroup the group the discovery handshake negotiated; null for a check, which tests groups
     */
    record Endpoint(String bomRef, String endpointXref, String host, int port, Result result, String keyExchangeGroup,
                    String leafFingerprint) {
    }

    /** Streams the CBOM to {@code out}; see the class comment for what it holds. */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public void writeCbom(Long organizationId, OutputStream out) throws IOException {
        Bom envelope = new Bom();
        envelope.setVersion(1);
        envelope.setSerialNumber("urn:uuid:" + UUID.randomUUID());
        Metadata metadata = new Metadata();
        metadata.setTimestamp(Date.from(clock.instant()));
        envelope.setMetadata(metadata);

        List<Endpoint> endpoints = endpoints(organizationId);
        Set<String> leafFingerprints = endpoints.stream().map(Endpoint::leafFingerprint)
                .filter(fingerprint -> fingerprint != null).collect(Collectors.toSet());
        Map<String, String> leafRefs = new HashMap<>();
        Map<String, Component> algorithms = new LinkedHashMap<>();

        try (CycloneDxJsonWriter writer = new CycloneDxJsonWriter(envelope, out)) {
            forEachCertificate(organizationId, cert -> {
                String signatureRef = signatureAlgorithm(cert, algorithms);
                String keyAlgorithmRef = publicKeyAlgorithm(cert.assessed().algorithms(), algorithms);
                writer.write(certificateComponent(cert, signatureRef));
                writer.write(publicKeyComponent(cert, keyAlgorithmRef));
                if (cert.fingerprintSha256() != null && leafFingerprints.contains(cert.fingerprintSha256())) {
                    leafRefs.putIfAbsent(cert.fingerprintSha256(), cert.bomRef());
                }
            });
            for (Endpoint endpoint : endpoints) {
                writer.write(protocolComponent(endpoint, groupRefs(endpoint, algorithms),
                        leafRefs.get(endpoint.leafFingerprint())));
            }
            for (Component algorithm : algorithms.values()) {
                writer.write(algorithm);
            }

            writer.startDependencies();
            forEachCertificate(organizationId, cert -> {
                String signatureRef = signatureAlgorithm(cert, algorithms);
                String keyAlgorithmRef = publicKeyAlgorithm(cert.assessed().algorithms(), algorithms);
                writer.writeDependency(cert.bomRef(), present(signatureRef, cert.publicKeyRef()));
                if (keyAlgorithmRef != null) {
                    writer.writeDependency(cert.publicKeyRef(), List.of(keyAlgorithmRef));
                }
            });
            for (Endpoint endpoint : endpoints) {
                List<String> refs = new ArrayList<>(groupRefs(endpoint, algorithms));
                String leaf = leafRefs.get(endpoint.leafFingerprint());
                if (leaf != null) refs.add(leaf);
                if (!refs.isEmpty()) writer.writeDependency(endpoint.bomRef(), refs);
            }
            writer.finish();
        }
    }

    // ── Inventory ─────────────────────────────────────────────────────────

    @FunctionalInterface
    interface CertificateWriter {
        void write(InventoryCertificate certificate) throws IOException;
    }

    /** Managed, then discovered, then IoT: the rows {@link PqcReadinessService#summary} counts. */
    private void forEachCertificate(Long organizationId, CertificateWriter each) throws IOException {
        scroll(certificateRepository.streamCbomRowsByOrganizationId(organizationId), this::managed, each);
        scroll(discoveredCertRepository.streamCbomRowsByOrganizationId(organizationId), this::discovered, each);
        scroll(iotCertificateRepository.streamCbomRowsByOrganizationId(organizationId), this::iot, each);
    }

    private static <R> void scroll(Stream<R> rows, Function<R, InventoryCertificate> map, CertificateWriter each)
            throws IOException {
        try (rows) {
            for (Iterator<R> it = rows.iterator(); it.hasNext(); ) {
                each.write(map.apply(it.next()));
            }
        }
    }

    private InventoryCertificate managed(CbomCertificateRow row) {
        String domain = row.getDomain() != null ? row.getDomain() : "unknown-domain";
        List<Property> properties = new ArrayList<>();
        addProp(properties, "certping:certificateXref", row.getCertificateXref());
        addProp(properties, "certping:caProvider", row.getCaProvider() != null ? row.getCaProvider().name() : null);
        addProp(properties, "certping:serialNumber", row.getSerialNumber());
        addProp(properties, "certping:keyUsage", row.getKeyUsage());
        addProp(properties, "certping:extendedKeyUsage", row.getExtendedKeyUsage());
        addProp(properties, "certping:subjectKeyIdentifier", row.getSubjectKeyIdentifier());
        addProp(properties, "certping:authorityKeyIdentifier", row.getAuthorityKeyIdentifier());
        return certificate(row.getCertificateXref(), row.getCommonName() != null ? row.getCommonName() : domain,
                PqcReadinessService.SOURCE_MANAGED, InventoryAlgorithms.managed(row), row.getSignatureKeySize(),
                row.getSubjectDn(), row.getIssuer(), row.getSerialNumber(), row.getFingerprintSha256(), row.getValidFrom(),
                row.getValidTo(), properties);
    }

    private InventoryCertificate discovered(CbomDiscoveredRow row) {
        List<Property> properties = new ArrayList<>();
        addProp(properties, "certping:resourceId", row.getResourceId());
        addProp(properties, "certping:targetType", row.getTargetType());
        addProp(properties, "certping:serialNumber", row.getSerialNumber());
        addProp(properties, "certping:keyUsage", row.getKeyUsage());
        addProp(properties, "certping:extendedKeyUsage", row.getExtendedKeyUsage());
        String name = row.getDomain() != null ? row.getDomain() : row.getResourceId();
        return certificate("discovered/" + row.getId(), name, PqcReadinessService.SOURCE_DISCOVERED,
                InventoryAlgorithms.discovered(row), row.getSignatureKeySize(), row.getSubjectDn(), row.getIssuer(),
                row.getSerialNumber(), row.getFingerprintSha256(), row.getNotBefore(), row.getNotAfter(), properties);
    }

    private InventoryCertificate iot(CbomIotRow row) {
        List<Property> properties = new ArrayList<>();
        addProp(properties, "certping:certificateXref", row.getCertificateXref());
        addProp(properties, "certping:caProvider", row.getCaProvider());
        addProp(properties, "certping:serialNumber", row.getSerialNumber());
        addProp(properties, "certping:keyUsage", row.getKeyUsage());
        addProp(properties, "certping:extendedKeyUsage", row.getExtendedKeyUsage());
        addProp(properties, "certping:subjectKeyIdentifier", row.getSubjectKeyIdentifier());
        addProp(properties, "certping:authorityKeyIdentifier", row.getAuthorityKeyIdentifier());
        String name = row.getCommonName() != null ? row.getCommonName() : row.getSubjectDn();
        return certificate("iot/" + row.getCertificateXref(), name != null ? name : row.getCertificateXref(),
                PqcReadinessService.SOURCE_IOT, InventoryAlgorithms.iot(row), row.getSignatureKeySize(),
                row.getSubjectDn(), row.getIssuerDn(), row.getSerialNumber(),
                row.getFingerprintSha256(), row.getValidFrom(), row.getValidTo(), properties);
    }

    private InventoryCertificate certificate(String bomRef, String name, String source, Assessed assessed,
                                             Integer signatureKeySize, String subjectDn, String issuer,
                                             String serialNumber, String fingerprint,
                                             OffsetDateTime notBefore, OffsetDateTime notAfter,
                                             List<Property> properties) {
        List<Property> all = new ArrayList<>();
        addProp(all, SOURCE, source);
        addProp(all, QUANTUM_STATUS, readiness.classify(assessed.algorithms()).status().name());
        all.addAll(properties);
        return new InventoryCertificate(bomRef, name, assessed, signatureKeySize, subjectDn, issuer, serialNumber,
                sha256Hex(fingerprint), notBefore, notAfter, all);
    }

    // ── Components ────────────────────────────────────────────────────────

    private static Component certificateComponent(InventoryCertificate cert, String signatureRef) {
        Component component = cryptoAsset(cert.bomRef(), cert.name());
        if (cert.fingerprintSha256() != null) {
            component.setHashes(List.of(new Hash(Hash.Algorithm.SHA_256, cert.fingerprintSha256())));
        }
        CertificateProperties properties = new CertificateProperties();
        properties.setCertificateFormat("X.509");
        properties.setSubjectName(cert.subjectDn());
        properties.setIssuerName(cert.issuer());
        if (cert.notBefore() != null) {
            properties.setNotValidBefore(cert.notBefore().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME));
        }
        if (cert.notAfter() != null) {
            properties.setNotValidAfter(cert.notAfter().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME));
        }
        properties.setSignatureAlgorithmRef(signatureRef);
        properties.setSubjectPublicKeyRef(cert.publicKeyRef());
        CryptoProperties crypto = new CryptoProperties();
        crypto.setAssetType(AssetType.CERTIFICATE);
        crypto.setCertificateProperties(properties);
        component.setCryptoProperties(crypto);
        component.setProperties(cert.properties());
        return component;
    }

    /** The certificate's public key; never its value, which CertPing does not store. */
    private static Component publicKeyComponent(InventoryCertificate cert, String algorithmRef) {
        Component component = cryptoAsset(cert.publicKeyRef(), cert.name() + " public key");
        RelatedCryptoMaterialProperties properties = new RelatedCryptoMaterialProperties();
        properties.setType(RelatedCryptoMaterialType.PUBLIC_KEY);
        properties.setAlgorithmRef(algorithmRef);
        properties.setSize(cert.assessed().display().keySize());
        properties.setFormat("X.509 SubjectPublicKeyInfo");
        CryptoProperties crypto = new CryptoProperties();
        crypto.setAssetType(AssetType.RELATED_CRYPTO_MATERIAL);
        crypto.setRelatedCryptoMaterialProperties(properties);
        component.setCryptoProperties(crypto);
        return component;
    }

    private static Component protocolComponent(Endpoint endpoint, List<String> groupRefs, String leafRef) {
        Result result = endpoint.result();
        Component component = cryptoAsset(endpoint.bomRef(),
                "TLS " + endpoint.host() + ":" + endpoint.port());
        ProtocolProperties properties = new ProtocolProperties();
        properties.setType(ProtocolType.TLS);
        properties.setVersion(tlsVersion(result.getTlsVersion()));
        List<CipherSuite> suites = new ArrayList<>();
        addSuite(suites, result.getCipherSuite());
        if (accepted(result.getTls12())) addSuite(suites, result.getTls12().getCipherSuite());
        if (!suites.isEmpty()) properties.setCipherSuites(suites);
        List<String> refs = new ArrayList<>(groupRefs);
        if (leafRef != null) refs.add(leafRef);
        if (!refs.isEmpty()) properties.setCryptoRefArray(refs);
        CryptoProperties crypto = new CryptoProperties();
        crypto.setAssetType(AssetType.PROTOCOL);
        crypto.setProtocolProperties(properties);
        component.setCryptoProperties(crypto);

        List<Property> props = new ArrayList<>();
        addProp(props, SOURCE, "ENDPOINT");
        addProp(props, "certping:endpointXref", endpoint.endpointXref());
        addProp(props, "certping:endpoint", endpoint.host() + ":" + endpoint.port());
        addProp(props, "certping:keyExchangeGroup", endpoint.keyExchangeGroup());
        addProp(props, "certping:tlsGroups", String.join(", ", hybridGroups(result)));
        addProp(props, "certping:postQuantumKeyExchange",
                String.valueOf(PqcScore.ACCEPTED.equals(result.getPqKeyExchange())));
        addProp(props, "certping:tls12", result.getTls12() == null ? null : result.getTls12().getAcceptance());
        addProp(props, "certping:legacyTls",
                result.getLegacyTls() == null ? null : result.getLegacyTls().getAcceptance());
        addProp(props, "certping:leafFingerprintSha256", endpoint.leafFingerprint());
        component.setProperties(props);
        return component;
    }

    private static void addSuite(List<CipherSuite> suites, String name) {
        if (name == null || name.isBlank() || suites.stream().anyMatch(s -> name.equals(s.getName()))) return;
        CipherSuite suite = new CipherSuite();
        suite.setName(name);
        suites.add(suite);
    }

    // ── Algorithms ────────────────────────────────────────────────────────

    /**
     * The issuer signature's algorithm component (for RSA, of the issuer's key size when known), added once; null
     * when the row names none.
     */
    private static String signatureAlgorithm(InventoryCertificate certificate, Map<String, Component> algorithms) {
        CertificateAlgorithms cert = certificate.assessed().algorithms();
        if (cert.signatureAlgorithmOid() == null && cert.signatureAlgorithm() == null) return null;
        AlgorithmInfo signature = QuantumClassifier.signature(cert);
        String unsized = signature.known() ? signatureName(signature, cert)
                : cert.signatureAlgorithm() != null ? cert.signatureAlgorithm() : cert.signatureAlgorithmOid();
        boolean rsa = signature.family() == AlgorithmFamily.RSA || signature.family() == AlgorithmFamily.RSA_PSS;
        Integer keySize = rsa ? certificate.signatureKeySize() : null;
        String name = keySize != null ? unsized + "-" + keySize : unsized;
        String bomRef = "algorithm/signature/" + name;
        return withOid(algorithms.computeIfAbsent(bomRef, ref -> {
            Component component = cryptoAsset(ref, name);
            AlgorithmProperties properties = new AlgorithmProperties();
            properties.setPrimitive(signature.known() ? Primitive.SIGNATURE : Primitive.UNKNOWN);
            properties.setCryptoFunctions(List.of(CryptoFunction.SIGN, CryptoFunction.VERIFY));
            properties.setParameterSetIdentifier(keySize != null ? keySize.toString() : signature.parameterSet());
            properties.setNistQuantumSecurityLevel(signature.nistCategory());
            component.setCryptoProperties(algorithm(properties, null));
            return component;
        }), QuantumClassifier.signatureOid(cert));
    }

    /**
     * The certificate key's algorithm component (family, parameter set or curve, size), added once; null when
     * nothing about the key is recorded.
     */
    private String publicKeyAlgorithm(CertificateAlgorithms cert, Map<String, Component> algorithms) {
        AlgorithmInfo key = readiness.publicKey(cert);
        if (!key.known() && cert.publicKeyAlgorithm() == null && cert.publicKeyAlgorithmOid() == null) return null;
        String name = key.known() ? publicKeyName(key, cert.keySize())
                : cert.publicKeyAlgorithm() != null ? cert.publicKeyAlgorithm() : cert.publicKeyAlgorithmOid();
        String bomRef = "algorithm/public-key/" + name;
        return withOid(algorithms.computeIfAbsent(bomRef, ref -> {
            Component component = cryptoAsset(ref, name);
            AlgorithmProperties properties = new AlgorithmProperties();
            Primitive primitive = resolvePrimitive(key.family());
            properties.setPrimitive(primitive);
            properties.setCryptoFunctions(functions(primitive));
            if (key.family() == AlgorithmFamily.ECDSA) {
                properties.setCurve(key.parameterSet());
                if (cert.keySize() != null) properties.setParameterSetIdentifier(cert.keySize().toString());
            } else if (key.parameterSet() != null) {
                properties.setParameterSetIdentifier(key.parameterSet());
            } else if (cert.keySize() != null) {
                properties.setParameterSetIdentifier(cert.keySize().toString());
            }
            properties.setClassicalSecurityLevel(key.classicalBits());
            properties.setNistQuantumSecurityLevel(key.nistCategory());
            component.setCryptoProperties(algorithm(properties, null));
            return component;
        }), cert.publicKeyAlgorithmOid());
    }

    /** The hybrid groups the endpoint accepted, each an algorithm component; ML-KEM's level from the catalog. */
    private static List<String> groupRefs(Endpoint endpoint, Map<String, Component> algorithms) {
        List<String> refs = new ArrayList<>();
        for (String group : hybridGroups(endpoint.result())) {
            refs.add(algorithms.computeIfAbsent("algorithm/tls-group/" + group, ref -> {
                Component component = cryptoAsset(ref, group);
                AlgorithmProperties properties = new AlgorithmProperties();
                properties.setPrimitive(Primitive.KEM);
                properties.setCryptoFunctions(functions(Primitive.KEM));
                Matcher level = ML_KEM_LEVEL.matcher(group);
                if (level.find()) {
                    AlgorithmInfo mlKem = AlgorithmCatalog.byName("ML-KEM-" + level.group(1));
                    properties.setParameterSetIdentifier(mlKem.parameterSet());
                    properties.setNistQuantumSecurityLevel(mlKem.nistCategory());
                }
                component.setCryptoProperties(algorithm(properties, null));
                return component;
            }).getBomRef());
        }
        return refs;
    }

    private static List<String> hybridGroups(Result result) {
        List<String> groups = new ArrayList<>();
        if (PqcScore.ACCEPTED.equals(result.getPqKeyExchange())) groups.add(PqcScore.HYBRID);
        if (PqcScore.ACCEPTED.equals(result.getOtherPqGroups())) groups.addAll(OTHER_HYBRID_GROUPS);
        return groups;
    }

    /** The CycloneDX primitive of a public key family, from what the catalog says its keys are used for. */
    static Primitive resolvePrimitive(AlgorithmFamily family) {
        return switch (family.use()) {
            case SIGNATURE -> Primitive.SIGNATURE;
            case KEY_AGREEMENT -> Primitive.KEY_AGREE;
            case KEY_ENCAPSULATION -> Primitive.KEM;
            case UNKNOWN -> Primitive.UNKNOWN;
        };
    }

    private static List<CryptoFunction> functions(Primitive primitive) {
        return switch (primitive) {
            case SIGNATURE -> List.of(CryptoFunction.SIGN, CryptoFunction.VERIFY);
            case KEM -> List.of(CryptoFunction.KEYGEN, CryptoFunction.ENCAPSULATE, CryptoFunction.DECAPSULATE);
            case KEY_AGREE -> List.of(CryptoFunction.KEYGEN, CryptoFunction.KEYDERIVE);
            default -> List.of(CryptoFunction.UNKNOWN);
        };
    }

    /** SHA256withRSA, SHA384withECDSA, ML-DSA-65: the parameter set, or the digest and the family. */
    private static String signatureName(AlgorithmInfo info, CertificateAlgorithms cert) {
        if (info.parameterSet() != null) return info.parameterSet();
        // RSASSA-PSS has one OID and name for every digest; the digest is stored on its own.
        String hash = info.hash() == null && info.family() == AlgorithmFamily.RSA_PSS ? cert.signatureHash() : info.hash();
        if (hash == null) return cert.signatureAlgorithm() != null ? cert.signatureAlgorithm() : familyLabel(info.family());
        return hash.replace("-", "") + "with" + familyLabel(info.family());
    }

    /** RSA-2048, ECDSA-P-256, Ed25519, ML-DSA-65, ML-KEM-768. */
    private static String publicKeyName(AlgorithmInfo key, Integer keySize) {
        String family = familyLabel(key.family());
        if (key.family() == AlgorithmFamily.ECDSA) {
            if (key.parameterSet() != null) return family + "-" + key.parameterSet();
            return keySize != null ? family + "-" + keySize : family;
        }
        if (key.parameterSet() != null) return key.parameterSet();
        return keySize != null ? family + "-" + keySize : family;
    }

    private static String familyLabel(AlgorithmFamily family) {
        return switch (family) {
            case RSA_PSS -> "RSASSA-PSS";
            case EDDSA -> "EdDSA";
            case ML_DSA -> "ML-DSA";
            case SLH_DSA -> "SLH-DSA";
            case ML_KEM -> "ML-KEM";
            case FN_DSA -> "FN-DSA";
            case COMPOSITE_ML_DSA -> "Composite ML-DSA";
            default -> family.name();
        };
    }

    // ── Endpoints ─────────────────────────────────────────────────────────

    /** The organization's endpoints whose newest check completed a handshake, by host and port, then those only discovery read. */
    private List<Endpoint> endpoints(Long organizationId) {
        Map<Long, EndpointTlsCheckEntity> latest = new HashMap<>();
        for (EndpointTlsCheckEntity check : endpointCheckRepository.findLatestPerTarget(organizationId)) {
            latest.put(check.getTargetId(), check);
        }
        List<Endpoint> endpoints = new ArrayList<>();
        for (EndpointTlsTargetEntity target
                : endpointTargetRepository.findAllByOrganizationIdOrderByHostAscPortAsc(organizationId)) {
            EndpointTlsCheckEntity check = latest.get(target.getId());
            if (check == null || !"HANDSHAKE_COMPLETED".equals(check.getOutcome())) continue;
            Result result;
            try {
                result = objectMapper.treeToValue(check.getResultJson(), Result.class);
            } catch (RuntimeException unreadable) {
                log.warn("Skipping endpoint {} in the CBOM: its last check could not be read ({})",
                        target.getEndpointXref(), unreadable.getClass().getSimpleName());
                continue;
            }
            String leaf = result.getCertificates() == null || result.getCertificates().isEmpty() ? null
                    : sha256Hex(result.getCertificates().get(0).getSha256Fingerprint());
            endpoints.add(new Endpoint("protocol/" + target.getEndpointXref(), target.getEndpointXref(), target.getHost(),
                    target.getPort(), result, null, leaf));
        }
        Set<String> checked = endpoints.stream().map(e -> e.host() + ":" + e.port()).collect(Collectors.toSet());
        for (ServedEndpoint served : endpointCheckRepository.findServedEndpoints(organizationId)) {
            if (!checked.contains(served.getHost() + ":" + served.getPort())) {
                endpoints.add(discovered(served));
            }
        }
        return endpoints;
    }

    private static Endpoint discovered(ServedEndpoint served) {
        Result result = new Result();
        result.setTlsVersion(served.getTlsVersion());
        result.setCipherSuite(served.getCipherSuite());
        if (served.getPostQuantumKeyExchange() != null) {
            result.setPqKeyExchange(served.getPostQuantumKeyExchange() ? PqcScore.ACCEPTED : "REFUSED");
        }
        return new Endpoint("protocol/discovered/" + served.getId(), null, served.getHost(), served.getPort(), result,
                served.getKeyExchangeGroup(), sha256Hex(served.getFingerprintSha256()));
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private static Component cryptoAsset(String bomRef, String name) {
        Component component = new Component();
        component.setType(Component.Type.CRYPTOGRAPHIC_ASSET);
        component.setBomRef(bomRef);
        component.setName(name);
        return component;
    }

    /** The shared component's reference; its OID comes from the first certificate that recorded one. */
    private static String withOid(Component component, String oid) {
        if (component.getCryptoProperties().getOid() == null) component.getCryptoProperties().setOid(oid);
        return component.getBomRef();
    }

    private static CryptoProperties algorithm(AlgorithmProperties properties, String oid) {
        CryptoProperties crypto = new CryptoProperties();
        crypto.setAssetType(AssetType.ALGORITHM);
        crypto.setAlgorithmProperties(properties);
        crypto.setOid(oid);
        return crypto;
    }

    private static List<String> present(String... refs) {
        List<String> present = new ArrayList<>(refs.length);
        for (String ref : refs) {
            if (ref != null) present.add(ref);
        }
        return present;
    }

    /** "1.3" for "TLS 1.3" or "TLSv1.3"; the value as sent otherwise. */
    static String tlsVersion(String version) {
        if (version == null) return null;
        String v = version.trim();
        if (v.regionMatches(true, 0, "TLSv", 0, 4)) return v.substring(4);
        if (v.regionMatches(true, 0, "TLS ", 0, 4)) return v.substring(4).trim();
        return v;
    }

    /**
     * A SHA-256 fingerprint as lower-case hex without separators (AA:BB:.. becomes aabb..), or null when it is
     * not one: the CycloneDX schema accepts only hex hash values.
     */
    static String sha256Hex(String fingerprint) {
        if (fingerprint == null) return null;
        String hex = fingerprint.replaceAll("[\\s:]", "").toLowerCase(Locale.ROOT);
        return SHA256_HEX.matcher(hex).matches() ? hex : null;
    }

    private static boolean accepted(Handshake handshake) {
        return handshake != null && PqcScore.ACCEPTED.equals(handshake.getAcceptance());
    }

    private static void addProp(List<Property> properties, String name, String value) {
        if (value == null || value.isBlank()) return;
        Property prop = new Property();
        prop.setName(name);
        prop.setValue(value);
        properties.add(prop);
    }
}
