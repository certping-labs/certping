// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cert;

import com.certmanagement.entity.EndpointTlsCheckEntity;
import com.certmanagement.entity.EndpointTlsTargetEntity;
import com.certmanagement.enums.CaProvider;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository.CbomIotRow;
import com.certmanagement.repository.CertificateRepository;
import com.certmanagement.repository.CertificateRepository.CbomCertificateRow;
import com.certmanagement.repository.DiscoveredCertRepository;
import com.certmanagement.repository.DiscoveredCertRepository.CbomDiscoveredRow;
import com.certmanagement.repository.EndpointTlsCheckRepository;
import com.certmanagement.repository.EndpointTlsTargetRepository;
import com.certmanagement.service.cbom.CbomProjectionService;
import com.certmanagement.service.cbom.PqcReadinessService;
import org.cyclonedx.Version;
import org.cyclonedx.exception.ParseException;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.crypto.CipherSuite;
import org.cyclonedx.model.component.crypto.ProtocolProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.crypto.enums.ProtocolType;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

@ExtendWith(MockitoExtension.class)
class CbomProjectionServiceTest {

    private static final Long ORG_ID = 1L;
    private static final String FINGERPRINT = "ab".repeat(32);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Mock private CertificateRepository certificateRepository;
    @Mock private DiscoveredCertRepository discoveredCertRepository;
    @Mock private IotDeviceCertificateRepository iotCertificateRepository;
    @Mock private EndpointTlsTargetRepository endpointTargets;
    @Mock private EndpointTlsCheckRepository endpointChecks;

    private CbomProjectionService service;
    private List<CbomCertificateRow> managed = List.of();
    private List<CbomDiscoveredRow> discovered = List.of();
    private List<CbomIotRow> iot = List.of();

    @BeforeEach
    void setUp() {
        service = new CbomProjectionService(certificateRepository, discoveredCertRepository, iotCertificateRepository,
                endpointTargets, endpointChecks, new PqcReadinessService(null, null, null, null), JSON,
                Clock.fixed(Instant.parse("2026-12-14T10:00:00Z"), ZoneOffset.UTC));
        // Each pass scrolls the rows again, so each call returns a fresh stream.
        lenient().when(certificateRepository.streamCbomRowsByOrganizationId(ORG_ID))
                .thenAnswer(call -> managed.stream());
        lenient().when(discoveredCertRepository.streamCbomRowsByOrganizationId(ORG_ID))
                .thenAnswer(call -> discovered.stream());
        lenient().when(iotCertificateRepository.streamCbomRowsByOrganizationId(ORG_ID))
                .thenAnswer(call -> iot.stream());
    }

    // ── Document ─────────────────────────────────────────────────────────

    @Test
    void anEmptyOrganizationGetsAValidBomWithASerialNumberAndNoComponents() throws IOException {
        byte[] json = write();

        assertThat(validate(json)).isEmpty();
        Bom bom = parse(json);
        assertThat(bom.getComponents()).isNullOrEmpty();
        assertThat(bom.getSpecVersion()).isEqualTo("1.6");
        assertThat(bom.getVersion()).isEqualTo(1);
        assertThat(bom.getSerialNumber()).matches("urn:uuid:[0-9a-f-]{36}");
        assertThat(bom.getMetadata().getTimestamp().toInstant()).isEqualTo(Instant.parse("2026-12-14T10:00:00Z"));
    }

    /** Proof 1 (CER-164): every kind of asset the CBOM writes, validated against the CycloneDX 1.6 JSON schema. */
    @Test
    void theWholeInventoryValidatesAgainstTheCycloneDx16Schema() throws IOException {
        CbomCertificateRow rsa = managedRow("cert-rsa", "SHA256withRSA", "RSA", 2048);
        when(rsa.getFingerprintSha256()).thenReturn(colons(FINGERPRINT));
        when(rsa.getSignatureAlgorithmOid()).thenReturn("1.2.840.113549.1.1.11");
        when(rsa.getPublicKeyAlgorithmOid()).thenReturn("1.2.840.113549.1.1.1");
        when(rsa.getValidFrom()).thenReturn(OffsetDateTime.parse("2026-01-01T00:00:00Z"));
        when(rsa.getValidTo()).thenReturn(OffsetDateTime.parse("2027-01-01T00:00:00Z"));
        when(rsa.getKeyUsage()).thenReturn("digitalSignature, keyEncipherment");
        when(rsa.getSubjectKeyIdentifier()).thenReturn("SKI");
        CbomCertificateRow mlDsa = managedRow("cert-mldsa", "ML-DSA-65", "ML-DSA", null);
        when(mlDsa.getPublicKeyAlgorithmOid()).thenReturn("2.16.840.1.101.3.4.3.18");
        when(mlDsa.getSignatureAlgorithmOid()).thenReturn("2.16.840.1.101.3.4.3.18");
        managed = List.of(rsa, mlDsa, managedRow("cert-old", null, null, null));
        discovered = List.of(discoveredRow(41L, "arn:aws:acm:eu-west-1:1:certificate/x", "EC_prime256v1"));
        iot = List.of(iotRow("iot_1", "EC", 384, "1.3.132.0.34"));
        endpoint("ept_1", "a.example.com", "TLS 1.3", "TLS_AES_256_GCM_SHA384", "ACCEPTED", "ACCEPTED",
                "ACCEPTED", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", FINGERPRINT.toUpperCase());

        byte[] json = write();

        assertThat(validate(json)).isEmpty();
        Bom bom = parse(json);
        Map<AssetType, Long> byType = bom.getComponents().stream()
                .collect(Collectors.groupingBy(c -> c.getCryptoProperties().getAssetType(), Collectors.counting()));
        assertThat(byType).containsEntry(AssetType.CERTIFICATE, 5L)
                .containsEntry(AssetType.RELATED_CRYPTO_MATERIAL, 5L)
                .containsEntry(AssetType.PROTOCOL, 1L);
        assertThat(new String(json, StandardCharsets.UTF_8)).doesNotContain("pkg:x509");
    }

    // ── Certificates and their keys ──────────────────────────────────────

    @Test
    void aCertificateNamesItsSignatureAlgorithmAndItsPublicKeySeparately() throws IOException {
        managed = List.of(managedRow("cert-1", "SHA256withRSA", "RSA", 4096));

        Bom bom = parse(write());

        CertificateProperties cert = component(bom, "cert-1").getCryptoProperties().getCertificateProperties();
        assertThat(cert.getSignatureAlgorithmRef()).isEqualTo("algorithm/signature/SHA256withRSA");
        assertThat(cert.getSubjectPublicKeyRef()).isEqualTo("cert-1/public-key");

        Component key = component(bom, "cert-1/public-key");
        assertThat(key.getCryptoProperties().getAssetType()).isEqualTo(AssetType.RELATED_CRYPTO_MATERIAL);
        assertThat(key.getCryptoProperties().getRelatedCryptoMaterialProperties().getType())
                .isEqualTo(RelatedCryptoMaterialType.PUBLIC_KEY);
        assertThat(key.getCryptoProperties().getRelatedCryptoMaterialProperties().getSize()).isEqualTo(4096);
        assertThat(key.getCryptoProperties().getRelatedCryptoMaterialProperties().getAlgorithmRef())
                .isEqualTo("algorithm/public-key/RSA-4096");

        AlgorithmProperties signature = algorithm(bom, "algorithm/signature/SHA256withRSA");
        assertThat(signature.getPrimitive()).isEqualTo(Primitive.SIGNATURE);
        assertThat(signature.getNistQuantumSecurityLevel()).isZero();
        AlgorithmProperties rsa = algorithm(bom, "algorithm/public-key/RSA-4096");
        assertThat(rsa.getParameterSetIdentifier()).isEqualTo("4096");
        assertThat(rsa.getClassicalSecurityLevel()).isEqualTo(128);
        assertThat(rsa.getNistQuantumSecurityLevel()).isZero();
    }

    /** Issue #23: the signature component carries the issuer's key size, the key component the certificate's. */
    @Test
    void anEcKeySignedWithRsaGetsAnRsaSignatureComponentOfTheIssuersSize() throws IOException {
        CbomCertificateRow ec = managedRow("cert-1", "SHA256withRSA", "EC", 256);
        when(ec.getCurveName()).thenReturn("secp256r1");
        when(ec.getPublicKeyAlgorithmOid()).thenReturn("1.2.840.10045.2.1");
        when(ec.getSignatureAlgorithmOid()).thenReturn("1.2.840.113549.1.1.11");
        when(ec.getSignatureKeySize()).thenReturn(2048);
        managed = List.of(ec);

        byte[] json = write();

        assertThat(validate(json)).isEmpty();
        Bom bom = parse(json);
        assertThat(ofType(bom, AssetType.ALGORITHM)).extracting(Component::getBomRef).containsExactly(
                "algorithm/signature/SHA256withRSA-2048", "algorithm/public-key/ECDSA-P-256");
        assertThat(component(bom, "cert-1").getCryptoProperties().getCertificateProperties()
                .getSignatureAlgorithmRef()).isEqualTo("algorithm/signature/SHA256withRSA-2048");
        assertThat(component(bom, "cert-1/public-key").getCryptoProperties().getRelatedCryptoMaterialProperties()
                .getAlgorithmRef()).isEqualTo("algorithm/public-key/ECDSA-P-256");

        Component signature = component(bom, "algorithm/signature/SHA256withRSA-2048");
        assertThat(signature.getName()).isEqualTo("SHA256withRSA-2048");
        assertThat(signature.getCryptoProperties().getOid()).isEqualTo("1.2.840.113549.1.1.11");
        AlgorithmProperties rsa = signature.getCryptoProperties().getAlgorithmProperties();
        assertThat(rsa.getPrimitive()).isEqualTo(Primitive.SIGNATURE);
        assertThat(rsa.getParameterSetIdentifier()).isEqualTo("2048");
        assertThat(rsa.getCurve()).isNull();
        AlgorithmProperties key = algorithm(bom, "algorithm/public-key/ECDSA-P-256");
        assertThat(key.getCurve()).isEqualTo("P-256");
        assertThat(key.getParameterSetIdentifier()).isEqualTo("256");
        assertThat(bom.getDependencies()).filteredOn(d -> "cert-1".equals(d.getRef())).singleElement()
                .satisfies(d -> assertThat(d.getDependencies()).extracting(Dependency::getRef)
                        .containsExactly("algorithm/signature/SHA256withRSA-2048", "cert-1/public-key"));
    }

    @Test
    void signaturesOfDifferentIssuerSizesAreSeparateAndAnUnknownSizeIsLeftOut() throws IOException {
        CbomCertificateRow small = managedRow("cert-1", "SHA256withRSA", "RSA", 4096);
        when(small.getSignatureKeySize()).thenReturn(2048);
        CbomCertificateRow large = managedRow("cert-2", "SHA256withRSA", "RSA", 4096);
        when(large.getSignatureKeySize()).thenReturn(3072);
        CbomCertificateRow again = managedRow("cert-3", "SHA256withRSA", "RSA", 4096);
        when(again.getSignatureKeySize()).thenReturn(2048);
        CbomCertificateRow pss = managedRow("cert-4", "RSASSA-PSS", "RSA", 4096);
        when(pss.getSignatureKeySize()).thenReturn(2048);
        managed = List.of(small, large, again, managedRow("cert-old", "SHA256withRSA", "RSA", 4096), pss);

        Bom bom = parse(write());

        assertThat(ofType(bom, AssetType.ALGORITHM)).extracting(Component::getBomRef)
                .filteredOn(ref -> ref.startsWith("algorithm/signature/"))
                .containsExactly("algorithm/signature/SHA256withRSA-2048", "algorithm/signature/SHA256withRSA-3072",
                        "algorithm/signature/SHA256withRSA", "algorithm/signature/RSASSA-PSS-2048");
        assertThat(algorithm(bom, "algorithm/signature/SHA256withRSA").getParameterSetIdentifier())
                .as("never the subject key's 4096").isNull();
    }

    @Test
    void onlyRsaSignaturesGetASize() throws IOException {
        CbomCertificateRow ecdsa = managedRow("cert-1", "SHA256withECDSA", "RSA", 2048);
        when(ecdsa.getSignatureKeySize()).thenReturn(568);
        managed = List.of(ecdsa);

        AlgorithmProperties signature = algorithm(parse(write()), "algorithm/signature/SHA256withECDSA");

        assertThat(signature.getParameterSetIdentifier()).isNull();
        assertThat(signature.getCurve()).as("the issuer's curve is not known").isNull();
    }

    @Test
    void anEcKeySignedByAnRsaIssuerKeepsTheTwoAlgorithmsApart() throws IOException {
        CbomCertificateRow cert = managedRow("cert-1", "SHA256withRSA", "EC", 256);
        when(cert.getCurve()).thenReturn("1.2.840.10045.3.1.7");
        managed = List.of(cert);

        Bom bom = parse(write());

        AlgorithmProperties key = algorithm(bom, "algorithm/public-key/ECDSA-P-256");
        assertThat(key.getCurve()).isEqualTo("P-256");
        assertThat(key.getParameterSetIdentifier()).isEqualTo("256");
        // CertPing does not record the issuer's key size, so the signature claims no size and no curve.
        AlgorithmProperties signature = algorithm(bom, "algorithm/signature/SHA256withRSA");
        assertThat(signature.getCurve()).isNull();
        assertThat(signature.getParameterSetIdentifier()).isNull();
        assertThat(component(bom, "cert-1").getCryptoProperties().getCertificateProperties()
                .getSignatureAlgorithmRef()).isEqualTo("algorithm/signature/SHA256withRSA");
        assertThat(component(bom, "cert-1/public-key").getCryptoProperties().getRelatedCryptoMaterialProperties()
                .getAlgorithmRef()).isEqualTo("algorithm/public-key/ECDSA-P-256");
    }

    @Test
    void aSharedAlgorithmTakesItsOidFromTheFirstCertificateThatHasOne() throws IOException {
        CbomCertificateRow legacy = managedRow("cert-1", "SHA256withRSA", "RSA", 2048);
        when(legacy.getSignatureAlgorithmOid()).thenReturn(null);
        CbomCertificateRow recorded = managedRow("cert-2", "SHA256withRSA", "RSA", 2048);
        when(recorded.getSignatureAlgorithmOid()).thenReturn("1.2.840.113549.1.1.11");
        managed = List.of(legacy, recorded);

        assertThat(component(parse(write()), "algorithm/signature/SHA256withRSA").getCryptoProperties().getOid())
                .isEqualTo("1.2.840.113549.1.1.11");
    }

    @Test
    void aSignatureNamedByItsOidKeepsThatOid() throws IOException {
        CbomCertificateRow cert = managedRow("cert-1", "2.16.840.1.101.3.4.3.20", "RSA", 2048);
        when(cert.getSignatureAlgorithmOid()).thenReturn(null);
        managed = List.of(cert);

        assertThat(component(parse(write()), "algorithm/signature/SLH-DSA-SHA2-128s").getCryptoProperties().getOid())
                .isEqualTo("2.16.840.1.101.3.4.3.20");
    }

    @Test
    void rsaPssSignaturesWithDifferentDigestsAreDifferentAlgorithms() throws IOException {
        CbomCertificateRow sha256 = managedRow("cert-1", "RSASSA-PSS", "RSA", 2048);
        when(sha256.getSignatureHash()).thenReturn("SHA-256");
        CbomCertificateRow sha512 = managedRow("cert-2", "RSASSA-PSS", "RSA", 2048);
        when(sha512.getSignatureHash()).thenReturn("SHA-512");
        managed = List.of(sha256, sha512);

        assertThat(ofType(parse(write()), AssetType.ALGORITHM)).extracting(Component::getBomRef)
                .contains("algorithm/signature/SHA256withRSASSA-PSS", "algorithm/signature/SHA512withRSASSA-PSS");
    }

    @Test
    void certificatesSharingAnAlgorithmShareItsComponents() throws IOException {
        managed = List.of(managedRow("cert-1", "SHA256withRSA", "RSA", 2048),
                managedRow("cert-2", "SHA256withRSA", "RSA", 2048));

        Bom bom = parse(write());

        assertThat(ofType(bom, AssetType.ALGORITHM)).extracting(Component::getBomRef)
                .containsExactly("algorithm/signature/SHA256withRSA", "algorithm/public-key/RSA-2048");
        assertThat(ofType(bom, AssetType.CERTIFICATE)).hasSize(2);
    }

    @Test
    void anEcKeyIsNamedByItsCurveFromTheCatalog() throws IOException {
        CbomCertificateRow ec = managedRow("cert-1", "SHA384withECDSA", "EC", 256);
        when(ec.getCurve()).thenReturn("1.2.840.10045.3.1.7");
        managed = List.of(ec);

        AlgorithmProperties key = algorithm(parse(write()), "algorithm/public-key/ECDSA-P-256");

        assertThat(key.getCurve()).isEqualTo("P-256");
        assertThat(key.getParameterSetIdentifier()).isEqualTo("256");
        assertThat(key.getClassicalSecurityLevel()).isEqualTo(128);
    }

    @Test
    void postQuantumLevelsAndPrimitivesComeFromTheCatalog() throws IOException {
        CbomCertificateRow mlDsa = managedRow("cert-1", "ML-DSA-87", "ML-DSA", null);
        when(mlDsa.getPublicKeyAlgorithmOid()).thenReturn("2.16.840.1.101.3.4.3.19");
        when(mlDsa.getSignatureAlgorithmOid()).thenReturn("2.16.840.1.101.3.4.3.18");
        CbomCertificateRow slhDsa = managedRow("cert-2", null, "SLH-DSA", null);
        when(slhDsa.getPublicKeyParameterSet()).thenReturn("SLH-DSA-SHA2-192s");
        CbomCertificateRow mlKem = managedRow("cert-3", null, "ML-KEM", null);
        when(mlKem.getPublicKeyAlgorithmOid()).thenReturn("2.16.840.1.101.3.4.4.3");
        CbomCertificateRow bare = managedRow("cert-4", null, "ML-DSA", null);
        managed = List.of(mlDsa, slhDsa, mlKem, bare);

        Bom bom = parse(write());

        AlgorithmProperties signature = algorithm(bom, "algorithm/signature/ML-DSA-65");
        assertThat(signature.getParameterSetIdentifier()).isEqualTo("ML-DSA-65");
        assertThat(signature.getNistQuantumSecurityLevel()).isEqualTo(3);
        assertThat(algorithm(bom, "algorithm/public-key/ML-DSA-87").getNistQuantumSecurityLevel()).isEqualTo(5);
        assertThat(algorithm(bom, "algorithm/public-key/SLH-DSA-SHA2-192s").getNistQuantumSecurityLevel())
                .isEqualTo(3);
        AlgorithmProperties kem = algorithm(bom, "algorithm/public-key/ML-KEM-1024");
        assertThat(kem.getPrimitive()).isEqualTo(Primitive.KEM);
        assertThat(kem.getNistQuantumSecurityLevel()).isEqualTo(5);
        assertThat(algorithm(bom, "algorithm/public-key/ML-DSA").getNistQuantumSecurityLevel())
                .as("a key known only by its family has no level").isNull();
    }

    @Test
    void aCertificateWithoutAlgorithmDataStillHasItsPublicKeyButNoAlgorithm() throws IOException {
        managed = List.of(managedRow("cert-old", null, null, null));

        Bom bom = parse(write());

        assertThat(component(bom, "cert-old").getCryptoProperties().getCertificateProperties()
                .getSignatureAlgorithmRef()).isNull();
        assertThat(component(bom, "cert-old/public-key").getCryptoProperties().getRelatedCryptoMaterialProperties()
                .getAlgorithmRef()).isNull();
        assertThat(ofType(bom, AssetType.ALGORITHM)).isEmpty();
    }

    @Test
    void certificatePropertiesNameTheSourceAndStatusAndThereIsNoPurl() throws IOException {
        CbomCertificateRow cert = managedRow("cert-1", "SHA256withRSA", "RSA", 2048);
        when(cert.getSerialNumber()).thenReturn("01AB");
        when(cert.getKeyUsage()).thenReturn("keyEncipherment");
        when(cert.getFingerprintSha256()).thenReturn(colons(FINGERPRINT).toUpperCase());
        managed = List.of(cert);
        discovered = List.of(discoveredRow(9L, "k8s/default/web-tls", "RSA_2048"));
        iot = List.of(iotRow("iot_7", "RSA", 2048, null));

        Bom bom = parse(write());

        Component managedCert = component(bom, "cert-1");
        assertThat(managedCert.getPurl()).isNull();
        assertThat(managedCert.getHashes()).singleElement()
                .satisfies(hash -> assertThat(hash.getValue()).isEqualTo(FINGERPRINT));
        assertThat(properties(managedCert)).containsEntry("certping:source", "MANAGED")
                .containsEntry("certping:quantumStatus", "DEPRECATED_2030")
                .containsEntry("certping:serialNumber", "01AB")
                .containsEntry("certping:caProvider", "LETS_ENCRYPT");
        assertThat(properties(component(bom, "discovered/9"))).containsEntry("certping:source", "DISCOVERED")
                .containsEntry("certping:resourceId", "k8s/default/web-tls");
        assertThat(properties(component(bom, "iot/iot_7"))).containsEntry("certping:source", "IOT");
    }

    // ── Endpoints ────────────────────────────────────────────────────────

    @Test
    void anEndpointIsAProtocolAssetWithItsVersionSuitesAndHybridGroups() throws IOException {
        CbomCertificateRow leaf = managedRow("cert-1", "SHA256withRSA", "RSA", 2048);
        when(leaf.getFingerprintSha256()).thenReturn(FINGERPRINT);
        managed = List.of(leaf);
        endpoint("ept_1", "a.example.com", "TLS 1.3", "TLS_AES_128_GCM_SHA256", "ACCEPTED", "ACCEPTED", "ACCEPTED",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", colons(FINGERPRINT));

        Bom bom = parse(write());

        Component protocol = component(bom, "protocol/ept_1");
        assertThat(protocol.getName()).isEqualTo("TLS a.example.com:443");
        ProtocolProperties tls = protocol.getCryptoProperties().getProtocolProperties();
        assertThat(tls.getType()).isEqualTo(ProtocolType.TLS);
        assertThat(tls.getVersion()).isEqualTo("1.3");
        assertThat(tls.getCipherSuites()).extracting(CipherSuite::getName)
                .containsExactly("TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        assertThat(tls.getCryptoRefArray()).containsExactly("algorithm/tls-group/X25519MLKEM768",
                "algorithm/tls-group/SecP256r1MLKEM768", "algorithm/tls-group/SecP384r1MLKEM1024", "cert-1");
        assertThat(properties(protocol)).containsEntry("certping:postQuantumKeyExchange", "true")
                .containsEntry("certping:tlsGroups", "X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024");

        AlgorithmProperties group = algorithm(bom, "algorithm/tls-group/X25519MLKEM768");
        assertThat(group.getPrimitive()).isEqualTo(Primitive.KEM);
        assertThat(group.getParameterSetIdentifier()).isEqualTo("ML-KEM-768");
        assertThat(group.getNistQuantumSecurityLevel()).isEqualTo(3);
        assertThat(algorithm(bom, "algorithm/tls-group/SecP384r1MLKEM1024").getNistQuantumSecurityLevel())
                .isEqualTo(5);
    }

    @Test
    void anEndpointThatRefusedTheHybridHasNoGroupsAndAFailedCheckIsLeftOut() throws IOException {
        endpoint("ept_1", "classic.example.com", "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "REFUSED",
                "REFUSED", null, null, null);
        EndpointTlsTargetEntity down = EndpointTlsTargetEntity.builder().id(2L).endpointXref("ept_2")
                .host("down.example.com").port(443).organizationId(ORG_ID).build();
        EndpointTlsCheckEntity unreachable = EndpointTlsCheckEntity.builder().targetId(2L).outcome("UNREACHABLE")
                .resultJson(JSON.readTree("{\"outcome\":\"UNREACHABLE\"}")).build();
        when(endpointTargets.findAllByOrganizationIdOrderByHostAscPortAsc(ORG_ID))
                .thenReturn(List.of(targets.get(0), down));
        when(endpointChecks.findLatestPerTarget(ORG_ID)).thenReturn(List.of(checks.get(0), unreachable));

        Bom bom = parse(write());

        assertThat(ofType(bom, AssetType.PROTOCOL)).singleElement().satisfies(protocol -> {
            assertThat(protocol.getCryptoProperties().getProtocolProperties().getVersion()).isEqualTo("1.2");
            assertThat(protocol.getCryptoProperties().getProtocolProperties().getCryptoRefArray()).isNull();
            assertThat(properties(protocol)).containsEntry("certping:postQuantumKeyExchange", "false");
        });
        assertThat(ofType(bom, AssetType.ALGORITHM)).isEmpty();
    }

    // ── Dependencies ─────────────────────────────────────────────────────

    @Test
    void dependenciesLinkCertificatesKeysAlgorithmsAndProtocols() throws IOException {
        CbomCertificateRow leaf = managedRow("cert-1", "SHA256withRSA", "RSA", 2048);
        when(leaf.getFingerprintSha256()).thenReturn(FINGERPRINT);
        managed = List.of(leaf, managedRow("cert-old", null, null, null));
        endpoint("ept_1", "a.example.com", "TLS 1.3", "TLS_AES_128_GCM_SHA256", "ACCEPTED", "REFUSED", "REFUSED",
                null, FINGERPRINT);

        Bom bom = parse(write());

        Map<String, List<String>> dependsOn = bom.getDependencies().stream().collect(Collectors.toMap(
                Dependency::getRef, d -> d.getDependencies() == null ? List.of()
                        : d.getDependencies().stream().map(Dependency::getRef).toList()));
        assertThat(dependsOn).containsEntry("cert-1",
                        List.of("algorithm/signature/SHA256withRSA", "cert-1/public-key"))
                .containsEntry("cert-1/public-key", List.of("algorithm/public-key/RSA-2048"))
                .containsEntry("cert-old", List.of("cert-old/public-key"))
                .containsEntry("protocol/ept_1", List.of("algorithm/tls-group/X25519MLKEM768", "cert-1"))
                .doesNotContainKey("cert-old/public-key");
    }

    @Test
    void bothPassesCloseTheirRowStreams() throws IOException {
        @SuppressWarnings("unchecked")
        Stream<CbomCertificateRow> first = mock(Stream.class);
        @SuppressWarnings("unchecked")
        Stream<CbomCertificateRow> second = mock(Stream.class);
        when(first.iterator()).thenReturn(List.<CbomCertificateRow>of().iterator());
        when(second.iterator()).thenReturn(List.<CbomCertificateRow>of().iterator());
        when(certificateRepository.streamCbomRowsByOrganizationId(ORG_ID)).thenReturn(first, second);

        write();

        verify(first).close();
        verify(second).close();
        verify(discoveredCertRepository, times(2)).streamCbomRowsByOrganizationId(ORG_ID);
        verify(iotCertificateRepository, times(2)).streamCbomRowsByOrganizationId(ORG_ID);
    }

    @Test
    void aFailureMidStreamLeavesTheDocumentVisiblyTruncated() {
        CbomCertificateRow poisoned = managedRow("cert-2", "SHA256withRSA", "RSA", 2048);
        when(poisoned.getCertificateXref()).thenThrow(new IllegalStateException("row read failed"));
        managed = List.of(managedRow("cert-1", "SHA256withRSA", "RSA", 2048), poisoned);
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        assertThatThrownBy(() -> service.writeCbom(ORG_ID, out)).hasMessage("row read failed");

        String partial = out.toString(StandardCharsets.UTF_8);
        assertThat(partial).contains("\"cert-1\"");
        assertThatThrownBy(() -> new JsonParser().parse(partial.getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(ParseException.class);
    }

    @Test
    void aRepositoryFailurePropagates() {
        when(certificateRepository.streamCbomRowsByOrganizationId(ORG_ID))
                .thenThrow(new RuntimeException("DB unavailable"));

        assertThatThrownBy(() -> service.writeCbom(ORG_ID, new ByteArrayOutputStream()))
                .hasMessage("DB unavailable");
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private final List<EndpointTlsTargetEntity> targets = new java.util.ArrayList<>();
    private final List<EndpointTlsCheckEntity> checks = new java.util.ArrayList<>();

    private void endpoint(String xref, String host, String tlsVersion, String suite, String pq, String tls12,
                          String otherPq, String tls12Suite, String leafFingerprint) {
        long id = targets.size() + 1;
        targets.add(EndpointTlsTargetEntity.builder().id(id).endpointXref(xref).host(host).port(443)
                .organizationId(ORG_ID).source("MANAGED").build());
        StringBuilder result = new StringBuilder("{\"outcome\":\"HANDSHAKE_COMPLETED\",\"tlsVersion\":\"")
                .append(tlsVersion).append("\",\"cipherSuite\":\"").append(suite).append("\",\"pqKeyExchange\":\"")
                .append(pq).append("\",\"tls12\":{\"acceptance\":\"").append(tls12).append('"');
        if (tls12Suite != null) result.append(",\"cipherSuite\":\"").append(tls12Suite).append('"');
        result.append('}');
        if (otherPq != null) result.append(",\"otherPqGroups\":\"").append(otherPq).append('"');
        if (leafFingerprint != null) {
            result.append(",\"certificates\":[{\"keyAlgorithm\":\"RSA\",\"keyBits\":2048,\"sha256Fingerprint\":\"")
                    .append(leafFingerprint).append("\"}]");
        }
        result.append('}');
        checks.add(EndpointTlsCheckEntity.builder().targetId(id).outcome("HANDSHAKE_COMPLETED")
                .tlsVersion(tlsVersion).resultJson(JSON.readTree(result.toString())).build());
        lenient().when(endpointTargets.findAllByOrganizationIdOrderByHostAscPortAsc(ORG_ID)).thenReturn(targets);
        lenient().when(endpointChecks.findLatestPerTarget(ORG_ID)).thenReturn(checks);
    }

    private byte[] write() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        service.writeCbom(ORG_ID, out);
        return out.toByteArray();
    }

    private static Bom parse(byte[] json) {
        try {
            return new JsonParser().parse(json);
        } catch (ParseException e) {
            throw new AssertionError(e);
        }
    }

    private static List<ParseException> validate(byte[] json) throws IOException {
        return new JsonParser().validate(json, Version.VERSION_16);
    }

    private static String colons(String hex) {
        return hex.replaceAll("(..)(?!$)", "$1:");
    }

    private static CbomCertificateRow managedRow(String xref, String signature, String publicKey, Integer keySize) {
        CbomCertificateRow row = lenientMock(CbomCertificateRow.class);
        when(row.getCertificateXref()).thenReturn(xref);
        when(row.getDomain()).thenReturn(xref + ".example.com");
        when(row.getSignatureAlgorithm()).thenReturn(signature);
        when(row.getPublicKeyAlgorithm()).thenReturn(publicKey);
        when(row.getKeySize()).thenReturn(keySize);
        when(row.getCaProvider()).thenReturn(CaProvider.LETS_ENCRYPT);
        when(row.getIssuer()).thenReturn("CN=Test CA");
        when(row.getSignatureKeySize()).thenReturn(null);
        return row;
    }

    private static CbomDiscoveredRow discoveredRow(long id, String resourceId, String keyAlgorithm) {
        CbomDiscoveredRow row = lenientMock(CbomDiscoveredRow.class);
        when(row.getId()).thenReturn(id);
        when(row.getResourceId()).thenReturn(resourceId);
        when(row.getKeyAlgorithm()).thenReturn(keyAlgorithm);
        when(row.getSignatureAlgorithm()).thenReturn("SHA256WITHRSA");
        when(row.getTargetType()).thenReturn("AWS_ACM");
        when(row.getSignatureKeySize()).thenReturn(null);
        when(row.getSerialNumber()).thenReturn("0F");
        return row;
    }

    private static CbomIotRow iotRow(String xref, String publicKey, Integer keySize, String curve) {
        CbomIotRow row = lenientMock(CbomIotRow.class);
        when(row.getCertificateXref()).thenReturn(xref);
        when(row.getCommonName()).thenReturn("sensor-" + xref);
        when(row.getPublicKeyAlgorithm()).thenReturn(publicKey);
        when(row.getKeySize()).thenReturn(keySize);
        when(row.getPublicKeyCurve()).thenReturn(curve);
        when(row.getSignatureAlgorithm()).thenReturn("SHA384withECDSA");
        when(row.getSignatureAlgorithmOid()).thenReturn("1.2.840.10045.4.3.3");
        when(row.getSignatureKeySize()).thenReturn(null);
        when(row.getFingerprintSha256()).thenReturn("cd".repeat(32));
        when(row.getKeyUsage()).thenReturn("[\"digitalSignature\"]");
        return row;
    }

    private static <T> T lenientMock(Class<T> type) {
        return mock(type, withSettings().strictness(org.mockito.quality.Strictness.LENIENT));
    }

    private static Component component(Bom bom, String bomRef) {
        return bom.getComponents().stream().filter(c -> bomRef.equals(c.getBomRef())).findFirst()
                .orElseThrow(() -> new AssertionError("no component " + bomRef + " in "
                        + bom.getComponents().stream().map(Component::getBomRef).toList()));
    }

    private static AlgorithmProperties algorithm(Bom bom, String bomRef) {
        return component(bom, bomRef).getCryptoProperties().getAlgorithmProperties();
    }

    private static List<Component> ofType(Bom bom, AssetType type) {
        return bom.getComponents() == null ? List.of() : bom.getComponents().stream()
                .filter(c -> c.getCryptoProperties().getAssetType() == type).toList();
    }

    private static Map<String, String> properties(Component component) {
        return component.getProperties().stream()
                .collect(Collectors.toMap(p -> p.getName(), p -> p.getValue()));
    }
}
