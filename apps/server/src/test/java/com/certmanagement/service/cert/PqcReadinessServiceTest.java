// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cert;

import com.certmanagement.dto.pqc.PqcReadinessReport;
import com.certmanagement.dto.pqc.PqcReadinessReport.CertDetail;
import com.certmanagement.dto.pqc.PqcReadinessReport.HndlRisk;
import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.dto.pqc.PqcReadinessReport.ActionKind;
import com.certmanagement.dto.pqc.PqcReadinessReport.Priority;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository.PqcIotAlgorithmCount;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository.PqcIotRow;
import com.certmanagement.repository.CertificateRepository;
import com.certmanagement.repository.CertificateRepository.PqcAlgorithmCount;
import com.certmanagement.repository.CertificateRepository.PqcCertificateRow;
import com.certmanagement.repository.CertificateRepository.PqcHndlRow;
import com.certmanagement.repository.DiscoveredCertRepository;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredAlgorithmCount;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredHndlRow;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredRow;
import com.certmanagement.service.cbom.InventoryAlgorithms;
import com.certmanagement.service.cbom.HndlEndpoints;
import com.certmanagement.service.cbom.PqcReadinessService;
import com.certmanagement.service.cbom.pqc.HndlAssessor;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Endpoint;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;

import java.io.StringWriter;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PqcReadinessServiceTest {

    @Mock
    private CertificateRepository certificateRepository;

    @Mock
    private DiscoveredCertRepository discoveredCertRepository;

    @Mock
    private IotDeviceCertificateRepository iotCertificateRepository;

    @Mock
    private HndlEndpoints hndlEndpoints;

    @InjectMocks
    private PqcReadinessService pqcReadinessService;

    @BeforeEach
    void noEndpointResults() {
        lenient().when(hndlEndpoints.forOrganization(anyLong())).thenReturn(HndlAssessor.NONE);
    }

    private void endpoints(Endpoint... endpoints) {
        when(hndlEndpoints.forOrganization(1L)).thenReturn(new HndlAssessor(List.of(endpoints)));
    }

    // -------------------------------------------------------------------------
    // classify() — a key alone, as endpoint checks use it (full table: QuantumClassifierTest)
    // -------------------------------------------------------------------------

    @ParameterizedTest(name = "RSA keySize={0} → {1}")
    @CsvSource({
        "1024, DISALLOWED_NOW",
        "2048, DEPRECATED_2030",
        "3072, DEPRECATED_2030",
        "4096, DEPRECATED_2030",
    })
    void classify_rsa_byKeySize(int keySize, QuantumStatus expected) {
        assertThat(pqcReadinessService.classify("RSA", keySize, null)).isEqualTo(expected);
    }

    @Test
    void classify_rsa_nullKeySize_isDeprecatedButNotCountedAs2048() {
        assertThat(pqcReadinessService.classify("RSA", null, null)).isEqualTo(QuantumStatus.DEPRECATED_2030);
    }

    @ParameterizedTest(name = "EC keySize={0} curve={1} → {2}")
    @CsvSource({
        "256,  prime256v1, DEPRECATED_2030",
        "384,  secp384r1,  DEPRECATED_2030",
        "521,  secp521r1,  DEPRECATED_2030",
        "224,  secp224r1,  DEPRECATED_2030",
        ",     secp384r1,  DEPRECATED_2030",
        ",     P-384,      DEPRECATED_2030",
        ",     1.3.132.0.34, DEPRECATED_2030",
        ",     secp192r1,  DISALLOWED_NOW",
        "192,  ,           DISALLOWED_NOW",
        ",     ,           DEPRECATED_2030",
    })
    void classify_ec_byCurve(Integer keySize, String curve, QuantumStatus expected) {
        assertThat(pqcReadinessService.classify("EC", keySize, curve)).isEqualTo(expected);
    }

    @ParameterizedTest(name = "algo={0} → {1}")
    @CsvSource({
        "ML-DSA,     PQC_COMPLIANT",
        "ML-DSA-44,  PQC_COMPLIANT",
        "ML-DSA-65,  PQC_COMPLIANT",
        "ML-DSA-87,  PQC_COMPLIANT",
        "ML-KEM,     PQC_COMPLIANT",
        "SLH-DSA,    PQC_COMPLIANT",
        "LMS,        PQC_COMPLIANT",
        "XMSS,       UNKNOWN",
        "FALCON,     PQC_DRAFT",
        "FN-DSA,     PQC_DRAFT",
        "HELMS,      UNKNOWN",
        "ED25519,    DEPRECATED_2030",
        "ED448,      DEPRECATED_2030",
        "X25519,     DEPRECATED_2030",
        "RSASSA-PSS, DEPRECATED_2030",
        "DSA,        DISALLOWED_NOW",
    })
    void classify_byName(String algo, QuantumStatus expected) {
        assertThat(pqcReadinessService.classify(algo, null, null)).isEqualTo(expected);
    }

    @Test
    void classify_nullAlgorithm_isUnknown() {
        assertThat(pqcReadinessService.classify(null, 2048, null)).isEqualTo(QuantumStatus.UNKNOWN);
    }

    // -------------------------------------------------------------------------
    // HNDL risk, from the endpoint checks of the certificate's names
    // -------------------------------------------------------------------------

    @Test
    void certificates_anEcdsaCertificateOnAClassicalEndpointIsHighWithMlKemAdvice() {
        endpoints(new Endpoint("shop.example.com", true, false, false));
        Pageable page = PageRequest.of(0, 1);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page)).thenReturn(new PageImpl<>(List.of(
                row("cert-1", null, "shop.example.com", "SHA256withECDSA", "EC", 256, "prime256v1",
                        "digitalSignature"))));

        CertDetail detail = pqcReadinessService.certificates(1L, null, page).getContent().get(0);

        assertThat(detail.hndlRisk()).isEqualTo(HndlRisk.HIGH);
        assertThat(detail.remediationAdvice())
                .contains("shop.example.com negotiates only a classical key exchange")
                .contains("Enable hybrid ML-KEM key exchange (X25519MLKEM768, FIPS 203)");
    }

    @Test
    void certificates_anRsaCertificateOnAHybridEndpointIsLow() {
        endpoints(new Endpoint("api.example.com", true, true, false));
        Pageable page = PageRequest.of(0, 1);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page)).thenReturn(new PageImpl<>(List.of(
                row("cert-1", null, "api.example.com", "SHA256withRSA", "RSA", 2048, null,
                        "digitalSignature, keyEncipherment"))));

        CertDetail detail = pqcReadinessService.certificates(1L, null, page).getContent().get(0);

        assertThat(detail.hndlRisk()).isEqualTo(HndlRisk.LOW);
        assertThat(detail.remediationAdvice()).doesNotContain("Harvest Now Decrypt Later");
    }

    @Test
    void certificates_anRsaCertificateUsedForTls12KeyTransportIsHighEvenOnAHybridEndpoint() {
        endpoints(new Endpoint("api.example.com", true, true, true));
        Pageable page = PageRequest.of(0, 1);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page)).thenReturn(new PageImpl<>(List.of(
                row("cert-1", null, "api.example.com", "SHA256withRSA", "RSA", 2048, null, "keyEncipherment"))));

        CertDetail detail = pqcReadinessService.certificates(1L, null, page).getContent().get(0);

        assertThat(detail.hndlRisk()).isEqualTo(HndlRisk.HIGH);
        assertThat(detail.remediationAdvice()).contains("Turn off the TLS_RSA cipher suites");
    }

    @Test
    void certificates_aCertificateWhoseHostWasNeverCheckedIsUnknownWithAdviceToAddIt() {
        Pageable page = PageRequest.of(0, 1);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page)).thenReturn(new PageImpl<>(List.of(
                row("cert-1", null, "intranet.example.com", "SHA256withRSA", "RSA", 2048, null, "keyEncipherment"))));

        CertDetail detail = pqcReadinessService.certificates(1L, null, page).getContent().get(0);

        assertThat(detail.hndlRisk()).isEqualTo(HndlRisk.UNKNOWN);
        assertThat(detail.remediationAdvice()).contains("Add the host on the Endpoints tab");
    }

    @Test
    void summary_highHndlRisk_countsManagedAndDiscoveredCertsOnClassicalEndpoints() {
        endpoints(new Endpoint("shop.example.com", true, false, false), new Endpoint("api.example.com", true, true, false),
                new Endpoint("a.lab.example.com", true, false, false));
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of());
        when(certificateRepository.streamPqcHndlRowsByOrganizationId(1L)).thenReturn(Stream.of(
                hndlRow("shop.example.com", null, "EC", null),
                hndlRow("api.example.com", null, "RSA", "keyEncipherment"),
                hndlRow("old.example.com", new String[] {"www.shop.example.com", "shop.example.com"}, "RSA", null),
                hndlRow("unchecked.example.com", null, "EC", null)));
        when(discoveredCertRepository.streamPqcHndlRowsByOrganizationId(1L)).thenReturn(Stream.of(
                discoveredHndlRow("*.lab.example.com", "RSA_2048")));

        assertThat(pqcReadinessService.summary(1L).summary().highHndlRisk()).isEqualTo(3);
    }

    @Test
    void summary_withoutEndpointResultsSkipsTheHndlScan() {
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                count("RSA", 2048, null, "keyEncipherment", 5)));

        assertThat(pqcReadinessService.summary(1L).summary().highHndlRisk()).isZero();
        verify(certificateRepository, never()).streamPqcHndlRowsByOrganizationId(any());
    }

    // -------------------------------------------------------------------------
    // summary() — counters and algorithm groups from the aggregate rows
    // -------------------------------------------------------------------------

    @Test
    void summary_mixedAlgorithms_countsEveryRowByItsClassification() {
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                count("RSA", 2048, null, null, 3),
                count("EC", 384, "secp384r1", null, 2),
                count("ML-DSA", null, null, null, 1),
                count(null, null, null, null, 4)));

        PqcReadinessReport report = pqcReadinessService.summary(1L);

        assertThat(report.summary().total()).isEqualTo(10);
        assertThat(report.summary().deprecated2030()).isEqualTo(5);
        assertThat(report.summary().disallowed2035()).isZero();
        // The ML-DSA key has no recorded signature, so it is not counted as compliant.
        assertThat(report.summary().pqcCompliant()).isZero();
        assertThat(report.summary().unknown()).isEqualTo(5);
        assertThat(report.summary().highHndlRisk()).isZero();
    }

    @Test
    void summary_mergesRowsThatDifferOnlyByKeyUsageIntoOneAlgorithmGroup() {
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                count("RSA", 2048, null, "keyEncipherment", 5),
                count("RSA", 2048, null, "digitalSignature", 2),
                count("EC", 256, "prime256v1", null, 1)));

        List<PqcReadinessReport.AlgorithmGroup> groups = pqcReadinessService.summary(1L).algorithms();

        assertThat(groups).hasSize(2);
        assertThat(groups.get(0).publicKeyAlgorithm()).isEqualTo("RSA");
        assertThat(groups.get(0).keySize()).isEqualTo(2048);
        assertThat(groups.get(0).certificates()).isEqualTo(7);
        assertThat(groups.get(0).quantumStatus()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        assertThat(groups.get(0).deprecationYear()).isEqualTo(2030);
        assertThat(groups.get(0).disallowedYear()).isEqualTo(2035);
        assertThat(groups.get(1).curve()).isEqualTo("prime256v1");
        assertThat(groups.get(1).quantumStatus()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        assertThat(groups.get(1).deprecationYear()).isEqualTo(2030);
    }

    @Test
    void summary_noCertificates_isEmpty() {
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of());

        PqcReadinessReport report = pqcReadinessService.summary(1L);

        assertThat(report.summary().total()).isZero();
        assertThat(report.algorithms()).isEmpty();
    }

    // -------------------------------------------------------------------------
    // certificates() — paged details
    // -------------------------------------------------------------------------

    @Test
    void certificates_withoutStatusFilter_pagesEveryRow() {
        endpoints(new Endpoint("cert-1.example.com", true, false, false));
        Pageable page = PageRequest.of(0, 2);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page)).thenReturn(new PageImpl<>(
                List.of(row("cert-1", "my.domain.com", "cert-1.example.com", "SHA256withRSA", "RSA", 2048, null, "keyEncipherment"),
                        row("cert-2", null, "cert-2.example.com", "ML-DSA-65", "ML-DSA", null, null, null)),
                page, 5));

        Page<CertDetail> details = pqcReadinessService.certificates(1L, null, page);

        assertThat(details.getTotalElements()).isEqualTo(5);
        CertDetail rsa = details.getContent().get(0);
        assertThat(rsa.commonName()).isEqualTo("my.domain.com");
        assertThat(rsa.publicKeyAlgorithm()).isEqualTo("RSA");
        assertThat(rsa.quantumStatus()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        assertThat(rsa.hndlRisk()).isEqualTo(HndlRisk.HIGH);
        assertThat(rsa.deprecationYear()).isEqualTo(2030);
        assertThat(rsa.disallowedYear()).isEqualTo(2035);
        assertThat(rsa.complianceRef()).contains("NIST IR 8547");
        assertThat(rsa.remediationAdvice()).containsIgnoringCase("Harvest Now Decrypt Later");
        CertDetail pqc = details.getContent().get(1);
        assertThat(pqc.commonName()).isEqualTo("cert-2.example.com");
        assertThat(pqc.quantumStatus()).isEqualTo(QuantumStatus.PQC_COMPLIANT);
        assertThat(pqc.hndlRisk()).isEqualTo(HndlRisk.UNKNOWN);
        assertThat(pqc.deprecationYear()).isNull();
        assertThat(pqc.disallowedYear()).isNull();
        assertThat(pqc.complianceRef()).isNull();
        assertThat(pqc.remediationAdvice()).isNotBlank();
    }

    @Test
    void certificates_displayNameFallsBackToXref() {
        Pageable page = PageRequest.of(0, 1);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page)).thenReturn(new PageImpl<>(
                List.of(row("cert-1", null, null, null, null, null, null, null))));

        CertDetail detail = pqcReadinessService.certificates(1L, null, page).getContent().get(0);

        assertThat(detail.commonName()).isEqualTo("cert-1");
        assertThat(detail.quantumStatus()).isEqualTo(QuantumStatus.UNKNOWN);
    }

    @Test
    void certificates_withStatusFilter_restrictsToMatchingAlgorithmKeys() {
        Pageable page = PageRequest.of(0, 15);
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                count("RSA", 2048, null, "keyEncipherment", 5),
                count("RSA", 2048, null, "digitalSignature", 2),
                count("EC", 224, "secp224r1", null, 1),
                count("EC", 384, "secp384r1", null, 1),
                count(null, null, null, null, 1)));
        when(certificateRepository.findPqcRowsByOrganizationId(1L,
                List.of("RSA|2048||||||||", "EC|224|secp224r1|||||||", "EC|384|secp384r1|||||||"), page))
                .thenReturn(new PageImpl<>(List.of(
                        row("cert-1", null, "a.example.com", "SHA256withRSA", "RSA", 2048, null, null))));

        Page<CertDetail> details = pqcReadinessService.certificates(1L, QuantumStatus.DEPRECATED_2030, page);

        assertThat(details.getContent()).extracting(CertDetail::certificateXref).containsExactly("cert-1");
    }

    @Test
    void certificates_withStatusFilter_unknownMatchesTheNullAlgorithmKey() {
        Pageable page = PageRequest.of(0, 15);
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                count("RSA", 2048, null, null, 5),
                count(null, null, null, null, 1)));
        when(certificateRepository.findPqcRowsByOrganizationId(1L, List.of("|||||||||"), page)).thenReturn(Page.empty(page));

        pqcReadinessService.certificates(1L, QuantumStatus.UNKNOWN, page);

        verify(certificateRepository).findPqcRowsByOrganizationId(1L, List.of("|||||||||"), page);
    }

    @Test
    void certificates_withStatusFilterNothingMatches_returnsEmptyPageWithoutQuerying() {
        Pageable page = PageRequest.of(0, 15);
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                count("RSA", 2048, null, null, 5)));

        Page<CertDetail> details = pqcReadinessService.certificates(1L, QuantumStatus.PQC_COMPLIANT, page);

        assertThat(details).isEmpty();
        verify(certificateRepository, never()).findPqcRowsByOrganizationId(any(), any(), any());
    }

    // -------------------------------------------------------------------------
    // Discovered certificates
    // -------------------------------------------------------------------------

    @ParameterizedTest(name = "{0} -> {1} {2} {3}")
    @CsvSource({
        "EC-256,        EC,      256,  ",
        "RSA-2048,      RSA,     2048, ",
        "RSA_4096,      RSA,     4096, ",
        "EC_prime256v1, EC,      ,     prime256v1",
        "RSA-HSM,       RSA,     ,     ",
        "Ed25519,       Ed25519, ,     ",
    })
    void parseDiscoveredKey_readsEveryDiscoveryFormat(String raw, String algorithm, Integer keySize, String curve) {
        assertThat(InventoryAlgorithms.parseDiscoveredKey(raw))
                .isEqualTo(new InventoryAlgorithms.KeyParts(algorithm, keySize, curve));
    }

    @Test
    void summary_addsDiscoveredCertsToTheManagedOnes() {
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                count("EC", 256, null, null, 2)));
        when(discoveredCertRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                discoveredCount("EC-256", "keyAgreement", 1),
                discoveredCount("RSA_2048", null, 3),
                discoveredCount(null, null, 1)));

        PqcReadinessReport report = pqcReadinessService.summary(1L);

        assertThat(report.summary().total()).isEqualTo(7);
        assertThat(report.summary().disallowed2035()).isZero();
        assertThat(report.summary().deprecated2030()).isEqualTo(6);
        assertThat(report.summary().unknown()).isEqualTo(1);
        assertThat(report.algorithms()).extracting(PqcReadinessReport.AlgorithmGroup::certificates)
                .containsExactly(3L, 3L, 1L);
    }

    @Test
    void certificates_fillsThePageAfterTheManagedRowsWithDiscoveredOnes() {
        Pageable page = PageRequest.of(1, 2);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page)).thenReturn(new PageImpl<>(
                List.of(row("m3", null, "m3.example.com", null, "RSA", 2048, null, null)), page, 3));
        when(discoveredCertRepository.countPqcRowsByOrganizationId(1L, null)).thenReturn(4L);
        when(discoveredCertRepository.findPqcRowsByOrganizationId(eq(1L), isNull(), any()))
                .thenReturn(List.of(discoveredRow("k8s/d1", null, "CN=d1.example.com, O=Lab", "EC-256")));

        Page<CertDetail> details = pqcReadinessService.certificates(1L, null, page);

        assertThat(details.getTotalElements()).isEqualTo(7);
        assertThat(details.getContent()).extracting(CertDetail::certificateXref, CertDetail::commonName,
                        CertDetail::source)
                .containsExactly(tuple("m3", "m3.example.com", "MANAGED"),
                        tuple("k8s/d1", "d1.example.com", "DISCOVERED"));
        CertDetail discovered = details.getContent().get(1);
        assertThat(discovered.publicKeyAlgorithm()).isEqualTo("EC");
        assertThat(discovered.keySize()).isEqualTo(256);
        assertThat(discovered.quantumStatus()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        verify(discoveredCertRepository).findPqcRowsByOrganizationId(1L, null,
                PageRequest.of(0, 1, Sort.by(Sort.Direction.DESC, "createdAt").and(Sort.by("id"))));
    }

    @Test
    void certificates_pastTheManagedRowsReadsDiscoveredFromTheRightOffset() {
        Pageable page = PageRequest.of(2, 2);
        Sort order = Sort.by(Sort.Direction.DESC, "createdAt").and(Sort.by("id"));
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page))
                .thenReturn(new PageImpl<>(List.of(), page, 3));
        when(discoveredCertRepository.countPqcRowsByOrganizationId(1L, null)).thenReturn(4L);
        when(discoveredCertRepository.findPqcRowsByOrganizationId(1L, null, PageRequest.of(0, 2, order)))
                .thenReturn(List.of(discoveredRow("d1", "d1", null, null), discoveredRow("d2", "d2", null, null)));
        when(discoveredCertRepository.findPqcRowsByOrganizationId(1L, null, PageRequest.of(1, 2, order)))
                .thenReturn(List.of(discoveredRow("d3", "d3", null, null), discoveredRow("d4", "d4", null, null)));

        Page<CertDetail> details = pqcReadinessService.certificates(1L, null, page);

        assertThat(details.getContent()).extracting(CertDetail::certificateXref).containsExactly("d2", "d3");
        assertThat(details.getTotalElements()).isEqualTo(7);
    }

    @Test
    void certificates_withStatusFilter_matchesDiscoveredRawKeyAlgorithms() {
        Pageable page = PageRequest.of(0, 15);
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of());
        when(discoveredCertRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                discoveredCount("EC-256", null, 1),
                discoveredCount("RSA_2048", null, 1),
                discoveredCount(null, null, 1)));
        when(discoveredCertRepository.countPqcRowsByOrganizationId(1L, List.of("|||||||"))).thenReturn(1L);
        when(discoveredCertRepository.findPqcRowsByOrganizationId(eq(1L), eq(List.of("|||||||")), any()))
                .thenReturn(List.of(discoveredRow("kv/x", "x.example.com", null, null)));

        Page<CertDetail> details = pqcReadinessService.certificates(1L, QuantumStatus.UNKNOWN, page);

        assertThat(details.getContent()).extracting(CertDetail::certificateXref).containsExactly("kv/x");
        verify(certificateRepository, never()).findPqcRowsByOrganizationId(any(), any(), any());
    }

    @Test
    void summary_readsTheOidAndSignatureColumnsAgentsSendFromVersion2() {
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                new Managed("ML-DSA", null, null, "2.16.840.1.101.3.4.3.18", "ML-DSA-65", null, "ML-DSA-65",
                        "2.16.840.1.101.3.4.3.18", null, null, 2, null, null, null),
                new Managed("RSA", 4096, null, "1.2.840.113549.1.1.1", null, null, "SHA1withRSA",
                        "1.2.840.113549.1.1.5", "SHA-1", null, 1, null, null, null),
                new Managed(null, null, null, "2.16.840.1.114027.80.9.1.8", null, null, null,
                        "2.16.840.1.114027.80.9.1.8", null, null, 1,
                        null, null, null),
                new Managed("Falcon", null, null, "1.3.9999.3.11", null, null, "Falcon-512", "1.3.9999.3.11", null, null, 1,
                        null, null, null)));
        when(discoveredCertRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                new Discovered("ML-DSA", "2.16.840.1.101.3.4.3.18", "ML-DSA-65", null, null, "ML-DSA-65", null,
                        null, 3, null, null, null)));

        PqcReadinessReport report = pqcReadinessService.summary(1L);

        assertThat(report.summary().total()).isEqualTo(8);
        assertThat(report.summary().pqcCompliant()).isEqualTo(5);
        assertThat(report.summary().disallowedNow()).isEqualTo(1);
        assertThat(report.summary().hybridComposite()).isEqualTo(1);
        assertThat(report.summary().pqcDraft()).isEqualTo(1);
        assertThat(report.algorithms())
                .extracting(PqcReadinessReport.AlgorithmGroup::publicKeyAlgorithm,
                        PqcReadinessReport.AlgorithmGroup::quantumStatus, PqcReadinessReport.AlgorithmGroup::certificates)
                .containsExactly(
                        tuple("ML-DSA-65", QuantumStatus.PQC_COMPLIANT, 5L),
                        tuple("RSA", QuantumStatus.DISALLOWED_NOW, 1L),
                        tuple("Composite ML-DSA-65", QuantumStatus.HYBRID_COMPOSITE, 1L),
                        tuple("Falcon-512", QuantumStatus.PQC_DRAFT, 1L));
    }

    @Test
    void certificates_explainAPostQuantumKeyUnderAClassicalSignature() {
        Pageable page = PageRequest.of(0, 1);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page)).thenReturn(new PageImpl<>(List.of(
                new Managed("ML-DSA", null, null, "2.16.840.1.101.3.4.3.18", "ML-DSA-65", null, "SHA256withRSA",
                        "1.2.840.113549.1.1.11", "SHA-256", "digitalSignature", 1, "cert-1", "a.example.com", null))));

        CertDetail detail = pqcReadinessService.certificates(1L, null, page).getContent().get(0);

        assertThat(detail.publicKeyAlgorithm()).isEqualTo("ML-DSA-65");
        assertThat(detail.quantumStatus()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        assertThat(detail.remediationAdvice()).contains("issuer signed the certificate with a quantum-vulnerable");
    }

    @Test
    void certificates_anRsaKeyOfUnknownSizeSaysItMayAlreadyBeDisallowed() {
        Pageable page = PageRequest.of(0, 1);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page)).thenReturn(new PageImpl<>(List.of(
                row("cert-1", null, "a.example.com", "SHA256withRSA", "RSA", null, null, null))));

        CertDetail detail = pqcReadinessService.certificates(1L, null, page).getContent().get(0);

        assertThat(detail.quantumStatus()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        assertThat(detail.remediationAdvice()).contains("key size is not recorded");
    }

    // -------------------------------------------------------------------------
    // IoT device certificates
    // -------------------------------------------------------------------------

    @Test
    void summary_addsIotDeviceCertificatesToTheManagedAndDiscoveredOnes() {
        when(certificateRepository.countPqcAlgorithmsByOrganizationId(1L))
                .thenReturn(List.of(count("RSA", 2048, null, "digitalSignature", 2)));
        when(discoveredCertRepository.countPqcAlgorithmsByOrganizationId(1L))
                .thenReturn(List.of(discoveredCount("EC-256", null, 1)));
        when(iotCertificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                new Iot("RSA", 2048, null, "SHA256withRSA", "1.2.840.113549.1.1.11",
                        "[\"digitalSignature\",\"keyEncipherment\"]", 3, null, null, null),
                new Iot("RSA", 1024, null, "SHA1withRSA", null, "[]", 1, null, null, null)));

        PqcReadinessReport report = pqcReadinessService.summary(1L);

        assertThat(report.summary().total()).isEqualTo(7);
        assertThat(report.summary().deprecated2030()).isEqualTo(6);
        assertThat(report.summary().disallowedNow()).isEqualTo(1);
        assertThat(report.summary().highHndlRisk()).as("no endpoint rates a device certificate").isZero();
    }

    @Test
    void certificates_listIotDeviceCertificatesAfterTheDiscoveredOnes() {
        Pageable page = PageRequest.of(0, 4);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page)).thenReturn(new PageImpl<>(
                List.of(row("m1", null, "m1.example.com", null, "RSA", 2048, null, null)), page, 1));
        when(discoveredCertRepository.countPqcRowsByOrganizationId(1L, null)).thenReturn(1L);
        when(discoveredCertRepository.findPqcRowsByOrganizationId(eq(1L), isNull(), any()))
                .thenReturn(List.of(discoveredRow("k8s/d1", "d1.example.com", null, "EC-256")));
        when(iotCertificateRepository.countPqcRowsByOrganizationId(1L, null)).thenReturn(2L);
        when(iotCertificateRepository.findPqcRowsByOrganizationId(1L, null, PageRequest.of(0, 2, Sort.by("id"))))
                .thenReturn(List.of(new Iot("EC", 256, "secp256r1", "SHA256withECDSA", null, "[\"digitalSignature\"]",
                        1, "iot-1", null, "CN=sensor-17, O=Plant"), iotRow("iot-2")));

        Page<CertDetail> details = pqcReadinessService.certificates(1L, null, page);

        assertThat(details.getTotalElements()).isEqualTo(4);
        assertThat(details.getContent()).extracting(CertDetail::certificateXref, CertDetail::commonName,
                        CertDetail::source, CertDetail::quantumStatus)
                .containsExactly(tuple("m1", "m1.example.com", "MANAGED", QuantumStatus.DEPRECATED_2030),
                        tuple("k8s/d1", "d1.example.com", "DISCOVERED", QuantumStatus.DEPRECATED_2030),
                        tuple("iot-1", "sensor-17", "IOT", QuantumStatus.DEPRECATED_2030),
                        tuple("iot-2", "sensor-iot-2", "IOT", QuantumStatus.DEPRECATED_2030));
        assertThat(details.getContent().get(2).curve()).isEqualTo("secp256r1");
    }

    @Test
    void certificates_pastTheDiscoveredRowsReadsIotFromTheRightOffset() {
        Pageable page = PageRequest.of(1, 2);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page))
                .thenReturn(new PageImpl<>(List.of(), page, 1));
        when(discoveredCertRepository.countPqcRowsByOrganizationId(1L, null)).thenReturn(1L);
        when(iotCertificateRepository.countPqcRowsByOrganizationId(1L, null)).thenReturn(3L);
        when(iotCertificateRepository.findPqcRowsByOrganizationId(1L, null, PageRequest.of(0, 2, Sort.by("id"))))
                .thenReturn(List.of(iotRow("i1"), iotRow("i2")));

        Page<CertDetail> details = pqcReadinessService.certificates(1L, null, page);

        assertThat(details.getTotalElements()).isEqualTo(5);
        assertThat(details.getContent()).extracting(CertDetail::certificateXref, CertDetail::commonName,
                        CertDetail::source)
                .containsExactly(tuple("i1", "sensor-i1", "IOT"), tuple("i2", "sensor-i2", "IOT"));
        verify(discoveredCertRepository, never()).findPqcRowsByOrganizationId(any(), any(), any());
    }

    @Test
    void certificates_withStatusFilter_matchesIotRows() {
        Pageable page = PageRequest.of(0, 15);
        when(iotCertificateRepository.countPqcAlgorithmsByOrganizationId(1L)).thenReturn(List.of(
                new Iot("RSA", 1024, null, "SHA256withRSA", null, "[]", 1, null, null, null),
                new Iot("RSA", 2048, null, "SHA256withRSA", null, "[]", 4, null, null, null)));
        when(iotCertificateRepository.countPqcRowsByOrganizationId(1L, List.of("RSA|1024||SHA256withRSA||")))
                .thenReturn(1L);
        when(iotCertificateRepository.findPqcRowsByOrganizationId(eq(1L), eq(List.of("RSA|1024||SHA256withRSA||")),
                any())).thenReturn(List.of(iotRow("weak")));

        Page<CertDetail> details = pqcReadinessService.certificates(1L, QuantumStatus.DISALLOWED_NOW, page);

        assertThat(details.getContent()).extracting(CertDetail::certificateXref).containsExactly("weak");
        verify(certificateRepository, never()).findPqcRowsByOrganizationId(any(), any(), any());
    }

    // -------------------------------------------------------------------------
    // Per-certificate action, deadline and priority
    // -------------------------------------------------------------------------

    @Test
    void certificates_aClassicalHostGetsTheKeyExchangeFixAndAHybridOneTheSignatureFix() {
        endpoints(new Endpoint("kex.example.com", true, false, false),
                new Endpoint("sig.example.com", true, true, false));
        Pageable page = PageRequest.of(0, 2);
        when(certificateRepository.findPqcRowsByOrganizationId(1L, null, page)).thenReturn(new PageImpl<>(List.of(
                row("kex", null, "kex.example.com", "SHA256withRSA", "RSA", 2048, null,
                        "digitalSignature, keyEncipherment"),
                row("sig", null, "sig.example.com", "SHA256withECDSA", "EC", 256, "secp256r1",
                        "digitalSignature"))));

        List<CertDetail> details = pqcReadinessService.certificates(1L, null, page).getContent();

        CertDetail keyExchange = details.get(0);
        CertDetail signature = details.get(1);
        assertThat(keyExchange.action().kind()).isEqualTo(ActionKind.MIGRATE_KEY_EXCHANGE);
        assertThat(keyExchange.action().priority()).isEqualTo(Priority.HIGH);
        assertThat(keyExchange.action().deadline()).isEqualTo("2030-12-31");
        assertThat(keyExchange.action().federalDeadline()).isEqualTo("2030-12-31");
        assertThat(keyExchange.action().federalReference()).contains("key establishment");
        assertThat(keyExchange.remediationAdvice()).startsWith("Key-exchange fix.")
                .contains("ML-KEM").contains("X25519MLKEM768").contains("Harvest Now Decrypt Later");

        assertThat(signature.action().kind()).isEqualTo(ActionKind.MIGRATE_SIGNATURE);
        assertThat(signature.action().priority()).isEqualTo(Priority.MEDIUM);
        assertThat(signature.action().deadline()).isEqualTo("2030-12-31");
        assertThat(signature.action().federalDeadline()).isEqualTo("2031-12-31");
        assertThat(signature.remediationAdvice()).startsWith("Certificate signature fix.")
                .contains("ML-DSA").contains("hosts negotiate a hybrid").doesNotContain("Harvest Now Decrypt Later");
        assertThat(signature.remediationAdvice()).isNotEqualTo(keyExchange.remediationAdvice());
        assertThat(keyExchange.hndlRisk()).isEqualTo(HndlRisk.HIGH);
        assertThat(signature.hndlRisk()).isEqualTo(HndlRisk.LOW);
    }

    @Test
    void writeCsv_writesEveryRowOfTheListWithItsActionUnderTheHeader() throws Exception {
        when(certificateRepository.findPqcRowsByOrganizationId(eq(1L), isNull(), any()))
                .thenAnswer(call -> {
                    Pageable asked = call.getArgument(2);
                    return asked.getPageNumber() == 0
                            ? new PageImpl<>(List.of(row("kex", null, "=cmd|' /C calc'!A0", "SHA256withRSA", "RSA",
                                    2048, null, "keyEncipherment")), asked, 1)
                            : new PageImpl<>(List.of(), asked, 1);
                });
        when(iotCertificateRepository.countPqcRowsByOrganizationId(1L, null)).thenReturn(1L);
        when(iotCertificateRepository.findPqcRowsByOrganizationId(eq(1L), isNull(), any()))
                .thenReturn(List.of(iotRow("i1")));
        StringWriter out = new StringWriter();

        AtomicLong announced = new AtomicLong(-1);

        long written = pqcReadinessService.writeCsv(1L, out, announced::set);

        List<String> lines = out.toString().lines().toList();
        assertThat(written).isEqualTo(2);
        assertThat(announced).hasValue(2);
        assertThat(lines).hasSize(3);
        assertThat(lines.get(0)).isEqualTo(String.join(",", PqcReadinessService.CSV_HEADER));
        assertThat(lines.get(1)).startsWith("MANAGED,kex,'=cmd|' /C calc'!A0,DEPRECATED_2030,MIGRATE_KEY_EXCHANGE,"
                + "HIGH,2030-12-31,");
        assertThat(lines.get(2)).startsWith("IOT,i1,sensor-i1,DEPRECATED_2030,MIGRATE_SIGNATURE,MEDIUM,2030-12-31,");
        int hndl = PqcReadinessService.CSV_HEADER.indexOf("hndlRisk");
        assertThat(cells(lines.get(1))[hndl]).as("no endpoint check for this name").isEqualTo("UNKNOWN");
        assertThat(cells(lines.get(2))[hndl]).isEqualTo("UNKNOWN");
        int key = PqcReadinessService.CSV_HEADER.indexOf("keyStatus");
        assertThat(cells(lines.get(1))[key]).isEqualTo("DEPRECATED_2030");
        assertThat(cells(lines.get(1))[PqcReadinessService.CSV_HEADER.indexOf("signatureStatus")])
                .isEqualTo("DEPRECATED_2030");
        assertThat(out.toString()).contains("\r\n");
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static PqcHndlRow hndlRow(String domain, String[] sanDomains, String publicKeyAlgorithm, String keyUsage) {
        return new PqcHndlRow() {
            @Override public String getDomain() { return domain; }
            @Override public String[] getSanDomains() { return sanDomains; }
            @Override public String getPublicKeyAlgorithm() { return publicKeyAlgorithm; }
            @Override public String getPublicKeyAlgorithmOid() { return null; }
            @Override public String getKeyUsage() { return keyUsage; }
        };
    }

    private static PqcDiscoveredHndlRow discoveredHndlRow(String domain, String keyAlgorithm) {
        return new PqcDiscoveredHndlRow() {
            @Override public String getFingerprintSha256() { return null; }
            @Override public String getDomain() { return domain; }
            @Override public String[] getSanDomains() { return null; }
            @Override public String getKeyAlgorithm() { return keyAlgorithm; }
            @Override public String getPublicKeyAlgorithmOid() { return null; }
            @Override public String getKeyUsage() { return null; }
        };
    }

    private static PqcDiscoveredAlgorithmCount discoveredCount(String keyAlgorithm, String keyUsage, long count) {
        return new Discovered(keyAlgorithm, null, null, null, null, null, null, keyUsage, count, null, null, null);
    }

    private static PqcDiscoveredRow discoveredRow(String resourceId, String domain, String subjectDn,
                                                  String keyAlgorithm) {
        return new Discovered(keyAlgorithm, null, null, null, null, null, null, null, 1, resourceId, domain, subjectDn);
    }

    private static PqcAlgorithmCount count(String algorithm, Integer keySize, String curve, String keyUsage, long count) {
        return new Managed(algorithm, keySize, curve, null, null, null, null, null, null, keyUsage, count,
                null, null, null);
    }

    private static PqcCertificateRow row(String xref, String commonName, String domain, String sigAlg,
                                         String pubKeyAlg, Integer keySize, String curve, String keyUsage) {
        return new Managed(pubKeyAlg, keySize, curve, null, null, null, sigAlg, null, null, keyUsage, 1,
                xref, commonName, domain);
    }

    /** A managed row as the repository projects it. */
    record Managed(String publicKeyAlgorithm, Integer keySize, String curve, String publicKeyAlgorithmOid,
                   String publicKeyParameterSet, String curveName, String signatureAlgorithm,
                   String signatureAlgorithmOid, String signatureHash, String keyUsage, long count,
                   String certificateXref, String commonName, String domain)
            implements PqcAlgorithmCount, PqcCertificateRow {
        @Override public String getPublicKeyAlgorithm() { return publicKeyAlgorithm; }
        @Override public Integer getKeySize() { return keySize; }
        @Override public String getCurve() { return curve; }
        @Override public String getPublicKeyAlgorithmOid() { return publicKeyAlgorithmOid; }
        @Override public String getPublicKeyParameterSet() { return publicKeyParameterSet; }
        @Override public String getCurveName() { return curveName; }
        @Override public String getSignatureAlgorithm() { return signatureAlgorithm; }
        @Override public String getSignatureAlgorithmOid() { return signatureAlgorithmOid; }
        @Override public String getSignatureHash() { return signatureHash; }
        @Override public Integer getSignatureKeySize() { return null; }
        @Override public String getKeyUsage() { return keyUsage; }
        @Override public long getCount() { return count; }
        @Override public String getCertificateXref() { return certificateXref; }
        @Override public String getCommonName() { return commonName; }
        @Override public String getDomain() { return domain; }
        @Override public String[] getSanDomains() { return null; }
    }

    /** Splits a CSV line on the commas outside quoted cells. */
    private static String[] cells(String line) {
        return line.split(",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", -1);
    }

    private static PqcIotRow iotRow(String xref) {
        return new Iot("RSA", 2048, null, "SHA256withRSA", "1.2.840.113549.1.1.11", "[\"digitalSignature\"]", 1,
                xref, "sensor-" + xref, null);
    }

    /** An IoT row as the repository projects it. */
    record Iot(String publicKeyAlgorithm, Integer keySize, String publicKeyCurve, String signatureAlgorithm,
               String signatureAlgorithmOid, String keyUsage, long count, String certificateXref,
               String commonName, String subjectDn)
            implements PqcIotAlgorithmCount, PqcIotRow {
        @Override public String getPublicKeyAlgorithm() { return publicKeyAlgorithm; }
        @Override public Integer getKeySize() { return keySize; }
        @Override public String getPublicKeyCurve() { return publicKeyCurve; }
        @Override public String getSignatureAlgorithm() { return signatureAlgorithm; }
        @Override public String getSignatureAlgorithmOid() { return signatureAlgorithmOid; }
        @Override public Integer getSignatureKeySize() { return null; }
        @Override public String getKeyUsage() { return keyUsage; }
        @Override public long getCount() { return count; }
        @Override public String getCertificateXref() { return certificateXref; }
        @Override public String getCommonName() { return commonName; }
        @Override public String getSubjectDn() { return subjectDn; }
    }

    /** A discovered row as the repository projects it. */
    record Discovered(String keyAlgorithm, String publicKeyAlgorithmOid, String publicKeyParameterSet,
                      String curveName, Integer keySize, String signatureAlgorithm, String signatureHash,
                      String keyUsage, long count, String resourceId, String domain, String subjectDn)
            implements PqcDiscoveredAlgorithmCount, PqcDiscoveredRow {
        @Override public String getFingerprintSha256() { return null; }
        @Override public String getKeyAlgorithm() { return keyAlgorithm; }
        @Override public String getPublicKeyAlgorithmOid() { return publicKeyAlgorithmOid; }
        @Override public String getPublicKeyParameterSet() { return publicKeyParameterSet; }
        @Override public String getCurveName() { return curveName; }
        @Override public Integer getKeySize() { return keySize; }
        @Override public String getSignatureAlgorithm() { return signatureAlgorithm; }
        @Override public String getSignatureHash() { return signatureHash; }
        @Override public Integer getSignatureKeySize() { return null; }
        @Override public String getKeyUsage() { return keyUsage; }
        @Override public long getCount() { return count; }
        @Override public String getResourceId() { return resourceId; }
        @Override public String getDomain() { return domain; }
        @Override public String[] getSanDomains() { return null; }
        @Override public String getSubjectDn() { return subjectDn; }
    }
}
