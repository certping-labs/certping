// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.policy;

import com.certmanagement.exception.BadRequestException;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Handshake;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Result;
import com.certmanagement.service.cbom.pqc.CertificateAlgorithms;
import com.certmanagement.service.cbom.pqc.QuantumClassifier;
import com.certmanagement.service.cbom.pqc.TransitionSchedule;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static com.certmanagement.service.policy.CryptoPolicyRuleKind.CERT_ALLOWED_KEY_ALGORITHMS;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.CERT_ALLOWED_SIGNATURE_ALGORITHMS;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.CERT_ALLOWED_SIGNATURE_HASHES;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.CERT_FORBIDDEN_QUANTUM_STATUS;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.CERT_MIN_KEY_SIZE;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.ENDPOINT_ALLOWED_CIPHER_SUITES;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.ENDPOINT_MIN_GRADE;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.ENDPOINT_MIN_TLS_VERSION;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.ENDPOINT_PQ_KEY_EXCHANGE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CryptoPolicyRulesTest {

    private static final QuantumClassifier CLASSIFIER = new QuantumClassifier(TransitionSchedule.NIST_IR_8547);
    private static final String ML_DSA_87_OID = "2.16.840.1.101.3.4.3.19";

    private static final CertificateAlgorithms RSA_2048 = new CertificateAlgorithms("1.2.840.113549.1.1.1", "RSA",
            null, 2048, null, "1.2.840.113549.1.1.11", "SHA256withRSA", "SHA-256", null);
    private static final CertificateAlgorithms RSA_3072 = new CertificateAlgorithms("1.2.840.113549.1.1.1", "RSA",
            null, 3072, null, "1.2.840.113549.1.1.12", "SHA384withRSA", "SHA-384", null);
    private static final CertificateAlgorithms EC_P256 = new CertificateAlgorithms(null, "EC", null, 256,
            "secp256r1", null, "SHA256withECDSA", null, null);
    private static final CertificateAlgorithms ML_DSA_87 = new CertificateAlgorithms(ML_DSA_87_OID, null,
            "ML-DSA-87", null, null, ML_DSA_87_OID, "ML-DSA-87", null, null);
    private static final CertificateAlgorithms NOTHING = new CertificateAlgorithms(null, null, null, null, null,
            null, null, null, null);

    @Test
    void minimumRsaKeySize_flagsSmallerRsaKeysOnly() {
        CryptoPolicyParams p = normalize(CERT_MIN_KEY_SIZE, CryptoPolicyParams.minKeySize("rsa", 3072));

        assertThat(cert(CERT_MIN_KEY_SIZE, p, RSA_2048)).contains("RSA 2048-bit key");
        assertThat(cert(CERT_MIN_KEY_SIZE, p, RSA_3072)).isEmpty();
        assertThat(cert(CERT_MIN_KEY_SIZE, p, EC_P256)).isEmpty();
        assertThat(cert(CERT_MIN_KEY_SIZE, p, new CertificateAlgorithms(null, "RSA", null, null, null, null, null,
                null, null))).contains("RSA key size not recorded");
        assertThat(cert(CERT_MIN_KEY_SIZE, p, NOTHING)).contains("Key algorithm not recorded");
        assertThat(CryptoPolicyRules.describe(CERT_MIN_KEY_SIZE, p)).isEqualTo("RSA keys of at least 3072 bits");
    }

    @Test
    void minimumEcKeySize_readsTheCurve() {
        CryptoPolicyParams p = normalize(CERT_MIN_KEY_SIZE, CryptoPolicyParams.minKeySize("EC", 384));

        assertThat(cert(CERT_MIN_KEY_SIZE, p, EC_P256)).contains("EC key on P-256");
        assertThat(cert(CERT_MIN_KEY_SIZE, p, RSA_2048)).isEmpty();
    }

    @Test
    void forbiddenQuantumStatus_namesTheStatusAndItsStandard() {
        CryptoPolicyParams p = normalize(CERT_FORBIDDEN_QUANTUM_STATUS,
                CryptoPolicyParams.anyOf("deprecated_2030", "DISALLOWED_2035"));

        assertThat(cert(CERT_FORBIDDEN_QUANTUM_STATUS, p, RSA_3072).orElseThrow())
                .startsWith("Quantum status DEPRECATED_2030 (NIST IR 8547");
        assertThat(cert(CERT_FORBIDDEN_QUANTUM_STATUS, p, ML_DSA_87)).isEmpty();
        assertThat(cert(CERT_FORBIDDEN_QUANTUM_STATUS, p, NOTHING)).isEmpty();
    }

    @Test
    void allowedKeyAlgorithms_matchFamilyOrParameterSet_andAnUnrecordedKeyFails() {
        CryptoPolicyParams exact = normalize(CERT_ALLOWED_KEY_ALGORITHMS, CryptoPolicyParams.anyOf("ML-DSA-87"));
        CryptoPolicyParams family = normalize(CERT_ALLOWED_KEY_ALGORITHMS, CryptoPolicyParams.anyOf("ml-dsa", "p-384"));

        assertThat(exact.values()).containsExactly("ML-DSA-87");
        assertThat(normalize(CERT_ALLOWED_KEY_ALGORITHMS, CryptoPolicyParams.anyOf("XMSS", "XMSSMT")).values())
                .containsExactly("XMSS", "XMSS^MT");
        assertThat(family.values()).containsExactly("ML_DSA", "P-384");
        assertThat(cert(CERT_ALLOWED_KEY_ALGORITHMS, exact, ML_DSA_87)).isEmpty();
        assertThat(cert(CERT_ALLOWED_KEY_ALGORITHMS, exact, RSA_3072)).contains("RSA key");
        assertThat(cert(CERT_ALLOWED_KEY_ALGORITHMS, family, ML_DSA_87)).isEmpty();
        assertThat(cert(CERT_ALLOWED_KEY_ALGORITHMS, family, EC_P256)).contains("ECDSA P-256 key");
        assertThat(cert(CERT_ALLOWED_KEY_ALGORITHMS, exact, NOTHING)).contains("Key algorithm not recorded");
    }

    @Test
    void allowedSignatureAlgorithms_readTheIssuerSignature() {
        CryptoPolicyParams p = normalize(CERT_ALLOWED_SIGNATURE_ALGORITHMS, CryptoPolicyParams.anyOf("ML-DSA-87"));

        assertThat(cert(CERT_ALLOWED_SIGNATURE_ALGORITHMS, p, ML_DSA_87)).isEmpty();
        assertThat(cert(CERT_ALLOWED_SIGNATURE_ALGORITHMS, p, RSA_2048)).contains("Signed with SHA256withRSA");
        assertThat(cert(CERT_ALLOWED_SIGNATURE_ALGORITHMS, p, NOTHING)).contains("Signature algorithm not recorded");
    }

    @Test
    void aSignatureNamedByItsOidReadsAsInTheReport() {
        CertificateAlgorithms cert = new CertificateAlgorithms("2.16.840.1.101.3.4.3.20", null, null, null, null,
                null, "2.16.840.1.101.3.4.3.20", null, null);

        assertThat(cert(CERT_ALLOWED_SIGNATURE_ALGORITHMS,
                normalize(CERT_ALLOWED_SIGNATURE_ALGORITHMS, CryptoPolicyParams.anyOf("SLH-DSA")), cert)).isEmpty();
        assertThat(cert(CERT_ALLOWED_SIGNATURE_HASHES,
                normalize(CERT_ALLOWED_SIGNATURE_HASHES, CryptoPolicyParams.anyOf("SHA-512")), cert)).isEmpty();
    }

    @Test
    void allowedSignatureHashes_passAPureSignature() {
        CryptoPolicyParams p = normalize(CERT_ALLOWED_SIGNATURE_HASHES, CryptoPolicyParams.anyOf("sha384", "SHA-512"));

        assertThat(p.values()).containsExactly("SHA-384", "SHA-512");
        assertThat(cert(CERT_ALLOWED_SIGNATURE_HASHES, p, RSA_2048)).contains("Signed with SHA-256");
        assertThat(cert(CERT_ALLOWED_SIGNATURE_HASHES, p, RSA_3072)).isEmpty();
        assertThat(cert(CERT_ALLOWED_SIGNATURE_HASHES, p, EC_P256)).contains("Signed with SHA-256");
        assertThat(cert(CERT_ALLOWED_SIGNATURE_HASHES, p, ML_DSA_87)).isEmpty();
        assertThat(cert(CERT_ALLOWED_SIGNATURE_HASHES, p, NOTHING)).contains("Signature hash not recorded");
    }

    @Test
    void allowedSignatureHashes_passOnlySchemesWithTheirHashInside() {
        CryptoPolicyParams p = normalize(CERT_ALLOWED_SIGNATURE_HASHES, CryptoPolicyParams.anyOf("SHA-384"));
        CertificateAlgorithms rsaPss = new CertificateAlgorithms("1.2.840.113549.1.1.1", "RSA", null, 3072, null,
                "1.2.840.113549.1.1.10", "RSASSA-PSS", null, null);
        CertificateAlgorithms ed25519 = new CertificateAlgorithms("1.3.101.112", "Ed25519", null, null, null,
                "1.3.101.112", "Ed25519", null, null);

        assertThat(cert(CERT_ALLOWED_SIGNATURE_HASHES, p, rsaPss)).contains("Signature hash not recorded");
        assertThat(cert(CERT_ALLOWED_SIGNATURE_HASHES, p, ed25519)).isEmpty();
    }

    @Test
    void endpointRulesNeverJudgeCertificates() {
        assertThat(cert(ENDPOINT_MIN_GRADE, CryptoPolicyParams.minimum("A"), RSA_2048)).isEmpty();
    }

    @Test
    void hybridKeyExchange_acceptsEitherHybridProbe() {
        CryptoPolicyParams p = normalize(ENDPOINT_PQ_KEY_EXCHANGE, CryptoPolicyParams.minimum(null));

        assertThat(p.minimum()).isEqualTo(CryptoPolicyParams.HYBRID);
        assertThat(endpoint(ENDPOINT_PQ_KEY_EXCHANGE, p, result("TLS 1.3", "ACCEPTED", "REFUSED"), "A+")).isEmpty();
        assertThat(endpoint(ENDPOINT_PQ_KEY_EXCHANGE, p, result("TLS 1.3", "REFUSED", "ACCEPTED"), "A")).isEmpty();
        assertThat(endpoint(ENDPOINT_PQ_KEY_EXCHANGE, p, result("TLS 1.3", "REFUSED", "REFUSED"), "C"))
                .contains("Accepts no post-quantum hybrid key exchange");
        assertThat(endpoint(ENDPOINT_PQ_KEY_EXCHANGE, p, result("TLS 1.3", "NOT_TESTED", "NOT_TESTED"), "C"))
                .contains("Post-quantum key exchange not tested");
        assertThat(endpoint(ENDPOINT_PQ_KEY_EXCHANGE, p, result("TLS 1.3", "REFUSED", "NOT_TESTED"), "C"))
                .contains("Refuses X25519MLKEM768; the other hybrids were not tested");
        assertThat(endpoint(ENDPOINT_PQ_KEY_EXCHANGE, p, result("TLS 1.3", "REFUSED", null), "C"))
                .contains("Refuses X25519MLKEM768; the other hybrids were not tested");
    }

    @Test
    void hybridKeyExchange_needsTls13LikeTheGrade() {
        CryptoPolicyParams p = normalize(ENDPOINT_PQ_KEY_EXCHANGE, CryptoPolicyParams.minimum(null));

        assertThat(endpoint(ENDPOINT_PQ_KEY_EXCHANGE, p, result("TLS 1.2", "ACCEPTED", "ACCEPTED"), "B"))
                .contains("Negotiated TLS 1.2, which has no post-quantum key exchange");
        assertThat(endpoint(ENDPOINT_PQ_KEY_EXCHANGE, p, result(null, "ACCEPTED", null), "B"))
                .contains("Negotiated no TLS version, which has no post-quantum key exchange");
    }

    @Test
    void pureMlKem1024KeyExchange_isRefusedBecauseTheCheckCannotTestIt() {
        assertThatThrownBy(() -> normalize(ENDPOINT_PQ_KEY_EXCHANGE, CryptoPolicyParams.minimum("ML_KEM_1024")))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("cannot be tested yet");
    }

    @Test
    void minimumTlsVersion_alsoRefusesOlderVersionsAccepted() {
        CryptoPolicyParams tls13 = normalize(ENDPOINT_MIN_TLS_VERSION, CryptoPolicyParams.minimum("TLSv1.3"));
        CryptoPolicyParams tls12 = normalize(ENDPOINT_MIN_TLS_VERSION, CryptoPolicyParams.minimum("tls 1.2"));

        Result only13 = result("TLS 1.3", "ACCEPTED", "REFUSED");
        Result also12 = result("TLS 1.3", "ACCEPTED", "REFUSED");
        also12.setTls12(new Handshake("ACCEPTED", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
        Result legacy = result("TLS 1.2", "REFUSED", "REFUSED");
        legacy.setLegacyTls(new Handshake("ACCEPTED", null));

        assertThat(tls13.minimum()).isEqualTo("TLS 1.3");
        assertThat(endpoint(ENDPOINT_MIN_TLS_VERSION, tls13, only13, "A")).isEmpty();
        assertThat(endpoint(ENDPOINT_MIN_TLS_VERSION, tls13, also12, "A")).contains("Also accepts TLS 1.2");
        assertThat(endpoint(ENDPOINT_MIN_TLS_VERSION, tls13, legacy, "C")).contains("Negotiated TLS 1.2");
        assertThat(endpoint(ENDPOINT_MIN_TLS_VERSION, tls12, legacy, "C")).contains("Also accepts TLS 1.0 or 1.1");
        assertThat(endpoint(ENDPOINT_MIN_TLS_VERSION, tls12, also12, "A")).isEmpty();
    }

    @Test
    void minimumTlsVersion_failsWhenAnOlderVersionWasNotTested() {
        CryptoPolicyParams tls13 = normalize(ENDPOINT_MIN_TLS_VERSION, CryptoPolicyParams.minimum("TLS 1.3"));
        CryptoPolicyParams tls12 = normalize(ENDPOINT_MIN_TLS_VERSION, CryptoPolicyParams.minimum("TLS 1.2"));
        Result untested12 = result("TLS 1.3", "ACCEPTED", "REFUSED");
        untested12.setTls12(new Handshake("NOT_TESTED", null));
        Result missingLegacy = result("TLS 1.3", "ACCEPTED", "REFUSED");
        missingLegacy.setLegacyTls(null);

        assertThat(endpoint(ENDPOINT_MIN_TLS_VERSION, tls13, untested12, "A")).contains("TLS 1.2 support not tested");
        assertThat(endpoint(ENDPOINT_MIN_TLS_VERSION, tls12, untested12, "A")).isEmpty();
        assertThat(endpoint(ENDPOINT_MIN_TLS_VERSION, tls13, missingLegacy, "A"))
                .contains("TLS 1.0 or 1.1 support not tested");
        assertThat(endpoint(ENDPOINT_MIN_TLS_VERSION, tls12, missingLegacy, "A"))
                .contains("TLS 1.0 or 1.1 support not tested");
    }

    @Test
    void minimumGrade_ranksAPlusFirst() {
        CryptoPolicyParams p = normalize(ENDPOINT_MIN_GRADE, CryptoPolicyParams.minimum("a"));
        Result r = result("TLS 1.3", "ACCEPTED", "REFUSED");

        assertThat(endpoint(ENDPOINT_MIN_GRADE, p, r, "A+")).isEmpty();
        assertThat(endpoint(ENDPOINT_MIN_GRADE, p, r, "A")).isEmpty();
        assertThat(endpoint(ENDPOINT_MIN_GRADE, p, r, "B")).contains("Grade B");
        assertThat(endpoint(ENDPOINT_MIN_GRADE, p, r, null)).contains("No grade recorded");
    }

    @Test
    void allowedCipherSuites_readTheNegotiatedSuite() {
        CryptoPolicyParams p = normalize(ENDPOINT_ALLOWED_CIPHER_SUITES,
                CryptoPolicyParams.anyOf("tls_aes_256_gcm_sha384"));
        Result r = result("TLS 1.3", "ACCEPTED", "REFUSED");

        r.setCipherSuite("TLS_AES_256_GCM_SHA384");
        assertThat(endpoint(ENDPOINT_ALLOWED_CIPHER_SUITES, p, r, "A")).isEmpty();
        r.setCipherSuite("TLS_AES_128_GCM_SHA256");
        assertThat(endpoint(ENDPOINT_ALLOWED_CIPHER_SUITES, p, r, "A")).contains("Negotiated TLS_AES_128_GCM_SHA256");
    }

    @Test
    void normalize_refusesSettingsTheKindCannotUse() {
        assertThatThrownBy(() -> normalize(CERT_MIN_KEY_SIZE, CryptoPolicyParams.minKeySize("DSA", 2048)))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> normalize(CERT_MIN_KEY_SIZE, CryptoPolicyParams.minKeySize("RSA", 512)))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> normalize(CERT_ALLOWED_KEY_ALGORITHMS, CryptoPolicyParams.anyOf("Kyber")))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> normalize(CERT_ALLOWED_SIGNATURE_HASHES, CryptoPolicyParams.anyOf("MD5")))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> normalize(CERT_FORBIDDEN_QUANTUM_STATUS, CryptoPolicyParams.anyOf()))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> normalize(ENDPOINT_MIN_GRADE, CryptoPolicyParams.minimum("F")))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> normalize(ENDPOINT_ALLOWED_CIPHER_SUITES, CryptoPolicyParams.anyOf("AES; DROP")))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> normalize(null, null)).isInstanceOf(BadRequestException.class);
    }

    @Test
    void normalize_keepsOnlyTheSettingsOfTheKind() {
        CryptoPolicyParams p = normalize(ENDPOINT_MIN_GRADE, new CryptoPolicyParams("RSA", 2048, "B", List.of("x")));

        assertThat(p).isEqualTo(CryptoPolicyParams.minimum("B"));
    }

    @Test
    void cnsaPreset_isStoredAlreadyNormalized() {
        assertThat(CryptoPolicyPreset.CNSA_2_0.rules()).hasSize(5).allSatisfy(rule ->
                assertThat(normalize(rule.kind(), rule.params())).isEqualTo(rule.params()));
    }

    @Test
    void cnsaPreset_failsTodaysTypicalCertificateAndPassesAnMlDsa87One() {
        List<CryptoPolicyPreset.Rule> certificateRules = CryptoPolicyPreset.CNSA_2_0.rules().stream()
                .filter(rule -> rule.kind().scope() == CryptoPolicyRuleKind.Scope.CERTIFICATE).toList();

        assertThat(certificateRules).allSatisfy(rule ->
                assertThat(cert(rule.kind(), rule.params(), ML_DSA_87)).isEmpty());
        assertThat(certificateRules).filteredOn(rule -> cert(rule.kind(), rule.params(), EC_P256).isPresent())
                .hasSize(3);
    }

    private static CryptoPolicyParams normalize(CryptoPolicyRuleKind kind, CryptoPolicyParams params) {
        return CryptoPolicyParams.normalize(kind, params);
    }

    private static Optional<String> cert(CryptoPolicyRuleKind kind, CryptoPolicyParams p, CertificateAlgorithms c) {
        return CryptoPolicyRules.certificate(kind, p, c, CLASSIFIER.classify(c));
    }

    private static Optional<String> endpoint(CryptoPolicyRuleKind kind, CryptoPolicyParams p, Result r, String grade) {
        return CryptoPolicyRules.endpoint(kind, p, r, grade);
    }

    private static Result result(String tlsVersion, String pqKeyExchange, String otherPqGroups) {
        Result r = new Result();
        r.setOutcome("HANDSHAKE_COMPLETED");
        r.setTlsVersion(tlsVersion);
        r.setPqKeyExchange(pqKeyExchange);
        r.setOtherPqGroups(otherPqGroups);
        r.setTls12(new Handshake("REFUSED", null));
        r.setLegacyTls(new Handshake("REFUSED", null));
        return r;
    }
}
