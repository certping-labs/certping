// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom.pqc;

import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.service.cbom.pqc.Classification.Finding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The classifier against final NIST IR 8547 (October 2026, read from
 * https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf): Table 2 deprecates ECDSA and RSA of 112 bits or
 * more and EdDSA of 128 bits or more after 2030 and disallows them after 2035; Table 3 lists ML-DSA, SLH-DSA,
 * LMS/HSS and XMSS; Table 4 gives DH and RSA key transport the same dates; FN-DSA is in no table (FIPS 206 is
 * not final). Below 112 bits, DSA and SHA-1 signatures are disallowed already (SP 800-131A Rev. 2, FIPS 186-5).
 */
class QuantumClassifierTest {

    private final QuantumClassifier classifier = new QuantumClassifier(TransitionSchedule.NIST_IR_8547);

    @ParameterizedTest(name = "{0}: key {1} {2} {3}, signature {5} → {7}")
    @CsvSource(delimiter = '|', nullValues = "-", textBlock = """
        # case               | key OID                    | key name  | size | curve      | signature OID          | signature name    | expected
        RSA-1024             | 1.2.840.113549.1.1.1       | RSA       | 1024 | -          | 1.2.840.113549.1.1.11  | SHA256withRSA     | DISALLOWED_NOW
        RSA-2048             | 1.2.840.113549.1.1.1       | RSA       | 2048 | -          | 1.2.840.113549.1.1.11  | SHA256withRSA     | DEPRECATED_2030
        RSA-3072             | 1.2.840.113549.1.1.1       | RSA       | 3072 | -          | 1.2.840.113549.1.1.12  | SHA384withRSA     | DEPRECATED_2030
        RSA-4096             | 1.2.840.113549.1.1.1       | RSA       | 4096 | -          | 1.2.840.113549.1.1.13  | SHA512withRSA     | DEPRECATED_2030
        RSA size unknown     | 1.2.840.113549.1.1.1       | RSA       | -    | -          | 1.2.840.113549.1.1.11  | SHA256withRSA     | DEPRECATED_2030
        ECDSA P-256          | 1.2.840.10045.2.1          | EC        | 256  | secp256r1  | 1.2.840.10045.4.3.2    | SHA256withECDSA   | DEPRECATED_2030
        ECDSA P-384          | 1.2.840.10045.2.1          | EC        | 384  | secp384r1  | 1.2.840.10045.4.3.3    | SHA384withECDSA   | DEPRECATED_2030
        ECDSA P-521          | 1.2.840.10045.2.1          | EC        | 521  | secp521r1  | 1.2.840.10045.4.3.4    | SHA512withECDSA   | DEPRECATED_2030
        ECDSA P-192          | 1.2.840.10045.2.1          | EC        | 192  | secp192r1  | 1.2.840.10045.4.3.2    | SHA256withECDSA   | DISALLOWED_NOW
        Ed25519              | 1.3.101.112                | Ed25519   | -    | -          | 1.3.101.112            | Ed25519           | DEPRECATED_2030
        Ed448                | 1.3.101.113                | Ed448     | -    | -          | 1.3.101.113            | Ed448             | DEPRECATED_2030
        X25519 key agreement | 1.3.101.110                | XDH       | -    | -          | 1.3.101.112            | Ed25519           | DEPRECATED_2030
        DSA-2048             | 1.2.840.10040.4.1          | DSA       | 2048 | -          | 2.16.840.1.101.3.4.3.2 | SHA256withDSA     | DISALLOWED_NOW
        RSASSA-PSS 3072      | 1.2.840.113549.1.1.10      | RSASSA-PSS| 3072 | -          | 1.2.840.113549.1.1.10  | RSASSA-PSS        | DEPRECATED_2030
        RSA, SHA-1 signature | 1.2.840.113549.1.1.1       | RSA       | 4096 | -          | 1.2.840.113549.1.1.5   | SHA1withRSA       | DISALLOWED_NOW
        ML-DSA-44            | 2.16.840.1.101.3.4.3.17    | ML-DSA    | -    | -          | 2.16.840.1.101.3.4.3.17| ML-DSA-44         | PQC_COMPLIANT
        ML-DSA-65            | 2.16.840.1.101.3.4.3.18    | ML-DSA    | -    | -          | 2.16.840.1.101.3.4.3.18| ML-DSA-65         | PQC_COMPLIANT
        ML-DSA-87            | 2.16.840.1.101.3.4.3.19    | ML-DSA    | -    | -          | 2.16.840.1.101.3.4.3.19| ML-DSA-87         | PQC_COMPLIANT
        SLH-DSA-SHA2-128s    | 2.16.840.1.101.3.4.3.20    | SLH-DSA   | -    | -          | 2.16.840.1.101.3.4.3.20| SLH-DSA-SHA2-128s | PQC_COMPLIANT
        SLH-DSA-SHAKE-256f   | 2.16.840.1.101.3.4.3.31    | SLH-DSA   | -    | -          | 2.16.840.1.101.3.4.3.18| ML-DSA-65         | PQC_COMPLIANT
        HSS/LMS              | 1.2.840.113549.1.9.16.3.17 | HSS/LMS   | -    | -          | 1.2.840.113549.1.9.16.3.17 | -             | PQC_COMPLIANT
        ML-KEM-768           | 2.16.840.1.101.3.4.4.2     | ML-KEM    | -    | -          | 2.16.840.1.101.3.4.3.18| ML-DSA-65         | PQC_COMPLIANT
        ML-DSA under RSA     | 2.16.840.1.101.3.4.3.18    | ML-DSA    | -    | -          | 1.2.840.113549.1.1.11  | SHA256withRSA     | DEPRECATED_2030
        composite ML-DSA-65  | 2.16.840.1.114027.80.9.1.8 | -         | -    | -          | 2.16.840.1.114027.80.9.1.8 | -             | HYBRID_COMPOSITE
        composite (OQS arc)  | 1.3.9999.7.5               | -         | -    | -          | 1.3.9999.7.5           | -                 | HYBRID_COMPOSITE
        FN-DSA / Falcon-512  | 1.3.9999.3.11              | Falcon    | -    | -          | 1.3.9999.3.11          | Falcon-512        | PQC_DRAFT
        unknown OID          | 1.2.3.4                    | -         | -    | -          | -                      | -                 | UNKNOWN
        """)
    void classifiesByOid(String name, String keyOid, String keyName, Integer size, String curve,
                         String signatureOid, String signatureName, QuantumStatus expected) {
        CertificateAlgorithms cert = new CertificateAlgorithms(keyOid, keyName, null, size, curve, signatureOid,
                signatureName, null, null);

        assertThat(classifier.classify(cert).status()).as(name).isEqualTo(expected);
    }

    @ParameterizedTest(name = "{0} {1} {2} → {3}")
    @CsvSource(delimiter = '|', nullValues = "-", textBlock = """
        # name (stored before OIDs)      | size | curve          | expected
        RSA                               | 1024 | -              | DISALLOWED_NOW
        RSA_2048                          | -    | -              | DEPRECATED_2030
        RSA-HSM                           | -    | -              | DEPRECATED_2030
        EC_prime256v1                     | -    | -              | DEPRECATED_2030
        EC-256                            | -    | -              | DEPRECATED_2030
        EC                                | -    | 1.3.132.0.34   | DEPRECATED_2030
        RSASSA-PSS                        | 2048 | -              | DEPRECATED_2030
        X25519                            | -    | -              | DEPRECATED_2030
        XDH                               | -    | -              | DEPRECATED_2030
        ML-DSA-65                         | -    | -              | PQC_COMPLIANT
        ML_DSA_65                         | -    | -              | PQC_COMPLIANT
        SLH-DSA-SHA2-192f                 | -    | -              | PQC_COMPLIANT
        LMS                               | -    | -              | PQC_COMPLIANT
        HELMS                             | -    | -              | UNKNOWN
        NOT-ML-DSA                        | -    | -              | UNKNOWN
        ML-DSA-FAKE                       | -    | -              | UNKNOWN
        ML-DSA-99                         | -    | -              | UNKNOWN
        SLH-DSA-SHA2-128x                 | -    | -              | UNKNOWN
        KYBER                             | -    | -              | UNKNOWN
        XMSS                              | -    | -              | UNKNOWN
        XMSSMT                            | -    | -              | UNKNOWN
        MLDSA65-ECDSA-P256-SHA512         | -    | -              | HYBRID_COMPOSITE
        id-MLDSA44-RSA2048-PSS-SHA256     | -    | -              | HYBRID_COMPOSITE
        FN-DSA-512                        | -    | -              | PQC_DRAFT
        Falcon-1024                       | -    | -              | PQC_DRAFT
        DSA                               | 3072 | -              | DISALLOWED_NOW
        """)
    void classifiesByNameWhenThereIsNoOid(String name, Integer size, String curve, QuantumStatus expected) {
        assertThat(classifier.classify(CertificateAlgorithms.keyOnly(name, size, curve)).keyStatus()).isEqualTo(expected);
    }

    @Test
    void deprecatedCarriesTheScheduleYearsAndReference() {
        Classification result = classifier.classify(CertificateAlgorithms.keyOnly("RSA", 3072, null));

        assertThat(result.deprecationYear()).isEqualTo(2030);
        assertThat(result.disallowedYear()).isEqualTo(2035);
        assertThat(result.reference()).isEqualTo("NIST IR 8547 (final, Oct 2026)");
        assertThat(result.finding()).isEqualTo(Finding.NONE);
    }

    @Test
    void anRsaKeyOfUnknownSizeIsFlaggedNotAssumedToBe2048() {
        Classification result = classifier.classify(CertificateAlgorithms.keyOnly("RSA-HSM", null, null));

        assertThat(result.finding()).isEqualTo(Finding.KEY_SIZE_UNKNOWN);
        assertThat(result.publicKey().classicalBits()).isNull();
    }

    @Test
    void aGenericEdDsaNameIsNotTreatedAsAKeyOfUnknownSize() {
        Classification result = classifier.classify(CertificateAlgorithms.keyOnly("EdDSA", null, null));

        assertThat(result.status()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        assertThat(result.finding()).isEqualTo(Finding.NONE);
    }

    @Test
    void theSignatureHashTheAgentReportsCounts() {
        CertificateAlgorithms pssWithSha1 = new CertificateAlgorithms("1.2.840.113549.1.1.10", "RSASSA-PSS", null,
                3072, null, "1.2.840.113549.1.1.10", "RSASSA-PSS", "SHA-1", null);

        Classification result = classifier.classify(pssWithSha1);

        assertThat(result.status()).isEqualTo(QuantumStatus.DISALLOWED_NOW);
        assertThat(result.finding()).isEqualTo(Finding.WEAK_HASH);
        assertThat(result.disallowedYear()).isNull();
    }

    @Test
    void aPostQuantumKeyUnderAClassicalSignatureSaysWhy() {
        CertificateAlgorithms cert = new CertificateAlgorithms("2.16.840.1.101.3.4.3.18", "ML-DSA", "ML-DSA-65",
                null, null, "1.2.840.10045.4.3.3", "SHA384withECDSA", "SHA-384", null);

        Classification result = classifier.classify(cert);

        assertThat(result.status()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        assertThat(result.finding()).isEqualTo(Finding.CLASSICAL_SIGNATURE);
        assertThat(result.publicKey().parameterSet()).isEqualTo("ML-DSA-65");
    }

    @Test
    void theKeyAndTheSignatureAreAlsoReportedSeparately() {
        Classification mixed = classifier.classify(new CertificateAlgorithms("2.16.840.1.101.3.4.3.18", "ML-DSA",
                "ML-DSA-65", null, null, "1.2.840.113549.1.1.11", "SHA256withRSA", "SHA-256", null));
        assertThat(mixed.status()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        assertThat(mixed.keyStatus()).isEqualTo(QuantumStatus.PQC_COMPLIANT);
        assertThat(mixed.signatureStatus()).isEqualTo(QuantumStatus.DEPRECATED_2030);

        Classification postQuantum = classifier.classify(new CertificateAlgorithms("2.16.840.1.101.3.4.3.18",
                "ML-DSA", "ML-DSA-65", null, null, "2.16.840.1.101.3.4.3.18", "ML-DSA-65", null, null));
        assertThat(postQuantum.status()).isEqualTo(QuantumStatus.PQC_COMPLIANT);
        assertThat(postQuantum.signatureStatus()).isEqualTo(QuantumStatus.PQC_COMPLIANT);

        Classification noSignature = classifier.classify(CertificateAlgorithms.keyOnly("RSA", 2048, null));
        assertThat(noSignature.keyStatus()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        assertThat(noSignature.signatureStatus()).isEqualTo(QuantumStatus.UNKNOWN);
    }

    @ParameterizedTest
    @CsvSource(nullValues = "-", value = {"-, -", "-, NOT-ML-DSA", "-, ML-DSA-FAKE", "-, ML-DSA-65X",
            "1.2.156.10197.1.501, SM3withSM2"})
    void aPostQuantumKeyUnderAnUnknownSignatureIsNeverCompliant(String oid, String name) {
        Classification result = classifier.classify(new CertificateAlgorithms("2.16.840.1.101.3.4.3.18", "ML-DSA",
                "ML-DSA-65", null, null, oid, name, null, null));

        assertThat(result.status()).isEqualTo(QuantumStatus.UNKNOWN);
        assertThat(result.keyStatus()).isEqualTo(QuantumStatus.PQC_COMPLIANT);
        assertThat(result.signatureStatus()).isEqualTo(QuantumStatus.UNKNOWN);
        assertThat(result.finding()).isEqualTo(Finding.UNKNOWN_SIGNATURE);
    }

    /**
     * The issuer's RSA key size, read from the signature's length, is judged against the same minimum as a key:
     * under 2048 bits the certificate is disallowed now, whatever its own key. ECDSA issuer signatures and
     * signatures of unknown size are judged by family only.
     */
    @ParameterizedTest(name = "{0}: key {1}, signature {5} of {6} bits → {7} {8}")
    @CsvSource(delimiter = '|', nullValues = "-", textBlock = """
        # case                     | key OID                 | key name | size | curve     | signature OID         | sig size | expected        | finding
        ML-DSA under RSA-1024      | 2.16.840.1.101.3.4.3.18 | ML-DSA   | -    | -         | 1.2.840.113549.1.1.11 | 1024     | DISALLOWED_NOW  | WEAK_SIGNATURE_KEY
        P-256 under RSA-1024       | 1.2.840.10045.2.1       | EC       | 256  | secp256r1 | 1.2.840.113549.1.1.11 | 1024     | DISALLOWED_NOW  | WEAK_SIGNATURE_KEY
        P-256 under RSASSA-PSS-1024| 1.2.840.10045.2.1       | EC       | 256  | secp256r1 | 1.2.840.113549.1.1.10 | 1024     | DISALLOWED_NOW  | WEAK_SIGNATURE_KEY
        unknown key under RSA-1024 | 1.2.3.4                 | -        | -    | -         | 1.2.840.113549.1.1.11 | 1024     | DISALLOWED_NOW  | WEAK_SIGNATURE_KEY
        RSA-1024 under RSA-1024    | 1.2.840.113549.1.1.1    | RSA      | 1024 | -         | 1.2.840.113549.1.1.11 | 1024     | DISALLOWED_NOW  | WEAK_KEY
        P-256 under RSA-2048       | 1.2.840.10045.2.1       | EC       | 256  | secp256r1 | 1.2.840.113549.1.1.11 | 2048     | DEPRECATED_2030 | NONE
        ML-DSA under RSA-2048      | 2.16.840.1.101.3.4.3.18 | ML-DSA   | -    | -         | 1.2.840.113549.1.1.11 | 2048     | DEPRECATED_2030 | CLASSICAL_SIGNATURE
        P-256 under RSA, no size   | 1.2.840.10045.2.1       | EC       | 256  | secp256r1 | 1.2.840.113549.1.1.11 | -        | DEPRECATED_2030 | NONE
        ML-DSA under RSA, no size  | 2.16.840.1.101.3.4.3.18 | ML-DSA   | -    | -         | 1.2.840.113549.1.1.11 | -        | DEPRECATED_2030 | CLASSICAL_SIGNATURE
        P-256 under ECDSA          | 1.2.840.10045.2.1       | EC       | 256  | secp256r1 | 1.2.840.10045.4.3.2   | 192      | DEPRECATED_2030 | NONE
        """)
    void anRsaIssuerSignatureUnder2048BitsIsDisallowedNow(String name, String keyOid, String keyName, Integer size,
                                                          String curve, String signatureOid, Integer signatureKeySize,
                                                          QuantumStatus expected, Finding finding) {
        Classification result = classifier.classify(new CertificateAlgorithms(keyOid, keyName, null, size, curve,
                signatureOid, null, null, signatureKeySize));

        assertThat(result.status()).as(name).isEqualTo(expected);
        assertThat(result.finding()).as(name).isEqualTo(finding);
        if (finding == Finding.WEAK_SIGNATURE_KEY) {
            assertThat(result.signatureStatus()).isEqualTo(QuantumStatus.DISALLOWED_NOW);
            assertThat(result.reference()).isEqualTo("NIST SP 800-131A Rev. 2");
            assertThat(result.disallowedYear()).isNull();
        }
    }

    @Test
    void theIssuerKeyMinimumComesFromTheSchedule() {
        QuantumClassifier strict = new QuantumClassifier(new TransitionSchedule(2030, 2035, 128, "policy"));
        CertificateAlgorithms rsa2048Issuer = new CertificateAlgorithms("1.2.840.10045.2.1", "EC", null, 384,
                "secp384r1", "1.2.840.113549.1.1.11", "SHA256withRSA", null, 2048);

        assertThat(strict.classify(rsa2048Issuer).status()).isEqualTo(QuantumStatus.DISALLOWED_NOW);
        assertThat(strict.classify(rsa2048Issuer).finding()).isEqualTo(Finding.WEAK_SIGNATURE_KEY);
        assertThat(classifier.classify(rsa2048Issuer).status()).isEqualTo(QuantumStatus.DEPRECATED_2030);
    }

    @Test
    void aSignatureNamedByItsOidIsRecognised() {
        assertThat(classifier.classify(new CertificateAlgorithms("2.16.840.1.101.3.4.3.20", "SLH-DSA", null, null,
                null, null, "2.16.840.1.101.3.4.3.20", null, null)).status()).isEqualTo(QuantumStatus.PQC_COMPLIANT);
    }

    /** NIST CSOR sigAlgs 17 to 46, kems 1 to 3, RFC 8708 and RFC 9802. */
    @Test
    void everyApprovedPostQuantumOidIsRecognisedWithItsParameterSet() {
        List<String> slh = List.of("SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f");
        Map<String, String> approved = new LinkedHashMap<>();
        String signatures = "2.16.840.1.101.3.4.3.";
        List.of("44", "65", "87").forEach(set -> {
            approved.put(signatures + (17 + List.of("44", "65", "87").indexOf(set)), "ML-DSA-" + set);
            approved.put(signatures + (32 + List.of("44", "65", "87").indexOf(set)), "HashML-DSA-" + set);
        });
        for (int i = 0; i < slh.size(); i++) {
            approved.put(signatures + (20 + i), "SLH-DSA-" + slh.get(i));
            approved.put(signatures + (35 + i), "HashSLH-DSA-" + slh.get(i));
        }
        approved.put("2.16.840.1.101.3.4.4.1", "ML-KEM-512");
        approved.put("2.16.840.1.101.3.4.4.2", "ML-KEM-768");
        approved.put("2.16.840.1.101.3.4.4.3", "ML-KEM-1024");
        approved.put("1.2.840.113549.1.9.16.3.17", "HSS/LMS");
        approved.put("1.3.6.1.5.5.7.6.34", "XMSS");
        approved.put("1.3.6.1.5.5.7.6.35", "XMSS^MT");

        approved.forEach((oid, set) -> {
            Classification result = classifier.classify(
                    new CertificateAlgorithms(oid, null, null, null, null, null, null, null, null));
            assertThat(result.keyStatus()).as(oid).isEqualTo(QuantumStatus.PQC_COMPLIANT);
            assertThat(result.publicKey().parameterSet()).as(oid).startsWith(set);
        });
    }

    /** BouncyCastle's own XMSS (.2.2) and XMSS^MT (.2.3) OIDs; SP 800-208 section 5 approves SHA-256 of these. */
    @ParameterizedTest(name = "{0} {1}")
    @CsvSource({
            "1.3.6.1.4.1.22554.2.2.5, PQC_COMPLIANT", "1.3.6.1.4.1.22554.2.3.5, PQC_COMPLIANT",
            "1.3.6.1.4.1.22554.2.2, UNKNOWN", "1.3.6.1.4.1.22554.2.3, UNKNOWN",
            "1.3.6.1.4.1.22554.2.2.1, UNKNOWN", "1.3.6.1.4.1.22554.2.3.1, UNKNOWN",
            "1.3.6.1.4.1.22554.2.2.2, UNKNOWN", "1.3.6.1.4.1.22554.2.3.2, UNKNOWN",
            "1.3.6.1.4.1.22554.2.2.6, UNKNOWN", "1.3.6.1.4.1.22554.2.3.6, UNKNOWN",
            "1.3.6.1.4.1.22554.2.2.7, UNKNOWN", "1.3.6.1.4.1.22554.2.3.7, UNKNOWN",
            "1.3.6.1.4.1.22554.2.2.8, UNKNOWN", "1.3.6.1.4.1.22554.2.3.8, UNKNOWN",
            "1.3.6.1.4.1.22554.2.2.50, UNKNOWN", "1.3.6.1.4.1.22554.2.2.5.1, UNKNOWN"})
    void onlyApprovedXmssSignaturesAreCompliant(String signatureOid, QuantumStatus expected) {
        Classification result = classifier.classify(new CertificateAlgorithms("2.16.840.1.101.3.4.3.18", "ML-DSA",
                null, null, null, signatureOid, signatureOid, null, null));

        assertThat(result.signatureStatus()).isEqualTo(expected);
        assertThat(result.status()).isEqualTo(expected);
    }

    @Test
    void anXmssSignatureKnownOnlyByNameIsUnknown() {
        assertThat(classifier.classify(new CertificateAlgorithms("2.16.840.1.101.3.4.3.18", "ML-DSA", null, null,
                null, null, "XMSS", null, null)).signatureStatus()).isEqualTo(QuantumStatus.UNKNOWN);
    }

    @Test
    void anXmssKeyWithoutAnApprovedOidIsUnknownWhateverItsName() {
        assertThat(classifier.classify(new CertificateAlgorithms("1.3.6.1.4.1.22554.2.2", "XMSS", null, null, null,
                "2.16.840.1.101.3.4.3.18", "ML-DSA-65", null, null)).status()).isEqualTo(QuantumStatus.UNKNOWN);
    }

    @Test
    void anUnknownKeyStaysUnknownUnlessTheSignatureIsAlreadyDisallowed() {
        assertThat(classifier.classify(new CertificateAlgorithms(null, null, null, null, null, null,
                "SHA256withRSA", null, null)).status()).isEqualTo(QuantumStatus.UNKNOWN);
        assertThat(classifier.classify(new CertificateAlgorithms(null, null, null, null, null, null,
                "SHA1withRSA", null, null)).status()).isEqualTo(QuantumStatus.DISALLOWED_NOW);
    }

    @Test
    void aScheduleWithoutADeprecationStepUsesDisallowed2035() {
        QuantumClassifier policy = new QuantumClassifier(new TransitionSchedule(null, 2035, 112, "policy"));

        Classification result = policy.classify(CertificateAlgorithms.keyOnly("EC", 384, "P-384"));

        assertThat(result.status()).isEqualTo(QuantumStatus.DISALLOWED_2035);
        assertThat(result.deprecationYear()).isNull();
        assertThat(result.disallowedYear()).isEqualTo(2035);
        assertThat(result.reference()).isEqualTo("policy");
    }

    @Test
    void theCatalogGivesNistCategoriesFromTheOid() {
        assertThat(AlgorithmCatalog.byOid("2.16.840.1.101.3.4.3.17").nistCategory()).isEqualTo(2);
        assertThat(AlgorithmCatalog.byOid("2.16.840.1.101.3.4.3.18").nistCategory()).isEqualTo(3);
        assertThat(AlgorithmCatalog.byOid("2.16.840.1.101.3.4.3.19").nistCategory()).isEqualTo(5);
        assertThat(AlgorithmCatalog.byOid("2.16.840.1.101.3.4.3.25").parameterSet()).isEqualTo("SLH-DSA-SHA2-256f");
        assertThat(AlgorithmCatalog.byOid("2.16.840.1.101.3.4.3.26").nistCategory()).isEqualTo(1);
        assertThat(AlgorithmCatalog.byOid("2.16.840.1.101.3.4.3.22").nistCategory()).isEqualTo(3);
        assertThat(AlgorithmCatalog.byOid("2.16.840.1.101.3.4.3.22").classicalBits()).isEqualTo(192);
        assertThat(AlgorithmCatalog.byOid("2.16.840.1.101.3.4.3.46").parameterSet()).isEqualTo("HashSLH-DSA-SHAKE-256f");
        assertThat(AlgorithmCatalog.byName("SLH-DSA-SHA2-192s").nistCategory()).isEqualTo(3);
        assertThat(AlgorithmCatalog.byName("HashML-DSA-65").parameterSet()).isEqualTo("HashML-DSA-65");
        assertThat(AlgorithmCatalog.byName("ML-DSA-65").parameterSet()).isEqualTo("ML-DSA-65");
        assertThat(AlgorithmCatalog.byOid("2.16.840.1.101.3.4.4.3").parameterSet()).isEqualTo("ML-KEM-1024");
        assertThat(AlgorithmCatalog.byOid("2.16.840.1.114027.80.9.1.12").nistCategory()).isEqualTo(5);
        assertThat(AlgorithmCatalog.byOid("1.2.840.113549.1.1.1").nistCategory()).isZero();
    }
}
