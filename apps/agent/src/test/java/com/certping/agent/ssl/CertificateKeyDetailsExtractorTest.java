// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.ssl;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayInputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;

class CertificateKeyDetailsExtractorTest {

    @Test
    void mlDsa65_reportsItsOidAndParameterSetAndNoSeparateHash() {
        CertificateKeyDetails details = CertificateKeyDetailsExtractor.from(TestCertificates.mlDsa65());

        assertThat(details).isEqualTo(new CertificateKeyDetails(
                TestCertificates.ML_DSA_65_OID, "ML-DSA-65", null, null, null));
    }

    @Test
    void mlDsa65_readThroughTheJdkCertificateFactory_stillReportsItsOid() throws Exception {
        X509Certificate jdkParsed = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(TestCertificates.der(TestCertificates.mlDsa65())));

        assertThat(CertificateKeyDetailsExtractor.from(jdkParsed).publicKeyAlgorithmOid())
                .isEqualTo(TestCertificates.ML_DSA_65_OID);
    }

    @Test
    void ecP384_reportsTheCurveNameNotItsOid() {
        CertificateKeyDetails details = CertificateKeyDetailsExtractor.from(TestCertificates.ecP384());

        assertThat(details).isEqualTo(new CertificateKeyDetails("1.2.840.10045.2.1", "P-384", "secp384r1", 384,
                "SHA-384"));
    }

    @Test
    void rsa_reportsItsModulusSizeAndSignatureHash() {
        CertificateKeyDetails details = CertificateKeyDetailsExtractor.from(
                TestCertificates.rsa(2048, "SHA256withRSA"));

        assertThat(details).isEqualTo(new CertificateKeyDetails("1.2.840.113549.1.1.1", null, null, 2048,
                "SHA-256", 2048));
    }

    @Test
    void rsaSignedWithSha1_reportsSha1() {
        assertThat(CertificateKeyDetailsExtractor.from(TestCertificates.rsa(2048, "SHA1withRSA")).signatureHash())
                .isEqualTo("SHA-1");
    }

    /** Issue #23: the signature's size is the issuer's, not the P-256 key's. 2047 bits need the same 256 bytes. */
    @ParameterizedTest
    @CsvSource({"2048, SHA256withRSA, 2048", "3072, SHA384withRSA, 3072", "2048, SHA256withRSAandMGF1, 2048",
            "2048, SHA3-256withRSA, 2048", "2047, SHA256withRSA, 2048"})
    void ecKeySignedWithRsa_reportsTheIssuersKeySize(int issuerBits, String algorithm, int reported) {
        CertificateKeyDetails details = CertificateKeyDetailsExtractor.from(
                TestCertificates.ecP256SignedByRsa(issuerBits, algorithm));

        assertThat(details.publicKeyParameterSet()).isEqualTo("P-256");
        assertThat(details.keySize()).isEqualTo(256);
        assertThat(details.signatureKeySize()).isEqualTo(reported);
    }

    @Test
    void rsaKeySignedWithEcdsa_reportsNoSignatureKeySize() {
        CertificateKeyDetails details = CertificateKeyDetailsExtractor.from(TestCertificates.rsaSignedByEcP256());

        assertThat(details.keySize()).isEqualTo(2048);
        assertThat(details.signatureHash()).isEqualTo("SHA-256");
        assertThat(details.signatureKeySize()).isNull();
    }

    @Test
    void ed25519_reportsTheParameterSetAndNoHash() {
        CertificateKeyDetails details = CertificateKeyDetailsExtractor.from(TestCertificates.ed25519());

        assertThat(details).isEqualTo(new CertificateKeyDetails("1.3.101.112", "Ed25519", null, null, null));
    }

    @Test
    void rsassaPss_reportsTheHashItsParametersName() {
        RSASSAPSSparams sha384 = new RSASSAPSSparams(
                new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha384, DERNull.INSTANCE),
                RSASSAPSSparams.DEFAULT_MASK_GEN_FUNCTION, RSASSAPSSparams.DEFAULT_SALT_LENGTH,
                RSASSAPSSparams.DEFAULT_TRAILER_FIELD);

        assertThat(CertificateKeyDetailsExtractor.signatureHash(
                new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS, sha384))).isEqualTo("SHA-384");
        assertThat(CertificateKeyDetailsExtractor.signatureHash(
                new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS, new RSASSAPSSparams())))
                .as("RFC 4055 default hash").isEqualTo("SHA-1");
    }

    @Test
    void nullCertificate_reportsNothing() {
        assertThat(CertificateKeyDetailsExtractor.from(null)).isEqualTo(CertificateKeyDetails.NONE);
    }
}
