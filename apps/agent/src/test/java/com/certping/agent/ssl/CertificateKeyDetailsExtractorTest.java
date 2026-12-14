// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.ssl;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.junit.jupiter.api.Test;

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
                "SHA-256"));
    }

    @Test
    void rsaSignedWithSha1_reportsSha1() {
        assertThat(CertificateKeyDetailsExtractor.from(TestCertificates.rsa(2048, "SHA1withRSA")).signatureHash())
                .isEqualTo("SHA-1");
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
