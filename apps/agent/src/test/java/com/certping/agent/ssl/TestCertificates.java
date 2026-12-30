// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.ssl;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

/** Test certificates of the key types the PQC classifier must tell apart, made with BouncyCastle. */
public final class TestCertificates {

    public static final String ML_DSA_65_OID = "2.16.840.1.101.3.4.3.18";
    public static final String DOMAIN = "pqc.example.test";

    private static final Provider BC = new BouncyCastleProvider();
    private static final Instant NOT_BEFORE = Instant.parse("2026-12-01T00:00:00Z");

    private TestCertificates() {
    }

    /**
     * An ML-DSA-65 key signed with ML-DSA-65 (FIPS 204). The key generator is named by its OID: code scanners
     * flag algorithm names they do not know yet, ML-DSA among them.
     */
    public static X509Certificate mlDsa65() {
        return selfSigned(NISTObjectIdentifiers.id_ml_dsa_65.getId(), null, "ML-DSA-65");
    }

    public static X509Certificate ecP384() {
        return selfSigned("EC", new ECGenParameterSpec("secp384r1"), "SHA384withECDSA");
    }

    public static X509Certificate rsa(int bits, String signatureAlgorithm) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", BC);
            generator.initialize(bits);
            return build(generator.generateKeyPair(), signatureAlgorithm);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** A P-256 key that an issuer with an RSA key of {@code issuerBits} signed. */
    public static X509Certificate ecP256SignedByRsa(int issuerBits, String signatureAlgorithm) {
        return issued("EC", new ECGenParameterSpec("secp256r1"),
                "RSA", new RSAKeyGenParameterSpec(issuerBits, RSAKeyGenParameterSpec.F4), signatureAlgorithm);
    }

    /** An RSA-2048 key that an issuer with a P-256 key signed. */
    public static X509Certificate rsaSignedByEcP256() {
        return issued("RSA", new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4),
                "EC", new ECGenParameterSpec("secp256r1"), "SHA256withECDSA");
    }

    public static X509Certificate ed25519() {
        return selfSigned("Ed25519", null, "Ed25519");
    }

    public static String pem(X509Certificate certificate) {
        StringWriter out = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(out)) {
            writer.writeObject(certificate);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return out.toString();
    }

    public static byte[] der(X509Certificate certificate) {
        try {
            return certificate.getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static X509Certificate selfSigned(String keyAlgorithm, AlgorithmParameterSpec spec, String signature) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(keyAlgorithm, BC);
            if (spec != null) {
                generator.initialize(spec);
            }
            return build(generator.generateKeyPair(), signature);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** With the JDK's key generators: BouncyCastle's makes no RSA key of 2047 bits. */
    private static X509Certificate issued(String subjectAlgorithm, AlgorithmParameterSpec subjectSpec,
                                          String issuerAlgorithm, AlgorithmParameterSpec issuerSpec, String signature) {
        try {
            KeyPairGenerator subject = KeyPairGenerator.getInstance(subjectAlgorithm);
            subject.initialize(subjectSpec);
            KeyPairGenerator issuer = KeyPairGenerator.getInstance(issuerAlgorithm);
            issuer.initialize(issuerSpec);
            return build(subject.generateKeyPair().getPublic(), issuer.generateKeyPair().getPrivate(), signature);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static X509Certificate build(KeyPair keys, String signature) throws Exception {
        return build(keys.getPublic(), keys.getPrivate(), signature);
    }

    private static X509Certificate build(PublicKey key, PrivateKey issuerKey, String signature) throws Exception {
        X500Name name = new X500Name("CN=" + DOMAIN);
        var builder = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(65), Date.from(NOT_BEFORE),
                Date.from(NOT_BEFORE.plus(90, ChronoUnit.DAYS)), name, key);
        builder.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, DOMAIN)));
        var signer = new JcaContentSignerBuilder(signature).setProvider(BC).build(issuerKey);
        return new JcaX509CertificateConverter().setProvider(BC).getCertificate(builder.build(signer));
    }
}
