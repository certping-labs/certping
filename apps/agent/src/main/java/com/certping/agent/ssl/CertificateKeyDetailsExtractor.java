// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.ssl;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.bouncycastle.asn1.teletrust.TeleTrusTNamedCurves;
import org.bouncycastle.asn1.nist.NISTNamedCurves;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.DSAParameter;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/**
 * Reads {@link CertificateKeyDetails} from a certificate with BouncyCastle, from the encoded
 * SubjectPublicKeyInfo rather than the JDK's key classes, so post-quantum and composite keys the JDK cannot
 * load still report their OID. Shared by issuance and by the Kubernetes, AWS ACM and Azure Key Vault discovery
 * adapters. Never throws: what cannot be read is null.
 */
public final class CertificateKeyDetailsExtractor {

    private static final String NIST_SIG = "2.16.840.1.101.3.4.3.";
    private static final String NIST_KEM = "2.16.840.1.101.3.4.4.";
    private static final String NIST_HASH = "2.16.840.1.101.3.4.2.";

    /** Parameter sets named by the key OID alone (FIPS 203, 204, 205; RFC 8410). */
    private static final Map<String, String> PARAMETER_SETS = new HashMap<>();
    /** The digest of each classical signature algorithm OID (RFC 4055, RFC 5758, FIPS 186). */
    private static final Map<String, String> SIGNATURE_HASHES = new HashMap<>();
    private static final Map<String, String> DIGESTS = new HashMap<>();
    /** RSA (PKCS #1 v1.5 with MD2 to SHA-512/256, and with SHA-3) and RSASSA-PSS (10) signatures. */
    private static final Set<String> RSA_SIGNATURES = Set.of(
            "1.2.840.113549.1.1.2", "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.10",
            "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13", "1.2.840.113549.1.1.14",
            "1.2.840.113549.1.1.15", "1.2.840.113549.1.1.16",
            NIST_SIG + "13", NIST_SIG + "14", NIST_SIG + "15", NIST_SIG + "16");

    static {
        PARAMETER_SETS.put(NIST_SIG + "17", "ML-DSA-44");
        PARAMETER_SETS.put(NIST_SIG + "18", "ML-DSA-65");
        PARAMETER_SETS.put(NIST_SIG + "19", "ML-DSA-87");
        PARAMETER_SETS.put(NIST_SIG + "32", "HashML-DSA-44");
        PARAMETER_SETS.put(NIST_SIG + "33", "HashML-DSA-65");
        PARAMETER_SETS.put(NIST_SIG + "34", "HashML-DSA-87");
        String[] slh = {"SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"};
        for (int i = 0; i < slh.length; i++) {
            PARAMETER_SETS.put(NIST_SIG + (20 + i), "SLH-DSA-" + slh[i]);
            PARAMETER_SETS.put(NIST_SIG + (35 + i), "HashSLH-DSA-" + slh[i]);
        }
        PARAMETER_SETS.put(NIST_KEM + "1", "ML-KEM-512");
        PARAMETER_SETS.put(NIST_KEM + "2", "ML-KEM-768");
        PARAMETER_SETS.put(NIST_KEM + "3", "ML-KEM-1024");
        PARAMETER_SETS.put("1.3.101.110", "X25519");
        PARAMETER_SETS.put("1.3.101.111", "X448");
        PARAMETER_SETS.put("1.3.101.112", "Ed25519");
        PARAMETER_SETS.put("1.3.101.113", "Ed448");

        SIGNATURE_HASHES.put("1.2.840.113549.1.1.2", "MD2");
        SIGNATURE_HASHES.put("1.2.840.113549.1.1.4", "MD5");
        SIGNATURE_HASHES.put("1.2.840.113549.1.1.5", "SHA-1");
        SIGNATURE_HASHES.put("1.2.840.113549.1.1.14", "SHA-224");
        SIGNATURE_HASHES.put("1.2.840.113549.1.1.11", "SHA-256");
        SIGNATURE_HASHES.put("1.2.840.113549.1.1.12", "SHA-384");
        SIGNATURE_HASHES.put("1.2.840.113549.1.1.13", "SHA-512");
        SIGNATURE_HASHES.put("1.2.840.113549.1.1.15", "SHA-512/224");
        SIGNATURE_HASHES.put("1.2.840.113549.1.1.16", "SHA-512/256");
        SIGNATURE_HASHES.put("1.2.840.10040.4.3", "SHA-1");
        SIGNATURE_HASHES.put(NIST_SIG + "1", "SHA-224");
        SIGNATURE_HASHES.put(NIST_SIG + "2", "SHA-256");
        SIGNATURE_HASHES.put("1.2.840.10045.4.1", "SHA-1");
        SIGNATURE_HASHES.put("1.2.840.10045.4.3.1", "SHA-224");
        SIGNATURE_HASHES.put("1.2.840.10045.4.3.2", "SHA-256");
        SIGNATURE_HASHES.put("1.2.840.10045.4.3.3", "SHA-384");
        SIGNATURE_HASHES.put("1.2.840.10045.4.3.4", "SHA-512");
        String[] sha3 = {"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"};
        for (int i = 0; i < sha3.length; i++) {
            SIGNATURE_HASHES.put(NIST_SIG + (9 + i), sha3[i]);
            SIGNATURE_HASHES.put(NIST_SIG + (13 + i), sha3[i]);
        }

        DIGESTS.put("1.2.840.113549.2.2", "MD2");
        DIGESTS.put("1.2.840.113549.2.5", "MD5");
        DIGESTS.put("1.3.14.3.2.26", "SHA-1");
        DIGESTS.put(NIST_HASH + "1", "SHA-256");
        DIGESTS.put(NIST_HASH + "2", "SHA-384");
        DIGESTS.put(NIST_HASH + "3", "SHA-512");
        DIGESTS.put(NIST_HASH + "4", "SHA-224");
        DIGESTS.put(NIST_HASH + "5", "SHA-512/224");
        DIGESTS.put(NIST_HASH + "6", "SHA-512/256");
        DIGESTS.put(NIST_HASH + "7", "SHA3-224");
        DIGESTS.put(NIST_HASH + "8", "SHA3-256");
        DIGESTS.put(NIST_HASH + "9", "SHA3-384");
        DIGESTS.put(NIST_HASH + "10", "SHA3-512");
    }

    private CertificateKeyDetailsExtractor() {
    }

    public static CertificateKeyDetails from(X509Certificate certificate) {
        if (certificate == null) {
            return CertificateKeyDetails.NONE;
        }
        try {
            Certificate parsed = Certificate.getInstance(certificate.getEncoded());
            return from(parsed.getSubjectPublicKeyInfo(), parsed.getSignatureAlgorithm())
                    .withSignatureKeySize(signatureKeySize(parsed));
        } catch (Exception | LinkageError e) {
            return CertificateKeyDetails.NONE;
        }
    }

    static CertificateKeyDetails from(SubjectPublicKeyInfo publicKey, AlgorithmIdentifier signature) {
        String signatureHash = signatureHash(signature);
        AlgorithmIdentifier algorithm = publicKey.getAlgorithm();
        ASN1ObjectIdentifier oid = algorithm.getAlgorithm();
        try {
            if (isEllipticCurve(oid)) {
                return ellipticCurve(oid.getId(), algorithm.getParameters(), signatureHash);
            }
            if (isRsa(oid)) {
                int bits = RSAPublicKey.getInstance(publicKey.parsePublicKey()).getModulus().bitLength();
                return new CertificateKeyDetails(oid.getId(), null, null, bits, signatureHash);
            }
            if (X9ObjectIdentifiers.id_dsa.equals(oid) && algorithm.getParameters() != null) {
                int bits = DSAParameter.getInstance(algorithm.getParameters()).getP().bitLength();
                return new CertificateKeyDetails(oid.getId(), null, null, bits, signatureHash);
            }
        } catch (Exception e) {
            // The key's parameters did not parse; still report its OID.
        }
        return new CertificateKeyDetails(oid.getId(), PARAMETER_SETS.get(oid.getId()), null, null, signatureHash);
    }

    private static CertificateKeyDetails ellipticCurve(String oid, ASN1Encodable parameters, String signatureHash) {
        if (!(parameters instanceof ASN1ObjectIdentifier curve)) {
            // Explicit curve parameters (rare, and discouraged by RFC 5480): no name to report.
            return new CertificateKeyDetails(oid, null, null, null, signatureHash);
        }
        String secName = SECNamedCurves.getName(curve);
        String curveName = secName != null ? secName : TeleTrusTNamedCurves.getName(curve);
        if (curveName == null) {
            curveName = ECNamedCurveTable.getName(curve);
        }
        String nistName = NISTNamedCurves.getName(curve);
        X9ECParameters params = ECNamedCurveTable.getByOID(curve);
        Integer bits = params != null ? params.getN().bitLength() : null;
        return new CertificateKeyDetails(oid, nistName != null ? nistName : curveName, curveName, bits, signatureHash);
    }

    /** The digest of the issuer signature; for RSASSA-PSS the one its parameters name (SHA-1 by default). */
    static String signatureHash(AlgorithmIdentifier signature) {
        if (signature == null) {
            return null;
        }
        String oid = signature.getAlgorithm().getId();
        if (PKCSObjectIdentifiers.id_RSASSA_PSS.getId().equals(oid)) {
            try {
                RSASSAPSSparams params = RSASSAPSSparams.getInstance(signature.getParameters());
                return DIGESTS.get(params.getHashAlgorithm().getAlgorithm().getId());
            } catch (Exception e) {
                return null;
            }
        }
        return SIGNATURE_HASHES.get(oid);
    }

    /**
     * The size of the issuer's RSA key: an RSA signature is as long as the modulus in whole bytes (RFC 8017),
     * so 2047 bits read as 2048. Null for every other signature, whose length does not give the key.
     */
    private static Integer signatureKeySize(Certificate certificate) {
        if (!RSA_SIGNATURES.contains(certificate.getSignatureAlgorithm().getAlgorithm().getId())) {
            return null;
        }
        int bytes = certificate.getSignature().getBytes().length;
        return bytes == 0 ? null : bytes * Byte.SIZE;
    }

    private static boolean isEllipticCurve(ASN1ObjectIdentifier oid) {
        String id = oid.getId();
        return X9ObjectIdentifiers.id_ecPublicKey.equals(oid) || "1.3.132.1.12".equals(id) || "1.3.132.1.13".equals(id);
    }

    private static boolean isRsa(ASN1ObjectIdentifier oid) {
        return PKCSObjectIdentifiers.rsaEncryption.equals(oid) || PKCSObjectIdentifiers.id_RSASSA_PSS.equals(oid)
                || PKCSObjectIdentifiers.id_RSAES_OAEP.equals(oid);
    }
}
