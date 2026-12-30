// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.ssl;

/**
 * The public key and signature facts the server's PQC classifier reads by OID, taken from the certificate's
 * SubjectPublicKeyInfo and signature algorithm. All fields are nullable: extraction is best-effort.
 *
 * @param publicKeyAlgorithmOid  the SubjectPublicKeyInfo algorithm OID (2.16.840.1.101.3.4.3.18 for ML-DSA-65)
 * @param publicKeyParameterSet  the parameter set or curve (ML-DSA-65, P-256, Ed25519); null for RSA and DSA
 * @param curveName              the curve name (secp256r1), never its OID; null for keys without a curve
 * @param keySize                bits for RSA, DSA and EC keys; null where a size is not meaningful
 * @param signatureHash          the digest of the issuer signature (SHA-256); null for ML-DSA, EdDSA and
 *                               signature algorithms without a separate digest
 * @param signatureKeySize       bits of the issuer's RSA key, from the length of the signature; null when the
 *                               signature is not RSA or RSASSA-PSS
 */
public record CertificateKeyDetails(String publicKeyAlgorithmOid, String publicKeyParameterSet, String curveName,
                                    Integer keySize, String signatureHash, Integer signatureKeySize) {

    public static final CertificateKeyDetails NONE = new CertificateKeyDetails(null, null, null, null, null);

    /** Details without the issuer's key size, which {@link #withSignatureKeySize} adds. */
    public CertificateKeyDetails(String publicKeyAlgorithmOid, String publicKeyParameterSet, String curveName,
                                 Integer keySize, String signatureHash) {
        this(publicKeyAlgorithmOid, publicKeyParameterSet, curveName, keySize, signatureHash, null);
    }

    CertificateKeyDetails withSignatureKeySize(Integer bits) {
        return new CertificateKeyDetails(publicKeyAlgorithmOid, publicKeyParameterSet, curveName, keySize,
                signatureHash, bits);
    }
}
