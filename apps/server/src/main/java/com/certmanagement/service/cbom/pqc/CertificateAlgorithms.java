// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom.pqc;

/**
 * The algorithm facts stored for one certificate; any of them may be null. Rows stored before CertPing
 * kept OIDs carry only the names, the key size and the curve OID.
 *
 * @param publicKeyAlgorithmOid  the SubjectPublicKeyInfo algorithm OID
 * @param publicKeyAlgorithm     the readable key algorithm (RSA, EC, Ed25519, ML-DSA, RSA_2048, EC-HSM)
 * @param publicKeyParameterSet  the parameter set or curve the agent reported (ML-DSA-65, P-256)
 * @param keySize                the key size in bits for RSA, EC, DSA and DH
 * @param curve                  the curve name (secp256r1) or, in older rows, its OID
 * @param signatureAlgorithmOid  the issuer's signature algorithm OID
 * @param signatureAlgorithm     the issuer's signature algorithm name (SHA256withRSA)
 * @param signatureHash          the signature's digest (SHA-256), null for pure signatures such as ML-DSA
 * @param signatureKeySize       the issuer's RSA key size in bits, read from the signature's length; null when not
 *                               recorded (rows stored before agents sent it) or not RSA
 */
public record CertificateAlgorithms(String publicKeyAlgorithmOid, String publicKeyAlgorithm,
                                    String publicKeyParameterSet, Integer keySize, String curve,
                                    String signatureAlgorithmOid, String signatureAlgorithm,
                                    String signatureHash, Integer signatureKeySize) {

    /** Only the key, for callers that have no signature (an endpoint's leaf key). */
    public static CertificateAlgorithms keyOnly(String publicKeyAlgorithm, Integer keySize, String curve) {
        return new CertificateAlgorithms(null, publicKeyAlgorithm, null, keySize, curve, null, null, null, null);
    }
}
