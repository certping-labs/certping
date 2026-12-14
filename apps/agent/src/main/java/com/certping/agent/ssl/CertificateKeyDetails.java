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
 */
public record CertificateKeyDetails(String publicKeyAlgorithmOid, String publicKeyParameterSet, String curveName,
                                    Integer keySize, String signatureHash) {

    public static final CertificateKeyDetails NONE = new CertificateKeyDetails(null, null, null, null, null);
}
