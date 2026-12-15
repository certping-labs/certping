// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.policy;

/** What a crypto policy rule checks, and over which assets. */
public enum CryptoPolicyRuleKind {

    /** {@code family} RSA or EC keys of at least {@code minBits} bits. */
    CERT_MIN_KEY_SIZE(Scope.CERTIFICATE),
    /** None of the quantum statuses in {@code values}. */
    CERT_FORBIDDEN_QUANTUM_STATUS(Scope.CERTIFICATE),
    /** A public key whose family (ML_DSA) or parameter set (ML-DSA-87) is in {@code values}. */
    CERT_ALLOWED_KEY_ALGORITHMS(Scope.CERTIFICATE),
    /** An issuer signature whose family or parameter set is in {@code values}. */
    CERT_ALLOWED_SIGNATURE_ALGORITHMS(Scope.CERTIFICATE),
    /** An issuer signature digest in {@code values}; ML-DSA, SLH-DSA and EdDSA, which fix it internally, pass. */
    CERT_ALLOWED_SIGNATURE_HASHES(Scope.CERTIFICATE),
    /** {@code minimum} HYBRID: any post-quantum hybrid group accepted. */
    ENDPOINT_PQ_KEY_EXCHANGE(Scope.ENDPOINT),
    /** {@code minimum} TLS 1.2 or TLS 1.3, and no older version accepted. */
    ENDPOINT_MIN_TLS_VERSION(Scope.ENDPOINT),
    /** A pqc-score-v1 grade of at least {@code minimum}. */
    ENDPOINT_MIN_GRADE(Scope.ENDPOINT),
    /** A negotiated cipher suite in {@code values}. */
    ENDPOINT_ALLOWED_CIPHER_SUITES(Scope.ENDPOINT);

    public enum Scope { CERTIFICATE, ENDPOINT }

    private final Scope scope;

    CryptoPolicyRuleKind(Scope scope) {
        this.scope = scope;
    }

    public Scope scope() {
        return scope;
    }
}
