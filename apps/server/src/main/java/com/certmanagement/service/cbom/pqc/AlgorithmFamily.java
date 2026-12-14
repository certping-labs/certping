// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom.pqc;

/**
 * The algorithm families the PQC classifier tells apart. Each family has one transition rule in
 * {@link QuantumClassifier}; the parameter set and strength come from {@link AlgorithmInfo}.
 */
public enum AlgorithmFamily {
    RSA(Use.SIGNATURE, true),
    RSA_PSS(Use.SIGNATURE, true),
    DSA(Use.SIGNATURE, true),
    ECDSA(Use.SIGNATURE, true),
    EDDSA(Use.SIGNATURE, true),
    /** X25519 and X448 key agreement (RFC 8410). */
    XDH(Use.KEY_AGREEMENT, true),
    /** Finite-field Diffie-Hellman. */
    DH(Use.KEY_AGREEMENT, true),
    ML_DSA(Use.SIGNATURE, false),
    SLH_DSA(Use.SIGNATURE, false),
    ML_KEM(Use.KEY_ENCAPSULATION, false),
    /** LMS and HSS stateful hash-based signatures (SP 800-208). */
    LMS(Use.SIGNATURE, false),
    /** XMSS and XMSS^MT stateful hash-based signatures (SP 800-208). */
    XMSS(Use.SIGNATURE, false),
    /** FN-DSA (Falcon): FIPS 206 is not final, so it is never counted as approved. */
    FN_DSA(Use.SIGNATURE, false),
    /** A composite of ML-DSA and a classical signature (IETF LAMPS drafts, BouncyCastle). */
    COMPOSITE_ML_DSA(Use.SIGNATURE, false),
    UNKNOWN(Use.UNKNOWN, false);

    /** What a key of the family is used for, as CycloneDX names the primitive. */
    public enum Use { SIGNATURE, KEY_AGREEMENT, KEY_ENCAPSULATION, UNKNOWN }

    private final Use use;
    private final boolean quantumVulnerable;

    AlgorithmFamily(Use use, boolean quantumVulnerable) {
        this.use = use;
        this.quantumVulnerable = quantumVulnerable;
    }

    public Use use() {
        return use;
    }

    /** True for public-key algorithms a cryptographically relevant quantum computer breaks. */
    public boolean quantumVulnerable() {
        return quantumVulnerable;
    }
}
