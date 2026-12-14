// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom.pqc;

/**
 * What the catalog knows about one public key or signature algorithm.
 *
 * @param family         the algorithm family
 * @param parameterSet   the parameter set or curve (ML-DSA-65, SLH-DSA-SHA2-128s, P-256), null when the
 *                       algorithm has none or it is not known
 * @param nistCategory   the NIST post-quantum security category (1 to 5) for a post-quantum algorithm,
 *                       0 for a quantum-vulnerable one, null when not known
 * @param classicalBits  classical security strength in bits, null when not known
 * @param hash           the digest a signature algorithm uses (SHA-256), null for a key or a pure signature
 */
public record AlgorithmInfo(AlgorithmFamily family, String parameterSet, Integer nistCategory,
                            Integer classicalBits, String hash) {

    public static final AlgorithmInfo UNKNOWN = new AlgorithmInfo(AlgorithmFamily.UNKNOWN, null, null, null, null);

    static AlgorithmInfo classical(AlgorithmFamily family, String parameterSet, Integer classicalBits) {
        return new AlgorithmInfo(family, parameterSet, 0, classicalBits, null);
    }

    static AlgorithmInfo postQuantum(AlgorithmFamily family, String parameterSet, Integer nistCategory,
                                     Integer classicalBits) {
        return new AlgorithmInfo(family, parameterSet, nistCategory, classicalBits, null);
    }

    static AlgorithmInfo signature(AlgorithmFamily family, String hash) {
        return new AlgorithmInfo(family, null, family.quantumVulnerable() ? 0 : null, null, hash);
    }

    public boolean known() {
        return family != AlgorithmFamily.UNKNOWN;
    }

    public boolean quantumVulnerable() {
        return family.quantumVulnerable();
    }

    AlgorithmInfo withClassicalBits(Integer bits) {
        return new AlgorithmInfo(family, parameterSet, nistCategory, bits, hash);
    }

    AlgorithmInfo withParameterSet(String set) {
        return new AlgorithmInfo(family, set, nistCategory, classicalBits, hash);
    }

    AlgorithmInfo withHash(String digest) {
        return new AlgorithmInfo(family, parameterSet, nistCategory, classicalBits, digest);
    }
}
