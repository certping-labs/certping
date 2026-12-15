// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.enums;

/**
 * The key the agent generates for a certificate. Mirrors IssuanceKeyType in the agent, which falls back to
 * ECDSA_P256 for a value it does not know. An organization chooses only a selectable one; the others keep a
 * certificate's current key on a target that cannot change it (see IssuanceKeyTypeResolver).
 */
public enum IssuanceKeyType {
    ECDSA_P256(true),
    RSA_3072(true),
    RSA_2048(false),
    RSA_4096(false),
    ECDSA_P384(false),
    ECDSA_P521(false);

    public static final IssuanceKeyType DEFAULT = ECDSA_P256;

    private final boolean selectable;

    IssuanceKeyType(boolean selectable) {
        this.selectable = selectable;
    }

    /** Whether an organization can choose it (organizations.issuance_key_type allows only these). */
    public boolean selectable() {
        return selectable;
    }

    public boolean ecdsa() {
        return this == ECDSA_P256 || this == ECDSA_P384 || this == ECDSA_P521;
    }

    /**
     * The key type of an issued certificate, from its stored algorithm ("RSA", "EC" or "ECDSA") and size; null when
     * the agent cannot generate that key.
     */
    public static IssuanceKeyType of(String algorithm, Integer keySize) {
        if (algorithm == null || keySize == null) {
            return null;
        }
        String normalized = algorithm.trim().toUpperCase(java.util.Locale.ROOT);
        if ("RSA".equals(normalized)) {
            return switch (keySize) {
                case 2048 -> RSA_2048;
                case 3072 -> RSA_3072;
                case 4096 -> RSA_4096;
                default -> null;
            };
        }
        if ("EC".equals(normalized) || "ECDSA".equals(normalized)) {
            return switch (keySize) {
                case 256 -> ECDSA_P256;
                case 384 -> ECDSA_P384;
                case 521 -> ECDSA_P521;
                default -> null;
            };
        }
        return null;
    }
}
