// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.ssl;

import lombok.extern.slf4j.Slf4j;

import java.util.Locale;

/** The key the agent generates for a new certificate, chosen per organization on the server. */
@Slf4j
public enum IssuanceKeyType {
    ECDSA_P256("ECDSA", 256),
    RSA_3072("RSA", 3072),
    /**
     * What every certificate got before the server sent a key type. Like the two below, never an organization's
     * choice: the server sends it to keep a certificate's current key on a target that cannot change it (ACM).
     */
    RSA_2048("RSA", 2048),
    RSA_4096("RSA", 4096),
    ECDSA_P384("ECDSA", 384),
    ECDSA_P521("ECDSA", 521);

    /** A key type this agent does not know, from a newer server. */
    public static final IssuanceKeyType DEFAULT = ECDSA_P256;
    /**
     * A message with no key type comes from a server older than the organization setting, which can neither
     * choose a key nor keep Azure Front Door on RSA, so the agent keeps the key those servers always got.
     */
    public static final IssuanceKeyType LEGACY = RSA_2048;

    private final String algorithm;
    private final int keySize;

    IssuanceKeyType(String algorithm, int keySize) {
        this.algorithm = algorithm;
        this.keySize = keySize;
    }

    public String algorithm() {
        return algorithm;
    }

    public int keySize() {
        return keySize;
    }

    public static IssuanceKeyType fromWire(String value) {
        if (value == null || value.isBlank()) {
            return LEGACY;
        }
        try {
            return valueOf(value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            log.warn("Unknown certificate key type '{}', using {}", value, DEFAULT);
            return DEFAULT;
        }
    }
}
