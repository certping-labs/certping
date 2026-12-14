// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.ssl;

import lombok.extern.slf4j.Slf4j;

import java.util.Locale;

/** The key the agent generates for a new certificate, chosen per organization on the server. */
@Slf4j
public enum IssuanceKeyType {
    ECDSA_P256("ECDSA", 256),
    RSA_3072("RSA", 3072);

    /** A message from a server that sends no key type, or one this agent does not know. */
    public static final IssuanceKeyType DEFAULT = ECDSA_P256;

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
            return DEFAULT;
        }
        try {
            return valueOf(value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            log.warn("Unknown certificate key type '{}', using {}", value, DEFAULT);
            return DEFAULT;
        }
    }
}
