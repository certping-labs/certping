// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.enums;

/**
 * The key the agent generates for an organization's new certificates. Mirrors IssuanceKeyType in the agent, which
 * falls back to ECDSA_P256 for a value it does not know.
 */
public enum IssuanceKeyType {
    ECDSA_P256,
    RSA_3072;

    public static final IssuanceKeyType DEFAULT = ECDSA_P256;
}
