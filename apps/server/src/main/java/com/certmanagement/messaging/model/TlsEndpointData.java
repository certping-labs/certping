// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.messaging.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.List;

/**
 * Where TLS endpoint discovery found a certificate and what the handshake negotiated. The endpoint chose the
 * chain, so nothing in it is trusted.
 *
 * @param protocol               {@code TLS}, {@code SMTP_STARTTLS} or {@code IMAP_STARTTLS}
 * @param tlsVersion             {@code TLS 1.3} or {@code TLS 1.2}
 * @param keyExchangeGroup       such as {@code X25519MLKEM768}; null when no named group was used or read
 * @param postQuantumKeyExchange null when the agent could not offer a post-quantum group or read the one chosen
 * @param chainTrust             the agent's verdict: {@code TRUSTED}, {@code PRIVATE_CA}, {@code UNKNOWN_ISSUER}, ...
 * @param chain                  as served, leaf first
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record TlsEndpointData(String host, Integer port, String protocol, String tlsVersion, String cipherSuite,
                              String keyExchangeGroup, Boolean postQuantumKeyExchange, String chainTrust,
                              List<Certificate> chain) implements ProviderDiscoveryData {

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Certificate(String subject, String issuer, String serialHex, String notBefore, String notAfter,
                              String keyAlgorithm, Integer keyBits, String curve, String signatureAlgorithm,
                              String sha256Fingerprint, Boolean selfSigned) {
    }
}
