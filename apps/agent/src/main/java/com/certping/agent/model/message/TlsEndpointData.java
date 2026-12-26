// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.model.message;

import com.certping.agent.model.message.EndpointTlsProbeResult.ChainTrust;
import com.certping.agent.model.message.EndpointTlsProbeResult.PresentedCertificate;
import lombok.Builder;
import lombok.Value;

import java.util.List;

/** Where a discovered certificate was served and what the handshake negotiated. */
@Value
@Builder
public class TlsEndpointData {
    String host;
    int port;
    Protocol protocol;
    /** {@code TLS 1.3} or {@code TLS 1.2}. */
    String tlsVersion;
    String cipherSuite;
    /** Such as {@code X25519MLKEM768} or {@code x25519}; null when no named group was used or read. */
    String keyExchangeGroup;
    /** Null when the agent could not offer a post-quantum group or read the one chosen. */
    Boolean postQuantumKeyExchange;
    ChainTrust chainTrust;
    /** As served, leaf first, at most 8. The endpoint chose them: they are evidence, not trusted data. */
    List<PresentedCertificate> chain;

    public enum Protocol { TLS, SMTP_STARTTLS, IMAP_STARTTLS }
}
