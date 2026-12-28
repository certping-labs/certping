// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.model.message;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * Inbound {@code ENDPOINT_TLS_PROBE} job: TLS handshakes with up to 50 hosts in the customer's network.
 * The probes only read handshakes, so a redelivered job just probes again and the server keeps the newest
 * answer for its {@code requestId}.
 */
@Data
@NoArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class EndpointTlsProbeMessage {
    private String organizationId;
    private String orgType;
    private String requestId;
    private String correlationId;
    private String requestedAt;
    /** One handshake per host, only to read the certificate it serves; the post-quantum and version checks are skipped. */
    private boolean certificateOnly;
    /**
     * {@code RSA} or {@code ECDSA}: the key of the certificate looked for, so that a server holding one of each
     * shows that one. Read only with {@code certificateOnly}; null or anything else accepts either.
     */
    private String keyAlgorithm;
    private List<Probe> probes;

    @Data
    @NoArgsConstructor
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Probe {
        private String endpointXref;
        private String host;
        private Integer port;
        /** The name to ask for (SNI) when it is not the host; read only with {@code certificateOnly}. */
        private String serverName;
    }
}
