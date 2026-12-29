// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.messaging.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.Builder;
import lombok.Data;
import lombok.extern.jackson.Jacksonized;

import java.util.List;

/**
 * Published to the organization's inbound queue with MessageType=ENDPOINT_TLS_PROBE: at most
 * {@link #MAX_PROBES} hosts for the agent to probe. The agent answers with one ENDPOINT_TLS_PROBE_RESPONSE.
 */
@Data
@Jacksonized
@Builder
@JsonInclude(JsonInclude.Include.NON_NULL)
public class EndpointTlsProbeCommand {

    public static final int MAX_PROBES = 50;

    private String organizationId;
    private String orgType;
    /** {@code etp_} or {@code dvp_} (a deployment check) + 24 hex. */
    private String requestId;
    private String correlationId;
    /** ISO-8601 UTC. */
    private String requestedAt;
    /** True asks only for the certificate served; an agent that does not know it runs the full probe. */
    private Boolean certificateOnly;
    /** {@code RSA} or {@code ECDSA}: the certificate to ask for when a server holds one of each; null asks for either. */
    private String keyAlgorithm;
    private List<Probe> probes;

    /** @param serverName the name to ask for (SNI) when it is not the host; read only with {@code certificateOnly} */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Probe(String endpointXref, String host, int port, String serverName) {

        public Probe(String endpointXref, String host, int port) {
            this(endpointXref, host, port, null);
        }
    }
}
