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
    /** {@code etp_} + 24 hex. */
    private String requestId;
    private String correlationId;
    /** ISO-8601 UTC. */
    private String requestedAt;
    private List<Probe> probes;

    public record Probe(String endpointXref, String host, int port) {
    }
}
