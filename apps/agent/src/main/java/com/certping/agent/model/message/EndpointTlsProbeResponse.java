// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.model.message;

import lombok.Builder;
import lombok.Value;

import java.util.List;

/** Outbound {@code ENDPOINT_TLS_PROBE_RESPONSE}: one per job, with a result for every probe. */
@Value
@Builder
public class EndpointTlsProbeResponse {
    String organizationId;
    String requestId;
    List<EndpointTlsProbeResult> results;
}
