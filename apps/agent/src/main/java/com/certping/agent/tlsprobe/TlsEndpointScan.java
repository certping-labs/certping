// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import com.certping.agent.model.message.EndpointTlsProbeResult;

import java.security.cert.X509Certificate;

/**
 * What a discovery scan of one endpoint showed. The last three are null unless the handshake reached the
 * server's certificate.
 *
 * @param keyExchangeGroup       the IANA or JSSE name of the group the server chose; null when it used none or it could not be read
 * @param postQuantumKeyExchange whether that group is an ML-KEM hybrid; null when this runtime cannot offer one
 */
public record TlsEndpointScan(EndpointTlsProbeResult result, X509Certificate leaf, String keyExchangeGroup,
                              Boolean postQuantumKeyExchange) {
}
