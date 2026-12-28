// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.messaging.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/** The agent's ENDPOINT_TLS_PROBE_RESPONSE: one result per probe of the job. */
@Data
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class EndpointTlsProbeResponse {

    private String organizationId;
    private String requestId;
    private List<Result> results;

    /** One host's probe. Only {@code HANDSHAKE_COMPLETED} sets the fields after {@code outcome}. */
    @Data
    @Builder(toBuilder = true)
    @NoArgsConstructor
    @AllArgsConstructor
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Result {
        private String endpointXref;
        private String host;
        private Integer port;
        /** The SNI name the agent used, when the job named one; null from agents that do not know it. */
        private String serverName;
        private String checkedAt;
        private String outcome;
        private String tlsVersion;
        private String cipherSuite;
        private String pqKeyExchange;
        private String otherPqGroups;
        /** SecP256r1MLKEM768 or SecP384r1MLKEM1024, whichever the server chose; null from agents before it was sent. */
        private String otherPqGroup;
        private Handshake tls12;
        private Handshake legacyTls;
        private String chainTrust;
        private Boolean chainTruncated;
        private List<Certificate> certificates;
        private String errorCode;
        private String errorMessage;
        /** For a certificate-only job, what each address of the host showed; null from agents before it was sent. */
        private List<Address> addresses;
        /** How many addresses of the host the agent left out. */
        private Integer addressesSkipped;
    }

    @Data
    @NoArgsConstructor
    @AllArgsConstructor
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Address {
        private String address;
        private String outcome;
        private String errorCode;
        private String sha256Fingerprint;
        private String notAfter;
    }

    @Data
    @NoArgsConstructor
    @AllArgsConstructor
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Handshake {
        private String acceptance;
        private String cipherSuite;
    }

    /** As presented by the server, leaf first. */
    @Data
    @Builder(toBuilder = true)
    @NoArgsConstructor
    @AllArgsConstructor
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Certificate {
        private String subject;
        private String issuer;
        private String serialHex;
        private String notBefore;
        private String notAfter;
        private String keyAlgorithm;
        private Integer keyBits;
        private String curve;
        private String signatureAlgorithm;
        private String sha256Fingerprint;
        private Boolean selfSigned;
    }
}
