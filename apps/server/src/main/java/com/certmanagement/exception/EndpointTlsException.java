// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.exception;

import org.springframework.http.HttpStatus;

/** An endpoint TLS readiness request refused with a stable code the page branches on. */
public class EndpointTlsException extends RuntimeException {

    public static final String INVALID_ENDPOINT = "INVALID_ENDPOINT";
    public static final String ENDPOINT_EXISTS = "ENDPOINT_EXISTS";
    public static final String ENDPOINT_MANAGED = "ENDPOINT_MANAGED";
    public static final String NO_AGENT = "NO_AGENT";
    public static final String AGENT_OFFLINE = "AGENT_OFFLINE";

    private final HttpStatus status;
    private final String code;

    private EndpointTlsException(HttpStatus status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public static EndpointTlsException invalid(String message) {
        return new EndpointTlsException(HttpStatus.BAD_REQUEST, INVALID_ENDPOINT, message);
    }

    public static EndpointTlsException exists() {
        return new EndpointTlsException(HttpStatus.CONFLICT, ENDPOINT_EXISTS,
                "This host and port are already checked.");
    }

    public static EndpointTlsException managed() {
        return new EndpointTlsException(HttpStatus.CONFLICT, ENDPOINT_MANAGED,
                "This host comes from a certificate CertPing manages; it is removed when the certificate is no "
                        + "longer managed.");
    }

    public static EndpointTlsException noAgent() {
        return new EndpointTlsException(HttpStatus.CONFLICT, NO_AGENT,
                "No agent is connected to this organization, so nothing can check the endpoints. Add an agent "
                        + "and try again.");
    }

    public static EndpointTlsException agentOffline() {
        return new EndpointTlsException(HttpStatus.CONFLICT, AGENT_OFFLINE,
                "No agent of this organization has been seen recently, so nothing would check the endpoints. "
                        + "Start the agent or reconnect it, then try again.");
    }

    public HttpStatus getStatus() {
        return status;
    }

    public String getCode() {
        return code;
    }
}
