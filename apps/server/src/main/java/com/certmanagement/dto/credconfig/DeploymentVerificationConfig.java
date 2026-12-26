// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.dto.credconfig;

import com.certmanagement.exception.BadRequestException;
import com.certmanagement.service.endpoint.EndpointHosts;
import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * The endpoints that must serve a certificate after it is deployed to a target, and for how many minutes to
 * keep checking. In a request, null leaves the setting as it is and no endpoints turns the check off.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record DeploymentVerificationConfig(List<Endpoint> endpoints, Integer retryMinutes) {

    public static final int MAX_ENDPOINTS = 10;
    public static final int DEFAULT_RETRY_MINUTES = 10;
    public static final int MAX_RETRY_MINUTES = 1440;
    private static final int DEFAULT_PORT = 443;

    /** @param serverName the name to ask for (SNI) when it is not the host */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Endpoint(String host, Integer port, String serverName) {
    }

    public boolean off() {
        return endpoints == null || endpoints.isEmpty();
    }

    /** The setting as it is stored; throws {@link BadRequestException} when it is not valid. */
    public DeploymentVerificationConfig normalized() {
        if (off()) {
            return new DeploymentVerificationConfig(List.of(), null);
        }
        int minutes = retryMinutes == null ? DEFAULT_RETRY_MINUTES : retryMinutes;
        if (minutes < 1 || minutes > MAX_RETRY_MINUTES) {
            throw new BadRequestException("verification.retryMinutes must be from 1 to " + MAX_RETRY_MINUTES);
        }
        Set<Endpoint> unique = new LinkedHashSet<>();
        for (Endpoint endpoint : endpoints) {
            unique.add(normalized(endpoint));
        }
        if (unique.size() > MAX_ENDPOINTS) {
            throw new BadRequestException("verification.endpoints can have at most " + MAX_ENDPOINTS + " entries");
        }
        return new DeploymentVerificationConfig(List.copyOf(unique), minutes);
    }

    private static Endpoint normalized(Endpoint endpoint) {
        String host = EndpointHosts.parse(endpoint == null ? null : endpoint.host())
                .orElseThrow(() -> new BadRequestException(
                        "verification.endpoints: host must be a host name or an IP address, such as www.example.com"));
        int port = endpoint.port() == null ? DEFAULT_PORT : endpoint.port();
        if (port < 1 || port > 65535) {
            throw new BadRequestException("verification.endpoints: port must be from 1 to 65535");
        }
        String serverName = null;
        if (endpoint.serverName() != null && !endpoint.serverName().isBlank()) {
            serverName = EndpointHosts.parse(endpoint.serverName())
                    .filter(name -> !name.contains(":") && !name.matches("[0-9.]+"))
                    .orElseThrow(() -> new BadRequestException(
                            "verification.endpoints: serverName must be a host name, not an IP address or a wildcard"));
        }
        return new Endpoint(host, port, host.equals(serverName) ? null : serverName);
    }
}
