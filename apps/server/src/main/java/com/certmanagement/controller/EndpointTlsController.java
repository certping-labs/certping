// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.controller;

import com.certmanagement.annotation.FeatureGated;
import com.certmanagement.audit.AuditEventType;
import com.certmanagement.audit.AuditFailure;
import com.certmanagement.constants.FeatureFlags;
import com.certmanagement.constants.Paths;
import com.certmanagement.dto.pqc.EndpointTls.AddRequest;
import com.certmanagement.dto.pqc.EndpointTls.CheckRequest;
import com.certmanagement.dto.pqc.EndpointTls.CheckResponse;
import com.certmanagement.dto.pqc.EndpointTls.Detail;
import com.certmanagement.dto.pqc.EndpointTls.Endpoint;
import com.certmanagement.dto.pqc.EndpointTls.EndpointList;
import com.certmanagement.security.GatewayRequestContext;
import com.certmanagement.security.OrgResolver;
import com.certmanagement.service.endpoint.EndpointTlsService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import static com.certmanagement.security.Permissions.CERTIFICATE_DEPLOY;
import static com.certmanagement.security.Permissions.CERTIFICATE_READ;

/**
 * Endpoint TLS readiness: /api/v1/pqc-readiness/endpoints.
 *
 * <p>The organization's agent probes each host and port; the server scores the result with pqc-score-v1. Gated by
 * {@code PQC_READINESS}. Reads need {@code certificate:read}; adding, deleting and checking need
 * {@code certificate:deploy}, as discovery does, because they have the agent connect inside the customer's network.
 */
@RestController
@FeatureGated(FeatureFlags.PQC_READINESS)
@RequiredArgsConstructor
@Tag(name = "PQC Readiness", description = "Post-Quantum Cryptography readiness assessment for organisation certificates")
public class EndpointTlsController {

    private final EndpointTlsService service;

    @GetMapping(Paths.PQC_READINESS_ENDPOINTS)
    @PreAuthorize("hasPermission(null, '" + CERTIFICATE_READ + "')")
    @Operation(summary = "List the organization's TLS endpoints with their last check and a summary")
    public ResponseEntity<EndpointList> list() {
        return ResponseEntity.ok(service.list(OrgResolver.fromJwt()));
    }

    @GetMapping(Paths.PQC_READINESS_ENDPOINT)
    @PreAuthorize("hasPermission(null, '" + CERTIFICATE_READ + "')")
    @Operation(summary = "Get one TLS endpoint with its 14 pqc-score-v1 checks, certificate chain and history")
    @ApiResponse(responseCode = "404", description = "No such endpoint in the organization")
    public ResponseEntity<Detail> detail(@PathVariable String endpointXref) {
        return ResponseEntity.ok(service.detail(OrgResolver.fromJwt(), endpointXref));
    }

    @PostMapping(Paths.PQC_READINESS_ENDPOINTS)
    @PreAuthorize("hasPermission(null, '" + CERTIFICATE_DEPLOY + "')")
    @Operation(summary = "Add a host and port to check",
               description = "Creates a MANUAL endpoint. The host is a DNS name or an IP literal; port defaults to 443.")
    @ApiResponse(responseCode = "400", description = "INVALID_ENDPOINT")
    @ApiResponse(responseCode = "409", description = "ENDPOINT_EXISTS")
    @AuditFailure(AuditEventType.ENDPOINT_TLS_TARGET_ADDED)
    public ResponseEntity<Endpoint> add(@RequestBody(required = false) AddRequest request) {
        Endpoint added = service.add(OrgResolver.fromJwt(), request, GatewayRequestContext.getUserId());
        return ResponseEntity.status(HttpStatus.CREATED).body(added);
    }

    @DeleteMapping(Paths.PQC_READINESS_ENDPOINT)
    @PreAuthorize("hasPermission(null, '" + CERTIFICATE_DEPLOY + "')")
    @Operation(summary = "Delete a MANUAL endpoint",
               description = "A MANAGED endpoint goes away by itself when its certificate is no longer managed.")
    @ApiResponse(responseCode = "404", description = "No such endpoint in the organization")
    @ApiResponse(responseCode = "409", description = "ENDPOINT_MANAGED")
    @AuditFailure(value = AuditEventType.ENDPOINT_TLS_TARGET_DELETED, target = "#endpointXref")
    public ResponseEntity<Void> delete(@PathVariable String endpointXref) {
        service.delete(OrgResolver.fromJwt(), endpointXref);
        return ResponseEntity.noContent().build();
    }

    @PostMapping(Paths.PQC_READINESS_ENDPOINTS_CHECK)
    @PreAuthorize("hasPermission(null, '" + CERTIFICATE_DEPLOY + "')")
    @Operation(summary = "Check endpoints now",
               description = "Queues probes of the given endpoints, or of every endpoint when none is given. "
                       + "Endpoints already pending are not queued again.")
    @ApiResponse(responseCode = "404", description = "An endpoint is not in the organization")
    @ApiResponse(responseCode = "409", description = "NO_AGENT")
    @AuditFailure(AuditEventType.ENDPOINT_TLS_CHECK_STARTED)
    public ResponseEntity<CheckResponse> check(@RequestBody(required = false) CheckRequest request) {
        return ResponseEntity.accepted().body(service.checkNow(OrgResolver.fromJwt(),
                request == null ? null : request.endpointXrefs()));
    }
}
