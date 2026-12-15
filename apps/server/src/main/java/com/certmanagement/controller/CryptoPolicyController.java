// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.controller;

import com.certmanagement.annotation.FeatureGated;
import com.certmanagement.audit.AuditEventType;
import com.certmanagement.audit.AuditFailure;
import com.certmanagement.constants.FeatureFlags;
import com.certmanagement.constants.Paths;
import com.certmanagement.dto.pqc.CryptoPolicy.CreateRequest;
import com.certmanagement.dto.pqc.CryptoPolicy.EvaluationResult;
import com.certmanagement.dto.pqc.CryptoPolicy.PresetResult;
import com.certmanagement.dto.pqc.CryptoPolicy.Rule;
import com.certmanagement.dto.pqc.CryptoPolicy.RuleList;
import com.certmanagement.dto.pqc.CryptoPolicy.UpdateRequest;
import com.certmanagement.dto.pqc.CryptoPolicy.Violation;
import com.certmanagement.messaging.transport.AgentGatewayLimits;
import com.certmanagement.security.GatewayRequestContext;
import com.certmanagement.security.OrgResolver;
import com.certmanagement.service.policy.CryptoPolicyEvaluator;
import com.certmanagement.service.policy.CryptoPolicyPreset;
import com.certmanagement.service.policy.CryptoPolicyService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static com.certmanagement.security.Permissions.CERTIFICATE_READ;
import static com.certmanagement.security.Permissions.ORGANIZATION_MANAGE;

/**
 * Crypto policy: /api/v1/pqc-readiness/policy. Rules over certificates and TLS endpoints, their open violations,
 * and the built-in CNSA 2.0 preset. Gated by {@code PQC_READINESS}. Reads need {@code certificate:read}; changing
 * or evaluating the rules needs {@code organization:manage}. A change is evaluated at once, so its violations show without
 * waiting for the hourly run.
 */
@Slf4j
@RestController
@FeatureGated(FeatureFlags.PQC_READINESS)
@RequiredArgsConstructor
@Tag(name = "PQC Readiness", description = "Post-Quantum Cryptography readiness assessment for organisation certificates")
public class CryptoPolicyController {

    static final int EVALUATE_COOLDOWN_SECONDS = 30;
    private static final Duration EVALUATE_COOLDOWN = Duration.ofSeconds(EVALUATE_COOLDOWN_SECONDS);

    private final CryptoPolicyService service;
    private final CryptoPolicyEvaluator evaluator;
    /** Per instance: enough to stop a held-down button, not a quota. */
    private final Map<Long, Instant> lastManualEvaluation = new ConcurrentHashMap<>();

    @GetMapping(Paths.PQC_POLICY_RULES)
    @PreAuthorize("hasPermission(null, '" + CERTIFICATE_READ + "')")
    @Operation(summary = "List the organization's crypto policy rules with their open violation counts")
    public ResponseEntity<RuleList> list() {
        return ResponseEntity.ok(service.list(OrgResolver.fromJwt()));
    }

    @PostMapping(Paths.PQC_POLICY_RULES)
    @PreAuthorize("hasPermission(null, '" + ORGANIZATION_MANAGE + "')")
    @Operation(summary = "Add a crypto policy rule")
    @ApiResponse(responseCode = "400", description = "Invalid settings for the kind, a duplicate, or too many rules")
    @AuditFailure(AuditEventType.CRYPTO_POLICY_RULE_ADDED)
    public ResponseEntity<Rule> add(@RequestBody(required = false) CreateRequest request) {
        Long organizationId = OrgResolver.fromJwt();
        Rule rule = service.add(organizationId, request, GatewayRequestContext.getUserId());
        evaluateQuietly(organizationId);
        return ResponseEntity.status(HttpStatus.CREATED).body(rule);
    }

    @PatchMapping(Paths.PQC_POLICY_RULE)
    @PreAuthorize("hasPermission(null, '" + ORGANIZATION_MANAGE + "')")
    @Operation(summary = "Turn a crypto policy rule on or off, or change its alert severity")
    @ApiResponse(responseCode = "404", description = "No such rule in the organization")
    @AuditFailure(value = AuditEventType.CRYPTO_POLICY_RULE_CHANGED, target = "#ruleXref")
    public ResponseEntity<Rule> update(@PathVariable String ruleXref, @RequestBody(required = false) UpdateRequest request) {
        Long organizationId = OrgResolver.fromJwt();
        Rule rule = service.update(organizationId, ruleXref, request);
        evaluateQuietly(organizationId);
        return ResponseEntity.ok(rule);
    }

    @DeleteMapping(Paths.PQC_POLICY_RULE)
    @PreAuthorize("hasPermission(null, '" + ORGANIZATION_MANAGE + "')")
    @Operation(summary = "Remove a crypto policy rule and its violations")
    @ApiResponse(responseCode = "404", description = "No such rule in the organization")
    @AuditFailure(value = AuditEventType.CRYPTO_POLICY_RULE_DELETED, target = "#ruleXref")
    public ResponseEntity<Void> delete(@PathVariable String ruleXref) {
        service.delete(OrgResolver.fromJwt(), ruleXref);
        return ResponseEntity.noContent().build();
    }

    @PostMapping(Paths.PQC_POLICY_PRESET)
    @PreAuthorize("hasPermission(null, '" + ORGANIZATION_MANAGE + "')")
    @Operation(summary = "Add the rules of a built-in profile",
               description = "CNSA_2_0: ML-KEM-1024 and ML-DSA-87 certificates, SHA-384 or SHA-512 signatures, "
                       + "TLS 1.3 only and TLS_AES_256_GCM_SHA384. Its pure ML-KEM-1024 key exchange cannot be "
                       + "tested yet, so it has no rule. Rules the "
                       + "organization already has are not added twice.")
    @AuditFailure(AuditEventType.CRYPTO_POLICY_RULE_ADDED)
    public ResponseEntity<PresetResult> applyPreset(@PathVariable CryptoPolicyPreset preset) {
        Long organizationId = OrgResolver.fromJwt();
        PresetResult result = service.applyPreset(organizationId, preset, GatewayRequestContext.getUserId());
        evaluateQuietly(organizationId);
        return ResponseEntity.ok(result);
    }

    @GetMapping(Paths.PQC_POLICY_VIOLATIONS)
    @PreAuthorize("hasPermission(null, '" + CERTIFICATE_READ + "')")
    @Operation(summary = "List open violations by asset, paged; narrow to one rule or one asset")
    public ResponseEntity<Page<Violation>> violations(
            @RequestParam(required = false) String ruleXref,
            @RequestParam(required = false) String assetRef,
            @PageableDefault(size = 25) Pageable pageable) {
        return ResponseEntity.ok(service.violations(OrgResolver.fromJwt(), ruleXref, assetRef, pageable));
    }

    @PostMapping(Paths.PQC_POLICY_EVALUATE)
    @PreAuthorize("hasPermission(null, '" + ORGANIZATION_MANAGE + "')")
    @Operation(summary = "Evaluate the rules now", description = "New violations raise their alerts as the hourly "
            + "run would. ran is false when another evaluation of the organization was running. At most once per "
            + "organization every " + EVALUATE_COOLDOWN_SECONDS + " seconds.")
    @ApiResponse(responseCode = "429", description = "Evaluated moments ago; Retry-After says when to try again")
    public ResponseEntity<EvaluationResult> evaluate() {
        Long organizationId = OrgResolver.fromJwt();
        Instant now = Instant.now();
        Instant last = lastManualEvaluation.get(organizationId);
        if (last != null && last.plus(EVALUATE_COOLDOWN).isAfter(now)) {
            long wait = Duration.between(now, last.plus(EVALUATE_COOLDOWN)).toSeconds() + 1;
            throw AgentGatewayLimits.tooManyRequests("The policy was evaluated moments ago. Try again in "
                    + wait + " seconds.", wait);
        }
        lastManualEvaluation.put(organizationId, now);
        return ResponseEntity.ok(evaluator.evaluate(organizationId));
    }

    /**
     * The change stands even if evaluating it fails; the hourly run catches up. ran is false only when another
     * evaluation took the lock after the change committed, so it sees the change.
     */
    private void evaluateQuietly(Long organizationId) {
        try {
            evaluator.evaluate(organizationId);
        } catch (RuntimeException e) {
            log.error("[CryptoPolicy] evaluation after a rule change failed: organizationId={}", organizationId, e);
        }
    }
}
