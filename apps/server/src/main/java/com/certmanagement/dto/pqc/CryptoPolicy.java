// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.dto.pqc;

import com.certmanagement.enums.AlertSeverity;
import com.certmanagement.service.policy.CryptoPolicyParams;
import com.certmanagement.service.policy.CryptoPolicyRuleKind;
import io.swagger.v3.oas.annotations.media.Schema;

import java.util.List;

/** Request and response bodies of {@code /api/v1/pqc-readiness/policy}. */
public final class CryptoPolicy {

    private CryptoPolicy() {
    }

    /**
     * @param description the rule as one line
     * @param preset      the built-in profile it was added from, such as {@code CNSA_2_0}
     * @param violations  how many assets break it now
     */
    public record Rule(
            @Schema(example = "cpr_9a1b2c3d4e5f60718293a4b5") String ruleXref,
            CryptoPolicyRuleKind kind,
            @Schema(allowableValues = {"CERTIFICATE", "ENDPOINT"}) CryptoPolicyRuleKind.Scope scope,
            CryptoPolicyParams params,
            @Schema(example = "RSA keys of at least 3072 bits") String description,
            AlertSeverity severity,
            boolean enabled,
            @Schema(nullable = true, example = "CNSA_2_0") String preset,
            long violations) {
    }

    public record RuleList(List<Rule> rules) {
    }

    /** {@code severity} defaults to WARNING. */
    public record CreateRequest(CryptoPolicyRuleKind kind, CryptoPolicyParams params,
                                @Schema(nullable = true) AlertSeverity severity) {
    }

    /** Absent fields stay as they are. */
    public record UpdateRequest(@Schema(nullable = true) Boolean enabled,
                                @Schema(nullable = true) AlertSeverity severity) {
    }

    /**
     * @param assetType   {@code CERTIFICATE} (managed), {@code DISCOVERED}, {@code IOT} or {@code ENDPOINT}
     * @param assetRef    the certificate xref, the discovered resource id or the endpoint xref
     * @param detail      why the asset breaks the rule
     */
    public record Violation(
            String ruleXref,
            String ruleDescription,
            AlertSeverity severity,
            @Schema(allowableValues = {"CERTIFICATE", "DISCOVERED", "IOT", "ENDPOINT"}) String assetType,
            String assetRef,
            @Schema(nullable = true, example = "example.com") String assetName,
            @Schema(example = "RSA 2048-bit key") String detail,
            @Schema(example = "2026-12-10T10:00:03Z") String firstSeenAt) {
    }

    /** {@code rules} counts the rules added; rules the organization already had are not added twice. */
    public record PresetResult(int added, List<Rule> rules) {
    }

    public record EvaluationResult(@Schema(description = "False when another evaluation was running") boolean ran,
                                   int newViolations, long openViolations) {
    }
}
