// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.dto.pqc;

import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.dto.pqc.PqcScoring.Check;
import io.swagger.v3.oas.annotations.media.Schema;
import tools.jackson.databind.JsonNode;

import java.util.List;

/** Request and response bodies of {@code /api/v1/pqc-readiness/endpoints}. */
public final class EndpointTls {

    private EndpointTls() {
    }

    public record EndpointList(List<Endpoint> endpoints, Summary summary) {
    }

    /**
     * @param averageScore the rounded mean score of the last checks that have one; {@code null} when none has
     */
    public record Summary(int total, int checked, int postQuantumKeyExchange, int tls13Only,
                         @Schema(nullable = true) Integer averageScore) {
    }

    /**
     * @param source    {@code MANAGED} (from a certificate CertPing manages) or {@code MANUAL}
     * @param pending   a probe is queued and its result has not arrived yet
     * @param lastCheck {@code null} when never checked
     */
    public record Endpoint(
            @Schema(example = "ept_9a1b2c3d4e5f60718293a4b5") String endpointXref,
            @Schema(example = "example.com") String host,
            @Schema(example = "443") int port,
            @Schema(allowableValues = {"MANAGED", "MANUAL"}) String source,
            boolean pending,
            @Schema(nullable = true) LastCheck lastCheck,
            @Schema(nullable = true, description = "Why the agent could not run the last requested check",
                    example = "UNKNOWN_MESSAGE_TYPE") String agentError) {
    }

    /**
     * @param tls13Only   TLS 1.3 with TLS 1.2 and 1.0/1.1 both refused; false when either was accepted; null when
     *                    either was not tested
     * @param keyExchange the hybrid the server accepted: {@code X25519MLKEM768} when it did, otherwise
     *                    {@code SecP256r1MLKEM768} or {@code SecP384r1MLKEM1024}; {@code null} when none: the
     *                    classical group cannot be read
     * @param certificate the leaf; {@code null} when there was none
     */
    public record LastCheck(
            @Schema(example = "2026-12-10T10:00:03Z") String checkedAt,
            @Schema(allowableValues = {"HANDSHAKE_COMPLETED", "NO_ADDRESS", "NOT_ALLOWED", "UNREACHABLE",
                    "HANDSHAKE_FAILED"}) String outcome,
            @Schema(example = "TLS 1.3", nullable = true) String tlsVersion,
            @Schema(nullable = true) Boolean tls13Only,
            @Schema(example = "X25519MLKEM768", nullable = true) String keyExchange,
            @Schema(nullable = true) Boolean postQuantumKeyExchange,
            @Schema(nullable = true) Certificate certificate,
            @Schema(example = "95", nullable = true) Integer score,
            @Schema(example = "A+", nullable = true) String grade,
            @Schema(nullable = true) String gradeCap,
            @Schema(example = "pqc-score-v1", nullable = true) String method,
            @Schema(example = "LEGACY_TLS_ONLY", nullable = true, description = "Why the check did not complete")
            String errorCode,
            @Schema(nullable = true, description = "The agent's explanation when the check did not complete")
            String errorMessage) {
    }

    /**
     * @param quantumStatus NIST IR 8547's timeline for the key
     * @param cnsa10Interim ECDSA P-384 or RSA 3072+, which NSA's interim CNSA 1.0 still approves
     * @param note          the CNSA 1.0 note when {@code cnsa10Interim}, otherwise {@code null}
     */
    public record Certificate(
            @Schema(example = "ECDSA") String keyAlgorithm,
            @Schema(example = "384", nullable = true) Integer keyBits,
            @Schema(example = "P-384", nullable = true) String curve,
            @Schema(example = "TRUSTED", nullable = true) String trust,
            QuantumStatus quantumStatus,
            boolean quantumVulnerable,
            boolean cnsa10Interim,
            @Schema(nullable = true) String note) {
    }

    /**
     * One endpoint with its last check's 14 pqc-score-v1 checks, the chain the agent sent (each certificate with
     * its {@code quantumStatus}) and the history, newest first.
     */
    public record Detail(
            String endpointXref,
            String host,
            int port,
            String source,
            boolean pending,
            @Schema(nullable = true) LastCheck lastCheck,
            List<Check> checks,
            List<JsonNode> certificates,
            List<HistoryEntry> history) {
    }

    public record HistoryEntry(
            String checkedAt,
            String outcome,
            @Schema(nullable = true) Integer score,
            @Schema(nullable = true) String grade,
            @Schema(nullable = true) String tlsVersion,
            @Schema(example = "X25519MLKEM768", nullable = true) String keyExchange,
            @Schema(nullable = true) Boolean postQuantumKeyExchange) {
    }

    /** {@code host} is a DNS name or an IP literal; {@code port} defaults to 443. */
    public record AddRequest(
            @Schema(example = "intranet.corp") String host,
            @Schema(example = "8443", nullable = true) Integer port) {
    }

    /** Empty or absent {@code endpointXrefs} means every endpoint. */
    public record CheckRequest(@Schema(nullable = true) List<String> endpointXrefs) {
    }

    public record CheckResponse(List<String> requestIds, int queued) {
    }
}
