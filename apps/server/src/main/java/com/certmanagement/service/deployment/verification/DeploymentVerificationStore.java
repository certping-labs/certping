// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.deployment.verification;

import com.certmanagement.service.deployment.verification.DeploymentVerificationService.Endpoint;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

/** The statements over {@code deployment_verification}. Rows are locked for the caller's transaction. */
@Component
class DeploymentVerificationStore {

    record Due(long id, long organizationId) {
    }

    /** @param configured the endpoints the target's setting names now; empty when the check is no longer wanted */
    record Row(long id, long deploymentId, long organizationId, String expectedFingerprint, String publicKeyAlgorithm,
               List<Endpoint> endpoints, List<Endpoint> configured, String status, String errorCode, int attempts,
               OffsetDateTime lastAttemptAt, OffsetDateTime deadlineAt, OffsetDateTime completedAt) {

        Row found(List<Endpoint> newEndpoints) {
            return new Row(id, deploymentId, organizationId, expectedFingerprint, publicKeyAlgorithm, newEndpoints,
                    configured, status, errorCode, attempts, lastAttemptAt, deadlineAt, completedAt);
        }

        /** The endpoints checked that the setting still names, with what was found. */
        List<Endpoint> wanted() {
            return endpoints.stream().filter(e -> configured.stream().anyMatch(e::isSameAs)).toList();
        }
    }

    /** What the alert and the notification say about a finished check. */
    record Notice(long organizationId, String certificateXref, String requestId, String correlationId, String domain,
                  long userDomainCertId, String targetType, String errorCode) {
    }

    private static final String FROM = """
              FROM deployment_verification v
              JOIN deployments d ON d.id = v.deployment_id
              LEFT JOIN certificates c ON c.certificate_xref = d.certificate_xref
              LEFT JOIN user_domain_certificate udc ON udc.id = v.user_domain_cert_id
              LEFT JOIN cert_deployment_config cfg ON cfg.organization_id = v.organization_id
                   AND cfg.user_domain_cert_id = v.user_domain_cert_id
                   AND cfg.deployment_credential_xref = v.deployment_credential_xref
                   AND cfg.is_deleted = false
            """;

    /**
     * Whether the check is still asked for. Read when a check moves, not written when something is removed, so
     * that every way to remove a target, a setting, a certificate or a domain ends its checks.
     */
    private static final String WANTED = """
            (cfg.verification IS NOT NULL AND NOT d.is_deleted AND c.deleted_at IS NULL
             AND udc.id IS NOT NULL AND NOT udc.is_deleted)""";

    private static final String ROW = """
            SELECT v.id, v.deployment_id, v.organization_id, v.expected_fingerprint, c.public_key_algorithm, v.endpoints,
                   CASE WHEN """ + WANTED + """
                        THEN cfg.verification -> 'endpoints' ELSE '[]'::jsonb END AS configured,
                   v.status, v.error_code, v.attempts, v.last_attempt_at, v.deadline_at, v.completed_at
            """ + FROM;

    private static final String DUE = "v.status = 'PENDING' AND (v.next_attempt_at <= :now OR NOT " + WANTED + ")";

    private static final String UNNOTIFIED =
            "v.status IN ('OTHER_CERTIFICATE', 'UNREACHABLE', 'NOT_CHECKED') AND v.notified_at IS NULL";

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper objectMapper;

    DeploymentVerificationStore(NamedParameterJdbcTemplate jdbc, ObjectMapper objectMapper) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
    }

    /** Adds the check of a successful deployment whose target asks for one; a repeated call changes nothing. */
    int insert(long organizationId, String deploymentRequestId, OffsetDateTime now) {
        return jdbc.update("""
                INSERT INTO deployment_verification (deployment_id, organization_id, user_domain_cert_id,
                       deployment_credential_xref, expected_fingerprint, endpoints, next_attempt_at, deadline_at)
                SELECT d.id, d.organization_id, cfg.user_domain_cert_id, d.deployment_credential_xref,
                       c.fingerprint_sha256, cfg.verification -> 'endpoints', :now::timestamptz,
                       :now::timestamptz + make_interval(mins => (cfg.verification ->> 'retryMinutes')::int)
                  FROM deployments d
                  JOIN certificates c ON c.certificate_xref = d.certificate_xref
                  JOIN cert_deployment_config cfg ON cfg.organization_id = d.organization_id
                       AND cfg.user_domain_cert_id = c.user_domain_cert_id
                       AND cfg.deployment_credential_xref = d.deployment_credential_xref
                       AND cfg.is_deleted = false
                 WHERE d.request_id = :request AND d.organization_id = :org AND d.status = 'SUCCESS'
                   AND cfg.verification IS NOT NULL
                ON CONFLICT (deployment_id) DO NOTHING
                """, new MapSqlParameterSource("org", organizationId).addValue("request", deploymentRequestId)
                .addValue("now", now));
    }

    /** Ends the waiting checks of the deployment's target that a newer successful deployment replaced. */
    int supersede(long organizationId, String deploymentRequestId, OffsetDateTime now) {
        return jdbc.update("""
                UPDATE deployment_verification v
                   SET status = 'SUPERSEDED', completed_at = :now, request_id = NULL
                  FROM deployments d
                  JOIN certificates c ON c.certificate_xref = d.certificate_xref
                 WHERE d.request_id = :request AND d.organization_id = :org
                   AND v.status = 'PENDING' AND v.organization_id = d.organization_id
                   AND v.user_domain_cert_id = c.user_domain_cert_id
                   AND v.deployment_credential_xref = d.deployment_credential_xref
                   AND EXISTS (""" + NEWER + ")", new MapSqlParameterSource("org", organizationId)
                .addValue("request", deploymentRequestId).addValue("now", now));
    }

    private static final String NEWER = """
            SELECT 1 FROM deployments n
              JOIN certificates nc ON nc.certificate_xref = n.certificate_xref
             WHERE n.organization_id = v.organization_id
               AND n.deployment_credential_xref = v.deployment_credential_xref
               AND nc.user_domain_cert_id = v.user_domain_cert_id
               AND n.status = 'SUCCESS' AND n.id > v.deployment_id
            """;

    boolean replaced(long id) {
        return Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (" + NEWER + ") FROM deployment_verification v "
                + "WHERE v.id = :id", new MapSqlParameterSource("id", id), Boolean.class));
    }

    /** Checks due for a probe or a conclusion, or no longer wanted, and finished ones whose notice is still owed. */
    List<Due> due(OffsetDateTime now) {
        return jdbc.query("SELECT v.id, v.organization_id" + FROM + " WHERE " + DUE
                        + " UNION ALL SELECT v.id, v.organization_id FROM deployment_verification v WHERE " + UNNOTIFIED,
                new MapSqlParameterSource("now", now), (rs, i) -> new Due(rs.getLong(1), rs.getLong(2)));
    }

    /** Locks the check if it is still due or owes a notice; empty when another replica has it or it moved on. */
    Optional<Row> lockDue(long id, OffsetDateTime now) {
        return jdbc.query(ROW + " WHERE v.id = :id AND ((" + DUE + ") OR (" + UNNOTIFIED + ")) "
                        + "FOR UPDATE OF v SKIP LOCKED", new MapSqlParameterSource("id", id).addValue("now", now), row())
                .stream().findFirst();
    }

    /** Locks the check that waits for {@code requestId}; empty for a late or repeated answer. */
    Optional<Row> lockAwaiting(long organizationId, String requestId) {
        return jdbc.query(ROW + " WHERE v.organization_id = :org AND v.request_id = :request AND v.status = 'PENDING' "
                        + "FOR UPDATE OF v", new MapSqlParameterSource("org", organizationId).addValue("request", requestId),
                row()).stream().findFirst();
    }

    /** Forgets a waiting check; one that finished keeps its result, and the notice it owes is given up. */
    void end(long id, OffsetDateTime now) {
        MapSqlParameterSource check = new MapSqlParameterSource("id", id).addValue("now", now);
        jdbc.update("DELETE FROM deployment_verification WHERE id = :id AND status = 'PENDING'", check);
        jdbc.update("UPDATE deployment_verification v SET notified_at = :now WHERE v.id = :id AND " + UNNOTIFIED, check);
    }

    void sent(long id, List<Endpoint> endpoints, String requestId, OffsetDateTime now, OffsetDateTime answerBy) {
        jdbc.update("""
                UPDATE deployment_verification
                   SET request_id = :request, endpoints = :endpoints::jsonb, attempts = attempts + 1,
                       last_attempt_at = :now, next_attempt_at = :until
                 WHERE id = :id
                """, new MapSqlParameterSource("id", id).addValue("endpoints", json(endpoints))
                .addValue("request", requestId).addValue("now", now).addValue("until", answerBy));
    }

    void retry(long id, List<Endpoint> endpoints, String errorCode, OffsetDateTime next) {
        jdbc.update("""
                UPDATE deployment_verification
                   SET request_id = NULL, endpoints = :endpoints::jsonb, error_code = :code, next_attempt_at = :next
                 WHERE id = :id
                """, new MapSqlParameterSource("id", id).addValue("endpoints", json(endpoints))
                .addValue("code", errorCode).addValue("next", next));
    }

    void finish(long id, List<Endpoint> endpoints, String status, String errorCode, OffsetDateTime now) {
        jdbc.update("""
                UPDATE deployment_verification
                   SET request_id = NULL, endpoints = :endpoints::jsonb, status = :status, error_code = :code,
                       completed_at = :now
                 WHERE id = :id
                """, new MapSqlParameterSource("id", id).addValue("endpoints", json(endpoints))
                .addValue("status", status).addValue("code", errorCode).addValue("now", now));
    }

    /** Marks the notice as sent for the caller's transaction, and returns it; empty when it is not owed. */
    Optional<Notice> claimNotice(long id, OffsetDateTime now) {
        return jdbc.query("""
                UPDATE deployment_verification v SET notified_at = :now
                  FROM deployments d
                  LEFT JOIN certificates c ON c.certificate_xref = d.certificate_xref
                  LEFT JOIN user_domain_certificate udc ON udc.id = c.user_domain_cert_id
                 WHERE v.id = :id AND d.id = v.deployment_id AND """ + " " + UNNOTIFIED + """
                 RETURNING v.organization_id, d.certificate_xref, d.request_id, d.correlation_id, udc.domain,
                           v.user_domain_cert_id, d.target_type, v.error_code
                """, new MapSqlParameterSource("id", id).addValue("now", now),
                (rs, i) -> new Notice(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getString(5), rs.getLong(6), rs.getString(7), rs.getString(8))).stream().findFirst();
    }

    List<Row> byDeployment(Collection<Long> deploymentIds) {
        return deploymentIds.isEmpty() ? List.of()
                : jdbc.query(ROW + " WHERE v.deployment_id IN (:ids)", new MapSqlParameterSource("ids", deploymentIds), row());
    }

    private RowMapper<Row> row() {
        return (rs, i) -> new Row(rs.getLong("id"), rs.getLong("deployment_id"), rs.getLong("organization_id"),
                rs.getString("expected_fingerprint"), rs.getString("public_key_algorithm"),
                endpoints(rs.getString("endpoints")), endpoints(rs.getString("configured")),
                rs.getString("status"), rs.getString("error_code"), rs.getInt("attempts"),
                time(rs, "last_attempt_at"), time(rs, "deadline_at"), time(rs, "completed_at"));
    }

    private static OffsetDateTime time(ResultSet rs, String column) throws SQLException {
        return rs.getObject(column, OffsetDateTime.class);
    }

    private List<Endpoint> endpoints(String json) {
        return objectMapper.readValue(json, new TypeReference<List<Endpoint>>() { });
    }

    private String json(List<Endpoint> endpoints) {
        return objectMapper.writeValueAsString(endpoints);
    }
}
