// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.endpoint;

import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;

import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;

/**
 * The set-based statements of endpoint TLS readiness. Claims lock with {@code SKIP LOCKED} and stamp
 * {@code queued_at} and {@code pending_until}, so two replicas never queue the same target twice.
 */
@Component
class EndpointTlsStore {

    /** A certificate counts while it is in force. */
    private static final String CURRENT_MANAGED = """
            FROM certificates c
            JOIN user_domain_certificate udc ON udc.id = c.user_domain_cert_id
           WHERE udc.is_deleted = false
             AND c.deleted_at IS NULL
             AND c.status IN ('ACTIVE', 'RENEWING')
            """;

    private static final String CLAIM = """
            UPDATE endpoint_tls_target t SET queued_at = :now, pending_until = :until, agent_error_code = NULL
             WHERE t.id IN (SELECT id FROM endpoint_tls_target
                             WHERE organization_id = :org AND %s
                             ORDER BY id FOR UPDATE SKIP LOCKED)
            RETURNING t.id, t.endpoint_xref, t.host, t.port
            """;

    record Claimed(long id, String endpointXref, String host, int port) {
    }

    private final NamedParameterJdbcTemplate jdbc;

    EndpointTlsStore(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** The organization's targets in {@code xrefs} (every target when null) that are not already pending. */
    List<Claimed> claimNotPending(long organizationId, Collection<String> xrefs, OffsetDateTime now,
                                  OffsetDateTime until) {
        String filter = "(pending_until IS NULL OR pending_until <= :now)"
                + (xrefs == null ? "" : " AND endpoint_xref IN (:xrefs)");
        return claim(filter, params(organizationId, now, until).addValue("xrefs", xrefs));
    }

    /** The organization's targets not queued since {@code queuedBefore}. */
    List<Claimed> claimDue(long organizationId, OffsetDateTime queuedBefore, OffsetDateTime now, OffsetDateTime until) {
        return claim("(queued_at IS NULL OR queued_at < :queuedBefore)",
                params(organizationId, now, until).addValue("queuedBefore", queuedBefore));
    }

    /** Names the request whose result will settle the claimed targets. */
    void markRequest(Collection<Long> targetIds, String requestId) {
        jdbc.update("UPDATE endpoint_tls_target SET pending_request_id = :request WHERE id IN (:ids)",
                new MapSqlParameterSource("ids", targetIds).addValue("request", requestId));
    }

    /** Ends the target's pending state if {@code requestId} is the request it waits for. */
    void settle(long targetId, String requestId) {
        jdbc.update("""
                UPDATE endpoint_tls_target SET pending_until = NULL, pending_request_id = NULL, agent_error_code = NULL
                 WHERE id = :id AND pending_request_id = :request
                """, new MapSqlParameterSource("id", targetId).addValue("request", requestId));
    }

    /** Ends the pending state of every target waiting for {@code requestId}, which the agent could not run. */
    int fail(long organizationId, String requestId, String errorCode) {
        return jdbc.update("""
                UPDATE endpoint_tls_target SET pending_until = NULL, pending_request_id = NULL, agent_error_code = :code
                 WHERE organization_id = :org AND pending_request_id = :request
                """, new MapSqlParameterSource("org", organizationId).addValue("request", requestId)
                .addValue("code", errorCode == null || errorCode.isBlank() ? "AGENT_ERROR" : errorCode.substring(0,
                        Math.min(64, errorCode.length()))));
    }

    /** Undoes a claim whose job could not be published, so the targets are neither pending nor skipped. */
    void release(Collection<Long> targetIds) {
        if (!targetIds.isEmpty()) {
            jdbc.update("""
                    UPDATE endpoint_tls_target SET queued_at = NULL, pending_until = NULL, pending_request_id = NULL
                     WHERE id IN (:ids)
                    """, new MapSqlParameterSource("ids", targetIds));
        }
    }

    /** The hosts of the organization's current managed certificates, primary domain and SANs, lower case. */
    List<String> managedDomains(long organizationId) {
        return jdbc.queryForList("""
                SELECT DISTINCT lower(btrim(name))
                  FROM certificates c
                  JOIN user_domain_certificate udc ON udc.id = c.user_domain_cert_id
                 CROSS JOIN LATERAL unnest(array_prepend(udc.domain::text,
                                                         coalesce(c.san_domains, ARRAY[]::text[]))) AS name
                 WHERE udc.is_deleted = false
                   AND c.deleted_at IS NULL
                   AND c.status IN ('ACTIVE', 'RENEWING')
                   AND udc.organization_id = :org
                """, new MapSqlParameterSource("org", organizationId), String.class);
    }

    /** Organizations with a target or a current managed certificate, oldest first. */
    List<Long> organizationsToRecheck() {
        return jdbc.queryForList("""
                SELECT o.id FROM organizations o
                 WHERE o.is_deleted = false
                   AND (EXISTS (SELECT 1 FROM endpoint_tls_target t WHERE t.organization_id = o.id)
                        OR EXISTS (SELECT 1 """ + CURRENT_MANAGED + " AND udc.organization_id = o.id))"
                        + " ORDER BY o.id", new MapSqlParameterSource(), Long.class);
    }

    /** Adds a MANAGED target unless the host and port exist already (a replica's sync may race this one). */
    boolean insertManaged(long organizationId, String endpointXref, String host, OffsetDateTime now) {
        return jdbc.update("""
                INSERT INTO endpoint_tls_target (endpoint_xref, organization_id, host, port, source, created_at)
                VALUES (:xref, :org, :host, 443, 'MANAGED', :now)
                ON CONFLICT DO NOTHING
                """, new MapSqlParameterSource("xref", endpointXref).addValue("org", organizationId)
                .addValue("host", host).addValue("now", now)) == 1;
    }

    /** Keeps the newest {@code keep} checks of the target. */
    int trimHistory(long targetId, int keep) {
        return jdbc.update("""
                DELETE FROM endpoint_tls_check
                 WHERE target_id = :target
                   AND id NOT IN (SELECT id FROM endpoint_tls_check WHERE target_id = :target
                                   ORDER BY id DESC LIMIT :keep)
                """, new MapSqlParameterSource("target", targetId).addValue("keep", keep));
    }

    private List<Claimed> claim(String filter, MapSqlParameterSource params) {
        return jdbc.query(CLAIM.formatted(filter), params, (rs, i) -> new Claimed(rs.getLong("id"),
                        rs.getString("endpoint_xref"), rs.getString("host"), rs.getInt("port")))
                .stream().sorted(Comparator.comparingLong(Claimed::id)).toList();
    }

    private static MapSqlParameterSource params(long organizationId, OffsetDateTime now, OffsetDateTime until) {
        return new MapSqlParameterSource("org", organizationId).addValue("now", now).addValue("until", until);
    }
}
