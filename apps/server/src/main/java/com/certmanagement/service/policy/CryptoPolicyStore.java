// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.policy;

import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The set-based statements of crypto policy violations. An evaluation runs in one transaction: it upserts what it
 * finds, stamping {@code last_seen_at} with the transaction's {@code now()}, then deletes the organization's rows
 * it did not stamp.
 */
@Component
class CryptoPolicyStore {

    static final String CERTIFICATE = "CERTIFICATE";
    static final String DISCOVERED = "DISCOVERED";
    static final String IOT = "IOT";
    static final String ENDPOINT = "ENDPOINT";

    /** Arbitrary, fixed: the first key of the evaluation's advisory lock, the organization the second. */
    private static final int LOCK_NAMESPACE = 0x43505059;
    static final String LOCK_WAIT = "5s";

    record Found(String assetRef, String assetName, String detail) {
    }

    record ViolationRow(long ruleId, String assetType, String assetRef, String assetName, String detail,
                        OffsetDateTime firstSeenAt) {
    }

    private final NamedParameterJdbcTemplate jdbc;

    CryptoPolicyStore(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * Waits for the organization's evaluation lock, up to {@code LOCK_WAIT}; a longer wait fails with
     * lock_not_available, which the API answers with 503 and Retry-After. Rule changes take it so a rule cannot
     * change or vanish under a running evaluation.
     */
    void lock(long organizationId) {
        jdbc.getJdbcTemplate().execute("SET LOCAL lock_timeout = '" + LOCK_WAIT + "'");
        jdbc.queryForObject("SELECT pg_advisory_xact_lock(:ns, :org)::text", lockParams(organizationId), String.class);
    }

    /** False when another transaction is evaluating the organization; released at commit. */
    boolean tryLock(long organizationId) {
        return Boolean.TRUE.equals(jdbc.queryForObject("SELECT pg_try_advisory_xact_lock(:ns, :org)",
                lockParams(organizationId), Boolean.class));
    }

    private static MapSqlParameterSource lockParams(long organizationId) {
        return new MapSqlParameterSource("ns", LOCK_NAMESPACE)
                .addValue("org", (int) (organizationId % Integer.MAX_VALUE));
    }

    /** Records what one rule found; returns the names of the assets that were not violating it before. */
    List<String> upsert(long organizationId, long ruleId, String assetType, List<Found> found) {
        if (found.isEmpty()) {
            return List.of();
        }
        MapSqlParameterSource params = new MapSqlParameterSource("org", organizationId).addValue("rule", ruleId)
                .addValue("type", assetType);
        List<String> rows = new ArrayList<>(found.size());
        for (int i = 0; i < found.size(); i++) {
            Found f = found.get(i);
            rows.add("(:rule, :org, :type, :ref" + i + ", :name" + i + ", :detail" + i + ", now(), now())");
            params.addValue("ref" + i, f.assetRef()).addValue("name" + i, f.assetName())
                    .addValue("detail" + i, f.detail().length() > 500 ? f.detail().substring(0, 500) : f.detail());
        }
        return jdbc.query("""
                INSERT INTO crypto_policy_violation
                       (rule_id, organization_id, asset_type, asset_ref, asset_name, detail, first_seen_at, last_seen_at)
                VALUES %s
                ON CONFLICT (rule_id, asset_type, asset_ref) DO UPDATE
                   SET asset_name = EXCLUDED.asset_name, detail = EXCLUDED.detail, last_seen_at = now()
                RETURNING coalesce(asset_name, asset_ref) AS name, (xmax = 0) AS inserted
                """.formatted(String.join(", ", rows)), params,
                (rs, i) -> rs.getBoolean("inserted") ? rs.getString("name") : null)
                .stream().filter(name -> name != null).toList();
    }

    /**
     * Keeps the open violations of assets this evaluation could not judge, such as an unreachable endpoint, for the
     * given (enabled) rules only.
     */
    void keep(long organizationId, Collection<Long> ruleIds, String assetType, Collection<String> assetRefs) {
        if (!ruleIds.isEmpty() && !assetRefs.isEmpty()) {
            jdbc.update("""
                    UPDATE crypto_policy_violation SET last_seen_at = now()
                     WHERE organization_id = :org AND rule_id IN (:rules) AND asset_type = :type
                       AND asset_ref IN (:refs)
                    """, new MapSqlParameterSource("org", organizationId).addValue("rules", ruleIds)
                    .addValue("type", assetType).addValue("refs", assetRefs));
        }
    }

    /** Deletes what this evaluation did not find again: assets that comply now, and rules turned off. */
    int deleteStale(long organizationId) {
        return jdbc.update("DELETE FROM crypto_policy_violation WHERE organization_id = :org AND last_seen_at < now()",
                new MapSqlParameterSource("org", organizationId));
    }

    Map<Long, Long> countByRule(long organizationId) {
        Map<Long, Long> counts = new HashMap<>();
        jdbc.query("SELECT rule_id, count(*) AS n FROM crypto_policy_violation WHERE organization_id = :org "
                        + "GROUP BY rule_id", new MapSqlParameterSource("org", organizationId),
                rs -> {
                    counts.put(rs.getLong("rule_id"), rs.getLong("n"));
                });
        return counts;
    }

    /** One page, by asset name; {@code ruleId} and {@code assetRef} (nullable) narrow it. */
    List<ViolationRow> page(long organizationId, Long ruleId, String assetRef, int size, long offset) {
        return jdbc.query("""
                SELECT rule_id, asset_type, asset_ref, asset_name, detail, first_seen_at
                  FROM crypto_policy_violation
                 WHERE organization_id = :org %s
                 ORDER BY asset_name NULLS LAST, asset_ref, rule_id
                 LIMIT :size OFFSET :offset
                """.formatted(filter(ruleId, assetRef)), filterParams(organizationId, ruleId, assetRef)
                .addValue("size", size).addValue("offset", offset),
                (rs, i) -> new ViolationRow(rs.getLong("rule_id"), rs.getString("asset_type"),
                        rs.getString("asset_ref"), rs.getString("asset_name"), rs.getString("detail"),
                        rs.getObject("first_seen_at", OffsetDateTime.class)));
    }

    long count(long organizationId, Long ruleId, String assetRef) {
        Long n = jdbc.queryForObject("SELECT count(*) FROM crypto_policy_violation WHERE organization_id = :org "
                + filter(ruleId, assetRef), filterParams(organizationId, ruleId, assetRef), Long.class);
        return n == null ? 0 : n;
    }

    private static String filter(Long ruleId, String assetRef) {
        return (ruleId == null ? "" : " AND rule_id = :rule") + (assetRef == null ? "" : " AND asset_ref = :ref");
    }

    private static MapSqlParameterSource filterParams(long organizationId, Long ruleId, String assetRef) {
        return new MapSqlParameterSource("org", organizationId).addValue("rule", ruleId).addValue("ref", assetRef);
    }
}
