// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.messaging.transport;

import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Reads from a command for an agent what the job is and which registered credentials it is for, so the queue can
 * keep it from agents outside their groups and check who answers it.
 *
 * <p>A job of a certificate is for every credential the certificate uses (DNS, CA and deployment targets), not
 * only those the command names: its private key is created by one job and used by the next, so all of them belong
 * to the same agents.
 */
final class AgentJobs {

    /** The ids, besides the request id, that say which record a job or a result is about. */
    static final List<String> IDENTITY = List.of("certificateXref", "sourceXref", "syncXref", "deepCheckId",
            "chunkIndex", "targetType", "operationXref", "profileXref", "deviceXref", "transactionId");

    /** Each result an agent sends for a job, and the commands it answers. */
    static final Map<String, Set<String>> ANSWERS = Map.ofEntries(
            Map.entry("CERT_ISSUANCE_RESPONSE", Set.of("CERT_ISSUANCE", "CERT_RENEWAL", "CERT_MANUAL_DNS_VALIDATE")),
            Map.entry("CERT_MANUAL_TXT_RESPONSE", Set.of("CERT_MANUAL_TXT_REQUEST")),
            Map.entry("CERT_DEPLOYMENT_RESPONSE", Set.of("CERT_DEPLOYMENT")),
            Map.entry("CERT_REVOCATION_RESPONSE", Set.of("CERT_REVOCATION_COMMAND")),
            Map.entry("CERT_SECRET_DELETE_RESPONSE", Set.of("CERT_SECRET_DELETE_COMMAND")),
            Map.entry("CERT_DISCOVERY_RESPONSE", Set.of("CERT_DISCOVERY")),
            Map.entry("CERT_DISCOVERY_COMPLETE", Set.of("CERT_DISCOVERY")),
            Map.entry("ENDPOINT_TLS_PROBE_RESPONSE", Set.of("ENDPOINT_TLS_PROBE")),
            Map.entry("AGENT_DEEP_HEALTH_CHECK_RESPONSE", Set.of("AGENT_DEEP_HEALTH_CHECK")),
            Map.entry("DEVICE_IDENTITY_SYNC_RESPONSE_PART", Set.of("DEVICE_IDENTITY_SYNC_COMMAND")),
            Map.entry("DEVICE_IDENTITY_SYNC_RESPONSE_COMPLETE", Set.of("DEVICE_IDENTITY_SYNC_COMMAND")),
            Map.entry("IOT_DEVICE_SYNC_RESPONSE", Set.of("IOT_DEVICE_SYNC_COMMAND")),
            Map.entry("IOT_CERTIFICATE_REVOCATION_RESULT", Set.of("IOT_CERTIFICATE_REVOCATION_COMMAND")),
            Map.entry("IOT_INTUNE_REVOCATION_POLL_RESULT", Set.of("IOT_INTUNE_REVOCATION_POLL_COMMAND")),
            Map.entry("IOT_INTUNE_REVOCATION_UPLOAD_RESULT", Set.of("IOT_INTUNE_REVOCATION_UPLOAD_COMMAND")),
            Map.entry("IOT_CERTIFICATE_PROFILE_RESPONSE", Set.of("IOT_CERTIFICATE_PROFILE_COMMAND")),
            Map.entry("IOT_CERTIFICATE_PROFILE_SYNC_RESPONSE_PART", Set.of("IOT_CERTIFICATE_PROFILE_SYNC_COMMAND")),
            Map.entry("IOT_CERTIFICATE_PROFILE_SYNC_RESPONSE_COMPLETE",
                    Set.of("IOT_CERTIFICATE_PROFILE_SYNC_COMMAND")));

    /** What an agent sends on its own, without a job. */
    static final Set<String> UNASKED = Set.of("AGENT_HEALTH_HEARTBEAT", "AGENT_CA_HEALTH_REPORT",
            "SCEP_CERT_REQUESTED", "SCEP_CERT_ISSUED", "SCEP_CERT_RESULT", "IOT_DEVICE_SOURCE_HEALTH");

    /** {@code identity} is the job as stored in {@code message_queue.job}. */
    record Job(String identity, Long[] credentialIds) {
    }

    private final JdbcTemplate jdbc;
    private final ObjectMapper objectMapper;

    AgentJobs(JdbcTemplate jdbc, ObjectMapper objectMapper) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
    }

    Job describe(long organizationId, String messageType, String body) {
        JsonNode command = read(body);
        ObjectNode identity = objectMapper.createObjectNode();
        identity.put("type", clean(messageType));
        String requestId = text(command, "requestId");
        if (requestId != null) {
            identity.put("requestId", requestId);
        }
        for (String field : IDENTITY) {
            String value = text(command, field);
            if (value != null) {
                identity.put(field, value);
            }
        }
        Set<String> handles = new HashSet<>();
        collectHandles(command, handles);
        Set<Long> credentials = new HashSet<>(credentialsOf(organizationId, requestId,
                text(command, "certificateXref"), handles.toArray(String[]::new)));
        if ("AGENT_DEEP_HEALTH_CHECK".equals(messageType)) {
            // Names stored certificates by their handle only.
            credentialsByHandle(organizationId, handles).values().forEach(credentials::addAll);
        }
        return new Job(objectMapper.writeValueAsString(identity), credentials.toArray(Long[]::new));
    }

    /** The credentials a held job is for, and those it has come to be for since it was queued. */
    Job describeAgain(long organizationId, String messageType, String body, String identity, Long[] credentialIds) {
        Set<Long> credentials = new HashSet<>(List.of(credentialIds));
        credentials.addAll(List.of(describe(organizationId, messageType, body).credentialIds()));
        return new Job(identity, credentials.toArray(Long[]::new));
    }

    private List<Long> credentialsOf(long organizationId, String requestId, String certificateXref,
                                     String[] handles) {
        return jdbc.queryForList("""
                WITH certificate AS (
                    SELECT c.user_domain_cert_id, c.ca_provider, c.ca_credential_handle, c.acme_account_handle
                      FROM certificates c JOIN user_domain_certificate u ON u.id = c.user_domain_cert_id
                     WHERE c.certificate_xref = ? AND u.organization_id = ?),
                verification AS (
                    SELECT v.user_domain_cert_id, v.deployment_credential_xref
                      FROM deployment_verification v WHERE v.request_id = ? AND v.organization_id = ?),
                used AS (
                    SELECT %s AS xref FROM domain_credential_config cfg
                     WHERE cfg.user_domain_cert_id IN (SELECT user_domain_cert_id FROM certificate
                                                       UNION SELECT user_domain_cert_id FROM verification)
                    UNION SELECT %s FROM domain_credential_config cfg
                     WHERE cfg.user_domain_cert_id IN (SELECT user_domain_cert_id FROM certificate
                                                       UNION SELECT user_domain_cert_id FROM verification)
                    UNION SELECT deployment_credential_xref FROM verification
                    UNION SELECT deployment_credential_xref FROM deployments
                           WHERE request_id = ? AND organization_id = ?
                    UNION SELECT credential_xref FROM discovery_scan WHERE request_id = ? AND organization_id = ?)
                SELECT r.id FROM credential_references r
                 WHERE r.organization_id = ?
                   AND (r.credential_xref IN (SELECT xref FROM used)
                        OR (r.secret_handle = ANY(?) AND %s)
                        OR EXISTS (SELECT 1 FROM certificate held WHERE %s))
                """.formatted(DNS_CREDENTIALS, DEPLOYMENT_TARGETS, OWNS_ITS_HANDLE, OF_THE_CERTIFICATE), Long.class,
                certificateXref, organizationId, requestId, organizationId, requestId, organizationId,
                requestId, organizationId, organizationId, handles);
    }

    /** The credential xrefs in {@code domain_credential_config}, as set-returning expressions over {@code cfg}. */
    static final String DNS_CREDENTIALS = "jsonb_path_query(cfg.dns_config, 'lax $.*') #>> '{}'";
    static final String DEPLOYMENT_TARGETS = "jsonb_path_query(cfg.deployment_targets, 'lax $[*]') #>> '{}'";

    /** Of the credential {@code r}: its handle is its own. A deleted credential's is not once another one has it. */
    private static final String OWNS_ITS_HANDLE = """
            ((r.status <> 'DELETED' AND r.is_deleted = false) OR NOT EXISTS (
                SELECT 1 FROM credential_references l
                 WHERE l.organization_id = r.organization_id AND l.secret_handle = r.secret_handle
                   AND l.status <> 'DELETED' AND l.is_deleted = false))""";

    /**
     * Whether the credential {@code r} may be the one behind the CA handle of {@code held}, when that handle is no
     * credential's (its path was changed before certificates followed it). It could be any of that CA's, so all of
     * them count: the job is kept from an agent rather than given to a wrong one.
     */
    private static final String MAY_BE_ITS_UNKNOWN_CA = """
            (r.type = 'CA' AND r.provider = held.ca_provider AND held.ca_credential_handle <> ''
                AND NOT EXISTS (SELECT 1 FROM credential_references k
                                 WHERE k.organization_id = r.organization_id AND k.type = 'CA'
                                   AND k.secret_handle = held.ca_credential_handle))""";

    /** Whether the certificate {@code held} uses the credential {@code r} as its CA credential or ACME account. */
    private static final String OF_THE_CERTIFICATE = """
            (r.secret_handle IN (held.ca_credential_handle, held.acme_account_handle) AND %s)
            OR %s""".formatted(OWNS_ITS_HANDLE, MAY_BE_ITS_UNKNOWN_CA);

    /**
     * The credentials behind each stored secret: a credential's own, or for a certificate or ACME account those of
     * the certificate. A secret certificates share (an ACME account) counts only the credentials all of them use.
     */
    Map<String, Set<Long>> credentialsByHandle(long organizationId, Set<String> handles) {
        Map<String, Set<Long>> result = new HashMap<>();
        if (handles.isEmpty()) {
            return result;
        }
        String[] wanted = handles.toArray(String[]::new);
        jdbc.query("SELECT r.secret_handle, r.id FROM credential_references r WHERE r.organization_id = ? "
                        + "AND r.secret_handle = ANY(?) AND " + OWNS_ITS_HANDLE,
                rs -> { result.computeIfAbsent(rs.getString(1), h -> new HashSet<>()).add(rs.getLong(2)); },
                organizationId, wanted);
        jdbc.query("""
                WITH held AS (
                    SELECT c.ca_provider, c.ca_credential_handle
                      FROM certificates c JOIN user_domain_certificate u ON u.id = c.user_domain_cert_id
                     WHERE u.organization_id = ? AND c.ca_credential_handle = ANY(?)
                    UNION
                    SELECT s.ca_provider, s.ca_credential_handle
                      FROM renewal_schedule s
                      JOIN domain_credential_config cfg ON cfg.id = s.domain_credential_config_id
                      JOIN user_domain_certificate u ON u.id = cfg.user_domain_cert_id
                     WHERE u.organization_id = ? AND s.ca_credential_handle = ANY(?))
                SELECT held.ca_credential_handle, r.id
                  FROM held JOIN credential_references r ON r.organization_id = ? AND %s
                """.formatted(MAY_BE_ITS_UNKNOWN_CA),
                rs -> { result.computeIfAbsent(rs.getString(1), h -> new HashSet<>()).add(rs.getLong(2)); },
                organizationId, wanted, organizationId, wanted, organizationId);
        Map<String, Set<Long>> shared = new HashMap<>();
        jdbc.query("""
                WITH held AS (
                    SELECT DISTINCT h.handle, c.user_domain_cert_id, c.ca_provider, c.ca_credential_handle,
                           c.acme_account_handle
                      FROM certificates c
                      JOIN user_domain_certificate u ON u.id = c.user_domain_cert_id
                     CROSS JOIN LATERAL (VALUES (c.cert_secret_handle), (c.acme_account_handle)) h(handle)
                     WHERE u.organization_id = ? AND h.handle = ANY(?)),
                used AS (
                    SELECT cfg.user_domain_cert_id, %s AS xref FROM domain_credential_config cfg
                     WHERE cfg.user_domain_cert_id IN (SELECT user_domain_cert_id FROM held)
                    UNION SELECT cfg.user_domain_cert_id, %s FROM domain_credential_config cfg
                     WHERE cfg.user_domain_cert_id IN (SELECT user_domain_cert_id FROM held))
                SELECT held.handle, held.user_domain_cert_id,
                       array_remove(array_agg(r.id), NULL) AS credential_ids
                  FROM held
                  LEFT JOIN used ON used.user_domain_cert_id = held.user_domain_cert_id
                  LEFT JOIN credential_references r ON r.organization_id = ?
                   AND (r.credential_xref = used.xref OR %s)
                 GROUP BY held.handle, held.user_domain_cert_id
                """.formatted(DNS_CREDENTIALS, DEPLOYMENT_TARGETS, OF_THE_CERTIFICATE), rs -> {
                    Set<Long> ids = new HashSet<>(List.of((Long[]) rs.getArray("credential_ids").getArray()));
                    shared.merge(rs.getString("handle"), ids, (a, b) -> {
                        a.retainAll(b);
                        return a;
                    });
                }, organizationId, wanted, organizationId);
        shared.forEach((handle, ids) -> result.computeIfAbsent(handle, h -> new HashSet<>()).addAll(ids));
        return result;
    }

    /**
     * Why {@code result} is not an answer to any of {@code given} (the jobs one agent was given under the result's
     * request id), or null when it is: the types must fit, and every id the result names must be the job's.
     */
    String mismatch(String resultType, JsonNode result, List<String> given) {
        Set<String> answered = "AGENT_ERROR".equals(resultType)
                ? Set.of(Objects.requireNonNullElse(text(result, "originalMessageType"), ""))
                : ANSWERS.getOrDefault(resultType, Set.of());
        for (String identity : given) {
            JsonNode job = read(identity);
            if (answered.contains(text(job, "type")) && IDENTITY.stream().allMatch(field -> {
                String named = text(result, field);
                return named == null || named.equals(text(job, field));
            })) {
                return null;
            }
        }
        return "This agent was not given the job the result is for";
    }

    JsonNode read(String body) {
        try {
            return objectMapper.readTree(body);
        } catch (RuntimeException e) {
            return objectMapper.createObjectNode();
        }
    }

    static String text(JsonNode node, String field) {
        JsonNode value = node.path(field);
        String text = value.isValueNode() && !value.isNull() ? clean(value.asString()) : null;
        return text == null || text.isBlank() ? null : text;
    }

    /** Every secret handle in the command, wherever it is: fields named {@code ...Handle} or {@code ...Handles}. */
    private static void collectHandles(JsonNode node, Set<String> handles) {
        if (node.isArray()) {
            node.forEach(item -> collectHandles(item, handles));
        } else if (node.isObject()) {
            node.properties().forEach(entry -> {
                String name = entry.getKey().toLowerCase(Locale.ROOT);
                if (name.endsWith("handle") || name.endsWith("handles")) {
                    (entry.getValue().isArray() ? entry.getValue() : List.of(entry.getValue())).forEach(value -> {
                        if (value.isString() && !value.asString().isBlank()) {
                            handles.add(clean(value.asString()));
                        }
                    });
                }
                collectHandles(entry.getValue(), handles);
            });
        }
    }

    /** PostgreSQL stores no NUL character. */
    private static String clean(String value) {
        return value == null ? null : value.replace("\0", "");
    }
}
