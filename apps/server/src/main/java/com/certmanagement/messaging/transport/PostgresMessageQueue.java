// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.messaging.transport;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.SqlParameterValue;

import java.sql.Types;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * The message queue: broker-style queue semantics on one PostgreSQL table.
 *
 * <ul>
 *   <li><b>Receive</b> locks up to N ready messages with {@code FOR UPDATE SKIP LOCKED}, so any
 *       number of receivers can share a channel without seeing the same message twice.</li>
 *   <li><b>Lock</b>: a received message belongs to its receiver until {@code locked_until}; the
 *       receiver renews it while it works and settles it with complete, abandon or dead-letter.
 *       A lock that runs out puts the message back.</li>
 *   <li><b>Scheduled delivery</b>: a message with a scheduled enqueue time stays invisible until
 *       then, which is how agents retry later without holding a worker.</li>
 *   <li><b>Dead-lettering</b> after {@code maxDeliveryCount} deliveries or on request. Dead
 *       messages stay for inspection and are purged after a retention period.</li>
 *   <li><b>Duplicate detection</b> on the sender's message id within a channel.</li>
 * </ul>
 *
 * Delivery is at least once: handlers must be idempotent.
 */
@Slf4j
public class PostgresMessageQueue {

    private static final TypeReference<Map<String, Object>> PROPERTIES = new TypeReference<>() { };

    private final JdbcTemplate jdbc;
    private final ObjectMapper objectMapper;
    private final TransportProperties properties;
    private final AgentJobs agentJobs;

    public PostgresMessageQueue(JdbcTemplate jdbc, ObjectMapper objectMapper, TransportProperties properties) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
        this.properties = properties;
        this.agentJobs = new AgentJobs(jdbc, objectMapper);
    }

    /** A message handed to a receiver, with the lock token it must present to settle it. */
    public record ReceivedMessage(long id, UUID lockToken, String channel, String messageId, String body,
                                  Map<String, Object> applicationProperties, int deliveryCount,
                                  OffsetDateTime enqueuedAt, OffsetDateTime lockedUntil) {
    }

    /** Enqueues {@code message} on {@code channel}; a repeated message id on the channel is ignored. */
    public void send(String channel, TransportMessage message) {
        Long organizationId = properties.organizationOfInbound(channel);
        send(channel, message, organizationId == null ? null
                : agentJobs.describe(organizationId, typeOf(message), message.getBody().toString()));
    }

    /**
     * Enqueues an agent's own retry of a job it holds: the same job, for the same credentials and any the
     * certificate has got since.
     *
     * @return false, with nothing enqueued, when the organization has agent groups and {@code tokenId} holds no
     *         job with this body: an agent can only put back what it was given
     */
    public boolean sendRetry(String channel, TransportMessage message, long tokenId) {
        List<Object[]> held = jdbc.query("""
                SELECT properties ->> 'MessageType' AS type, job::text AS job, credential_ids FROM message_queue
                 WHERE channel = ? AND status = 'LEASED' AND claimed_by_agent_token_id = ? AND body = ? LIMIT 1
                """, (rs, i) -> new Object[] {rs.getString("type"), rs.getString("job"),
                        rs.getArray("credential_ids") == null ? null : rs.getArray("credential_ids").getArray()},
                channel, tokenId, message.getBody().toString());
        if (held.isEmpty()) {
            if (usesGroups(tokenId)) {
                return false;
            }
            send(channel, message);
            return true;
        }
        Object[] job = held.get(0);
        if (job[0] != null) {
            message.getApplicationProperties().put("MessageType", job[0]);
        }
        send(channel, message, job[1] == null ? null : agentJobs.describeAgain(
                properties.organizationOfInbound(channel), (String) job[0], message.getBody().toString(),
                (String) job[1], (Long[]) job[2]));
        return true;
    }

    private boolean usesGroups(long tokenId) {
        return Boolean.TRUE.equals(jdbc.queryForObject("SELECT " + USES_GROUPS, Boolean.class, tokenId));
    }

    /** Whether the organization of the agent token {@code ?} has agent groups. */
    private static final String USES_GROUPS = """
            EXISTS (SELECT 1 FROM agent_groups g JOIN agent_tokens t ON t.organization_id = g.organization_id
                     WHERE t.id = ?)""";

    private void send(String channel, TransportMessage message, AgentJobs.Job job) {
        // A message that is not scheduled for later is available at the database's NOW(), the clock receive
        // compares with. Taking it from this JVM's clock made a message sent a moment ahead of the database
        // clock (a skewed host, a paused VM) invisible to the next receive, so it lost its place in the order.
        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        OffsetDateTime scheduledAt = message.getScheduledEnqueueTime() != null
                && message.getScheduledEnqueueTime().isAfter(now) ? message.getScheduledEnqueueTime() : null;
        Duration ttl = message.getTimeToLive();
        Double ttlSeconds = ttl != null && !ttl.isZero() && !ttl.isNegative() ? ttl.toNanos() / 1e9 : null;
        String messageId = message.getMessageId();
        jdbc.update("""
                INSERT INTO message_queue (channel, message_id, body, properties, available_at, expires_at, priority,
                                           job, credential_ids)
                VALUES (?, ?, ?, ?::jsonb, COALESCE(?::timestamptz, NOW()),
                        COALESCE(?::timestamptz, NOW()) + make_interval(secs => ?::double precision), ?,
                        ?::jsonb, ?)
                ON CONFLICT (channel, message_id) WHERE message_id IS NOT NULL DO NOTHING
                """,
                channel, messageId == null || messageId.isBlank() ? null : messageId,
                message.getBody().toString(), toJson(message.getApplicationProperties()),
                new SqlParameterValue(Types.TIMESTAMP_WITH_TIMEZONE, scheduledAt),
                new SqlParameterValue(Types.TIMESTAMP_WITH_TIMEZONE, scheduledAt),
                new SqlParameterValue(Types.DOUBLE, ttlSeconds),
                priorityOf(message), job == null ? null : job.identity(),
                new SqlParameterValue(Types.ARRAY, job == null ? null : job.credentialIds()));
    }

    private static String typeOf(TransportMessage message) {
        Object type = message.getApplicationProperties().get("MessageType");
        return type == null ? null : type.toString();
    }

    /** Message types received ahead of the rest of their channel. */
    static final java.util.Set<String> PRIORITY_MESSAGE_TYPES = java.util.Set.of("CERT_DEPLOYMENT");

    /**
     * 1 for deployment commands, so a deployment of an already issued certificate does not wait behind a burst
     * of issuance commands on the same organization channel; 0 for everything else.
     */
    static int priorityOf(TransportMessage message) {
        Object type = message.getApplicationProperties().get("MessageType");
        return type != null && PRIORITY_MESSAGE_TYPES.contains(type.toString()) ? 1 : 0;
    }

    /**
     * How many messages of {@code channel} are waiting (ready or locked), counting at most {@code cap}: those
     * sent by {@code organizationId}'s agents ({@link AgentGatewayHeaders#ORGANIZATION_PROPERTY}), or all of
     * them when it is null. Bounded by the cap, and read from {@code ix_message_queue_channel_org_waiting}.
     */
    public int countWaiting(String channel, Long organizationId, int cap) {
        Integer count;
        if (organizationId == null) {
            count = jdbc.queryForObject("""
                    SELECT COUNT(*) FROM (SELECT 1 FROM message_queue
                                           WHERE channel = ? AND status <> 'DEAD' LIMIT ?) waiting
                    """, Integer.class, channel, cap);
        } else {
            count = jdbc.queryForObject("""
                    SELECT COUNT(*) FROM (SELECT 1 FROM message_queue
                                           WHERE channel = ? AND status <> 'DEAD'
                                             AND (properties ->> '%s') = ? LIMIT ?) waiting
                    """.formatted(AgentGatewayHeaders.ORGANIZATION_PROPERTY),
                    Integer.class, channel, String.valueOf(organizationId), cap);
        }
        return count == null ? 0 : count;
    }

    /**
     * Locks and returns up to {@code max} ready messages of {@code channel}: higher priority first, then oldest
     * first.
     *
     * <p>The rows are picked in a MATERIALIZED CTE, never in {@code WHERE id IN (SELECT ... LIMIT ?)}: with a
     * generic plan made while the queue was nearly empty PostgreSQL can run that form as a semi join that re-runs
     * the subquery per outer row, and one receive with a limit of 1 then leased every ready message. A
     * materialized CTE is evaluated exactly once, so the LIMIT holds whatever the plan.
     */
    public List<ReceivedMessage> receive(String channel, int max) {
        return receive(channel, max, null);
    }

    /**
     * As {@link #receive(String, int)} for one agent: a message targeted at another agent's token
     * ({@link AgentGatewayHeaders#TARGET_AGENT_TOKEN_PROPERTY}) is left for that agent, and one for a credential
     * in an agent group is left for the agents of that group: every group, when its credentials are in several.
     * The groups are read as they are now, not as they were when the job was queued. What the agent is given is
     * recorded with the lock, in the same statement.
     */
    public List<ReceivedMessage> receive(String channel, int max, Long callerTokenId) {
        int limit = Math.max(1, Math.min(max, properties.getMaxReceiveBatch()));
        String target = callerTokenId == null ? "" : """
                       AND (properties ->> '%1$s' IS NULL OR properties ->> '%1$s' = '%2$d')
                       AND (job IS NOT NULL OR NOT %3$s)
                       AND NOT (COALESCE(credential_ids, '{}') && ARRAY(
                            SELECT c.id FROM agent_tokens t
                              JOIN credential_references c ON c.organization_id = t.organization_id
                             WHERE t.id = %2$d AND c.agent_group_id IS NOT NULL
                               AND NOT EXISTS (SELECT 1 FROM agent_group_members gm
                                                WHERE gm.agent_group_id = c.agent_group_id
                                                  AND gm.agent_token_id = t.id)))
                """.formatted(AgentGatewayHeaders.TARGET_AGENT_TOKEN_PROPERTY, callerTokenId,
                USES_GROUPS.replace("?", callerTokenId.toString()));
        String record = callerTokenId == null ? "" : """
                , given AS (
                    INSERT INTO agent_job_claims (organization_id, agent_token_id, request_id, job)
                    SELECT t.organization_id, t.id, leased.job ->> 'requestId', leased.job
                      FROM leased JOIN agent_tokens t ON t.id = %d
                     WHERE leased.job IS NOT NULL)
                """.formatted(callerTokenId);
        List<Object[]> rows = jdbc.query("""
                WITH picked AS MATERIALIZED (
                    SELECT id FROM message_queue
                     WHERE channel = ? AND status = 'READY' AND available_at <= NOW()
                       AND (expires_at IS NULL OR expires_at > NOW())
                %s
                     ORDER BY priority DESC, available_at, id
                     LIMIT ?
                     FOR UPDATE SKIP LOCKED),
                leased AS (
                    UPDATE message_queue m
                       SET status = 'LEASED', delivery_count = m.delivery_count + 1, lock_token = gen_random_uuid(),
                           locked_until = NOW() + make_interval(secs => ?), updated_at = NOW(),
                           claimed_by_agent_token_id = ?
                      FROM picked
                     WHERE m.id = picked.id
                    RETURNING m.id, m.lock_token, m.channel, m.message_id, m.body, m.properties::text AS properties,
                              m.delivery_count, m.enqueued_at, m.locked_until, m.priority, m.available_at, m.job)
                %s
                SELECT * FROM leased
                """.formatted(target, record), (rs, rowNum) -> new Object[] {rowMapper().mapRow(rs, rowNum), rs.getInt("priority"),
                        rs.getObject("available_at", OffsetDateTime.class)},
                channel, limit, properties.getLockDuration().toSeconds(),
                new SqlParameterValue(Types.BIGINT, callerTokenId));
        // UPDATE ... RETURNING does not keep the CTE's order, so restore it here.
        List<ReceivedMessage> leased = rows.stream()
                .sorted(java.util.Comparator.<Object[]>comparingInt(r -> -(Integer) r[1])
                        .thenComparing(r -> (OffsetDateTime) r[2])
                        .thenComparingLong(r -> ((ReceivedMessage) r[0]).id()))
                .map(r -> (ReceivedMessage) r[0])
                .limit(limit)
                .toList();
        if (rows.size() > limit) {
            log.error("Message queue receive leased {} rows on channel {} with a limit of {}", rows.size(), channel, limit);
        }
        return leased;
    }

    /** A lock is its receiver's alone: with an agent's lock token, another agent can settle nothing. */
    private static final String HELD = " WHERE id = ? AND channel = ? AND lock_token = ? AND status = 'LEASED' "
            + "AND (claimed_by_agent_token_id IS NULL OR claimed_by_agent_token_id = ?)";

    public boolean complete(String channel, long id, UUID lockToken) {
        return complete(channel, id, lockToken, null);
    }

    /**
     * Removes a settled message. False when the lock was lost (the message may be redelivered) or is another
     * agent's; {@code tokenId} is the calling agent's token, null for the server and the notifier.
     */
    public boolean complete(String channel, long id, UUID lockToken, Long tokenId) {
        return jdbc.update("DELETE FROM message_queue" + HELD, id, channel, lockToken, bigint(tokenId)) == 1;
    }

    private static SqlParameterValue bigint(Long value) {
        return new SqlParameterValue(Types.BIGINT, value);
    }

    public boolean abandon(String channel, long id, UUID lockToken) {
        return abandon(channel, id, lockToken, null);
    }

    /** Releases a message for redelivery now, or dead-letters it once its deliveries are used up. */
    public boolean abandon(String channel, long id, UUID lockToken, Long tokenId) {
        return jdbc.update("""
                UPDATE message_queue
                   SET status = CASE WHEN delivery_count >= ? THEN 'DEAD' ELSE 'READY' END,
                       dead_reason = CASE WHEN delivery_count >= ? THEN 'MaxDeliveryCountExceeded' END,
                       lock_token = NULL, locked_until = NULL, updated_at = NOW()
                """ + HELD, properties.getMaxDeliveryCount(), properties.getMaxDeliveryCount(), id, channel, lockToken,
                bigint(tokenId)) == 1;
    }

    public boolean deadLetter(String channel, long id, UUID lockToken, String reason, String description) {
        return deadLetter(channel, id, lockToken, reason, description, null);
    }

    public boolean deadLetter(String channel, long id, UUID lockToken, String reason, String description,
                              Long tokenId) {
        return jdbc.update("""
                UPDATE message_queue
                   SET status = 'DEAD', dead_reason = ?, dead_description = ?,
                       lock_token = NULL, locked_until = NULL, updated_at = NOW()
                """ + HELD, truncate(reason, 200), description, id, channel, lockToken, bigint(tokenId)) == 1;
    }

    public Optional<OffsetDateTime> renewLock(String channel, long id, UUID lockToken) {
        return renewLock(channel, id, lockToken, null);
    }

    /** Extends a lock the caller still holds; empty when it was already lost. */
    public Optional<OffsetDateTime> renewLock(String channel, long id, UUID lockToken, Long tokenId) {
        List<OffsetDateTime> renewed = jdbc.queryForList("""
                UPDATE message_queue SET locked_until = NOW() + make_interval(secs => ?), updated_at = NOW()
                """ + HELD + " RETURNING locked_until", OffsetDateTime.class,
                properties.getLockDuration().toSeconds(), id, channel, lockToken, bigint(tokenId));
        return renewed.stream().findFirst();
    }

    /**
     * Why the result {@code body} an agent sent must not be applied, or empty when it may be. In an organization
     * with agent groups an agent may only answer a job it was given ({@code agent_job_claims}); in any other one,
     * as before groups, every agent may answer every job. One without a type is left to the processor, which
     * ignores it.
     */
    public Optional<String> refuseResult(long organizationId, Long tokenId, String messageType, String body) {
        if (messageType == null || AgentJobs.UNASKED.contains(messageType) || !Boolean.TRUE.equals(jdbc.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM agent_groups WHERE organization_id = ?)", Boolean.class,
                organizationId))) {
            return Optional.empty();
        }
        JsonNode result = agentJobs.read(body);
        List<String> given = jdbc.queryForList("SELECT DISTINCT job::text FROM agent_job_claims "
                        + "WHERE organization_id = ? AND agent_token_id = ? AND request_id = ?", String.class,
                organizationId, bigint(tokenId), AgentJobs.text(result, "requestId"));
        return Optional.ofNullable(agentJobs.mismatch(messageType, result, given));
    }

    /**
     * Splits stored secrets so that each part is for one set of agent groups, and one job can carry a part. All in
     * one part, in the order given, when none is for a group.
     */
    public List<List<String>> splitByGroups(long organizationId, List<String> handles) {
        Map<Long, Long> groupOf = new HashMap<>();
        jdbc.query("SELECT id, agent_group_id FROM credential_references "
                        + "WHERE organization_id = ? AND agent_group_id IS NOT NULL",
                rs -> { groupOf.put(rs.getLong(1), rs.getLong(2)); }, organizationId);
        if (groupOf.isEmpty() || handles.isEmpty()) {
            return List.of(handles);
        }
        Map<String, Set<Long>> credentials = agentJobs.credentialsByHandle(organizationId, new HashSet<>(handles));
        Map<Set<Long>, List<String>> parts = new LinkedHashMap<>();
        for (String handle : handles) {
            Set<Long> groups = credentials.getOrDefault(handle, Set.of()).stream().map(groupOf::get)
                    .filter(Objects::nonNull).collect(Collectors.toSet());
            parts.computeIfAbsent(groups, g -> new ArrayList<>()).add(handle);
        }
        return List.copyOf(parts.values());
    }

    /**
     * Describes the jobs a server of the previous release queued, or an agent put back through one: until then no
     * agent of an organization with groups is given them.
     */
    private void describeJobs() {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT id, channel, body, properties ->> 'MessageType' AS type FROM message_queue
                 WHERE status = 'READY' AND job IS NULL AND channel LIKE ? ORDER BY id LIMIT 500
                """, properties.inboundQueueFor("%"));
        for (Map<String, Object> row : rows) {
            Long organizationId = properties.organizationOfInbound((String) row.get("channel"));
            if (organizationId == null) {
                continue;
            }
            AgentJobs.Job job = agentJobs.describe(organizationId, (String) row.get("type"), (String) row.get("body"));
            jdbc.update("UPDATE message_queue SET job = ?::jsonb, credential_ids = ? WHERE id = ? AND job IS NULL",
                    job.identity(), new SqlParameterValue(Types.ARRAY, job.credentialIds()), row.get("id"));
        }
    }

    /**
     * Puts messages whose lock ran out back on the queue (or dead-letters them), drops expired
     * messages, and purges dead letters past their retention.
     */
    public void sweep() {
        int released = jdbc.update("""
                UPDATE message_queue
                   SET status = CASE WHEN delivery_count >= ? THEN 'DEAD' ELSE 'READY' END,
                       dead_reason = CASE WHEN delivery_count >= ? THEN 'MaxDeliveryCountExceeded' END,
                       lock_token = NULL, locked_until = NULL, updated_at = NOW()
                 WHERE status = 'LEASED' AND locked_until < NOW()
                """, properties.getMaxDeliveryCount(), properties.getMaxDeliveryCount());
        int expired = jdbc.update("DELETE FROM message_queue WHERE status = 'READY' AND expires_at < NOW()");
        int purged = jdbc.update("DELETE FROM message_queue WHERE status = 'DEAD' AND updated_at < NOW() - make_interval(secs => ?)",
                properties.getDeadLetterRetention().toSeconds());
        jdbc.update("DELETE FROM agent_job_claims WHERE claimed_at < NOW() - make_interval(secs => ?)",
                properties.getDeadLetterRetention().toSeconds());
        describeJobs();
        if (released + expired + purged > 0) {
            log.info("Message queue sweep: lockExpired={}, messageExpired={}, deadLettersPurged={}",
                    released, expired, purged);
        }
    }

    /** Ready, locked and dead message counts of {@code channel}, for health and support. */
    public Map<String, Long> depth(String channel) {
        Map<String, Long> depth = new LinkedHashMap<>();
        depth.put("READY", 0L);
        depth.put("LEASED", 0L);
        depth.put("DEAD", 0L);
        jdbc.query("SELECT status, COUNT(*) FROM message_queue WHERE channel = ? GROUP BY status",
                rs -> { depth.put(rs.getString(1), rs.getLong(2)); }, channel);
        return depth;
    }

    private RowMapper<ReceivedMessage> rowMapper() {
        return (rs, rowNum) -> new ReceivedMessage(
                rs.getLong("id"),
                rs.getObject("lock_token", UUID.class),
                rs.getString("channel"),
                rs.getString("message_id"),
                rs.getString("body"),
                fromJson(rs.getString("properties")),
                // Counts earlier deliveries: zero on the first.
                rs.getInt("delivery_count") - 1,
                rs.getObject("enqueued_at", OffsetDateTime.class),
                rs.getObject("locked_until", OffsetDateTime.class));
    }

    private String toJson(Map<String, Object> applicationProperties) {
        try {
            Map<String, Object> values = new LinkedHashMap<>();
            applicationProperties.forEach((key, value) -> values.put(key,
                    value instanceof OffsetDateTime time ? time.toString() : value));
            return objectMapper.writeValueAsString(values);
        } catch (Exception e) {
            throw new IllegalArgumentException("Application properties are not serializable", e);
        }
    }

    private Map<String, Object> fromJson(String json) {
        try {
            return json == null ? new LinkedHashMap<>() : objectMapper.readValue(json, PROPERTIES);
        } catch (Exception e) {
            return new LinkedHashMap<>();
        }
    }

    private static String truncate(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }
}
