// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.agent;

import com.certmanagement.exception.BadRequestException;
import com.certmanagement.exception.ConflictException;
import com.certmanagement.exception.ResourceNotFoundException;
import com.certmanagement.messaging.transport.TransportProperties;
import com.certmanagement.service.audit.AgentGroupAuditRecorder;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Agent groups: which agents of an organization may work with which credentials.
 *
 * <p>A credential (DNS, CA, deployment target or discovery source) is in one group or in none; an agent can be in
 * several. A job goes only to an agent that is in the group of every credential the job is for. A credential in no
 * group is for any agent, and an agent in no group gets only the jobs of such credentials. The queue enforces this
 * when it hands a job out ({@code PostgresMessageQueue#receive}); this service keeps the groups and refuses a
 * combination no agent could work with.
 */
@Service
@RequiredArgsConstructor
public class AgentGroupService {

    static final int MAX_NAME = 100;

    public record Credential(String credentialXref, String description, String provider, String type) {
    }

    /** {@code agentIds} are agent token ids as the Agents page has them; revoked and expired ones included. */
    public record Group(String id, String name, List<String> agentIds, List<Credential> credentials) {
    }

    /** Jobs that wait although no agent that can still connect is in all of {@code groups}. */
    public record WaitingJobs(List<String> groups, long jobs, String oldestQueuedAt) {
    }

    public record Overview(List<Group> groups, List<WaitingJobs> waiting) {
    }

    private final NamedParameterJdbcTemplate jdbc;
    private final TransportProperties transport;
    private final AgentGroupAuditRecorder audit;

    /** Of {@code t}, the agent tokens: those that can still connect and are in every group of the array {@code %s}. */
    private static final String AGENT_IN_ALL = """
            EXISTS (SELECT 1 FROM agent_tokens t
                     WHERE t.organization_id = :org AND t.revoked_at IS NULL
                       AND (t.expires_at IS NULL OR t.expires_at > NOW())
                       AND %1$s <@ ARRAY(SELECT m.agent_group_id FROM agent_group_members m
                                          WHERE m.agent_token_id = t.id))
            """;

    /** Of a credential: not deleted. Deleting one sets its status. */
    private static final String LIVE = "(status <> 'DELETED' AND is_deleted = false)";

    @Transactional(readOnly = true)
    public Overview overview(long organizationId) {
        MapSqlParameterSource org = org(organizationId);
        List<Group> groups = jdbc.query(
                "SELECT id, name FROM agent_groups WHERE organization_id = :org ORDER BY lower(name)", org,
                (rs, i) -> group(organizationId, rs.getLong("id"), rs.getString("name")));
        return new Overview(groups, waiting(organizationId));
    }

    private Group group(long organizationId, long id, String name) {
        MapSqlParameterSource params = org(organizationId).addValue("id", id);
        return new Group(String.valueOf(id), name,
                jdbc.queryForList("SELECT agent_token_id::text FROM agent_group_members WHERE agent_group_id = :id "
                        + "ORDER BY agent_token_id", params, String.class),
                jdbc.query("SELECT credential_xref, description, provider, type FROM credential_references "
                                + "WHERE organization_id = :org AND agent_group_id = :id AND " + LIVE + " "
                                + "ORDER BY type, lower(description), id", params,
                        (rs, i) -> new Credential(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4))));
    }

    private List<WaitingJobs> waiting(long organizationId) {
        return jdbc.query("""
                WITH job AS (
                    SELECT q.enqueued_at, ARRAY(SELECT DISTINCT c.agent_group_id FROM credential_references c
                                                 WHERE c.id = ANY(q.credential_ids) AND c.agent_group_id IS NOT NULL
                                                 ORDER BY 1) AS group_ids
                      FROM message_queue q
                     WHERE q.channel = :channel AND q.status = 'READY' AND q.credential_ids <> '{}'
                       AND (q.expires_at IS NULL OR q.expires_at > NOW()))
                SELECT ARRAY(SELECT g.name FROM agent_groups g WHERE g.id = ANY(job.group_ids) ORDER BY lower(g.name)),
                       COUNT(*), MIN(job.enqueued_at)
                  FROM job WHERE cardinality(job.group_ids) > 0 AND NOT %s
                 GROUP BY job.group_ids ORDER BY 3
                """.formatted(AGENT_IN_ALL.formatted("job.group_ids")),
                org(organizationId).addValue("channel", transport.inboundQueueFor(String.valueOf(organizationId))),
                (rs, i) -> new WaitingJobs(List.of((String[]) rs.getArray(1).getArray()), rs.getLong(2),
                        rs.getObject(3, java.time.OffsetDateTime.class).toInstant().toString()));
    }

    @Transactional
    public Group create(long organizationId, String name, List<Long> agentIds, List<String> credentialXrefs) {
        lock(organizationId);
        String valid = requireName(organizationId, name, null);
        Long id = jdbc.queryForObject("INSERT INTO agent_groups (organization_id, name) VALUES (:org, :name) RETURNING id",
                org(organizationId).addValue("name", valid), Long.class);
        Group created = assign(organizationId, id, valid, agentIds, credentialXrefs);
        audit.created(organizationId, id, valid, agentNames(created), credentialNames(created));
        return created;
    }

    /** Replaces the group's name, agents and credentials. A credential of another group moves to this one. */
    @Transactional
    public Group update(long organizationId, long id, String name, List<Long> agentIds, List<String> credentialXrefs) {
        lock(organizationId);
        Group before = require(organizationId, id);
        String valid = requireName(organizationId, name, id);
        List<String> agentsBefore = agentNames(before);
        jdbc.update("UPDATE agent_groups SET name = :name, updated_at = NOW() WHERE id = :id",
                org(organizationId).addValue("name", valid).addValue("id", id));
        Group after = assign(organizationId, id, valid, agentIds, credentialXrefs);
        if (!after.equals(before)) {
            audit.updated(organizationId, id, before.name(), valid, agentsBefore, agentNames(after),
                    credentialNames(before), credentialNames(after));
        }
        return after;
    }

    /**
     * Deletes a group without credentials: deleting one that has some would open them to every agent. The same goes
     * for the jobs still queued for a credential that was deleted while in the group.
     */
    @Transactional
    public void delete(long organizationId, long id) {
        lock(organizationId);
        Group group = require(organizationId, id);
        if (!group.credentials().isEmpty()) {
            throw new ConflictException("The group " + quoted(group.name()) + " still has credentials. Remove them from "
                    + "the group first: any agent can then use them.");
        }
        if (Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM message_queue q
                                WHERE q.channel = :channel AND q.status <> 'DEAD'
                                  AND (q.expires_at IS NULL OR q.expires_at > NOW())
                                  AND q.credential_ids && ARRAY(SELECT c.id FROM credential_references c
                                                                 WHERE c.agent_group_id = :id))
                """, org(organizationId).addValue("id", id)
                .addValue("channel", transport.inboundQueueFor(String.valueOf(organizationId))), Boolean.class))) {
            throw new ConflictException("Jobs for a deleted credential of the group " + quoted(group.name())
                    + " are still queued. Delete the group when an agent of the group has done them.");
        }
        jdbc.update("DELETE FROM agent_groups WHERE id = :id", org(organizationId).addValue("id", id));
        audit.deleted(organizationId, id, group.name());
    }

    private Group assign(long organizationId, long id, String name, List<Long> agentIds, List<String> credentialXrefs) {
        MapSqlParameterSource params = org(organizationId).addValue("id", id)
                .addValue("agents", distinct(agentIds).toArray(Long[]::new))
                .addValue("credentials", distinct(credentialXrefs).toArray(String[]::new));
        Set<String> blockedBefore = domainsNoAgentCanServe(organizationId).stream().map(Blocked::domain)
                .collect(Collectors.toSet());
        List<Group> losing = jdbc.query("""
                SELECT g.id, g.name FROM agent_groups g
                 WHERE g.organization_id = :org AND g.id <> :id AND EXISTS (
                       SELECT 1 FROM credential_references c WHERE c.agent_group_id = g.id AND %s
                          AND c.credential_xref = ANY(:credentials))
                """.formatted(LIVE), params, (rs, i) -> group(organizationId, rs.getLong("id"), rs.getString("name")));
        jdbc.update("DELETE FROM agent_group_members WHERE agent_group_id = :id AND NOT agent_token_id = ANY(:agents)",
                params);
        jdbc.update("""
                INSERT INTO agent_group_members (agent_group_id, agent_token_id)
                SELECT :id, t.id FROM agent_tokens t WHERE t.organization_id = :org AND t.id = ANY(:agents)
                ON CONFLICT DO NOTHING
                """, params);
        // Deleted credentials keep their group: a job queued for one still names its secret.
        jdbc.update("""
                UPDATE credential_references SET agent_group_id = NULL
                 WHERE organization_id = :org AND agent_group_id = :id AND %s
                   AND NOT credential_xref = ANY(:credentials)
                """.formatted(LIVE), params);
        jdbc.update("""
                UPDATE credential_references SET agent_group_id = :id
                 WHERE organization_id = :org AND %s AND credential_xref = ANY(:credentials)
                """.formatted(LIVE), params);
        Group group = group(organizationId, id, name);
        if (group.agentIds().size() != distinct(agentIds).size()) {
            throw new BadRequestException("An agent in the list does not belong to this organization");
        }
        if (group.credentials().size() != distinct(credentialXrefs).size()) {
            throw new BadRequestException("A credential in the list does not belong to this organization");
        }
        domainsNoAgentCanServe(organizationId).stream().filter(b -> !blockedBefore.contains(b.domain())).findFirst()
                .ifPresent(blocked -> {
                    throw new ConflictException("The certificate for " + blocked.domain() + " uses credentials of the groups "
                            + quoted(blocked.groups()) + ", and no agent is in all of them. " + REMEDY);
                });
        for (Group before : losing) {
            List<String> agents = agentNames(before);
            audit.updated(organizationId, Long.parseLong(before.id()), before.name(), before.name(), agents, agents,
                    credentialNames(before),
                    credentialNames(group(organizationId, Long.parseLong(before.id()), before.name())));
        }
        return group;
    }

    private static final String REMEDY =
            "Put one agent in all of these groups, or keep the certificate's credentials in one group.";

    private record Blocked(String domain, List<String> groups) {
    }

    /** The domains whose certificate uses credentials of two or more groups that share no agent. */
    private List<Blocked> domainsNoAgentCanServe(long organizationId) {
        return jdbc.query("""
                WITH used AS (
                    SELECT u.domain, x.xref, NULL AS handle
                      FROM domain_credential_config cfg
                      JOIN user_domain_certificate u ON u.id = cfg.user_domain_cert_id
                     CROSS JOIN LATERAL (
                           SELECT jsonb_path_query(cfg.dns_config, 'lax $.*') #>> '{}' AS xref
                           UNION SELECT jsonb_path_query(cfg.deployment_targets, 'lax $[*]') #>> '{}') x
                     WHERE u.organization_id = :org AND cfg.is_deleted = false AND u.is_deleted = false
                    UNION ALL
                    SELECT u.domain, NULL, h.handle
                      FROM renewal_schedule s
                      JOIN domain_credential_config cfg ON cfg.id = s.domain_credential_config_id
                      JOIN user_domain_certificate u ON u.id = cfg.user_domain_cert_id
                     CROSS JOIN LATERAL (VALUES (s.ca_credential_handle), (s.acme_account_handle)) h(handle)
                     WHERE u.organization_id = :org AND s.enabled AND s.is_deleted = false AND u.is_deleted = false
                       AND h.handle IS NOT NULL),
                need AS (
                    SELECT used.domain, array_agg(DISTINCT c.agent_group_id) AS group_ids
                      FROM used JOIN credential_references c ON c.organization_id = :org AND %s
                       AND c.agent_group_id IS NOT NULL
                       AND (c.credential_xref = used.xref OR c.secret_handle = used.handle)
                     GROUP BY used.domain HAVING COUNT(DISTINCT c.agent_group_id) > 1)
                SELECT need.domain, ARRAY(SELECT g.name FROM agent_groups g WHERE g.id = ANY(need.group_ids)
                                           ORDER BY lower(g.name))
                  FROM need WHERE NOT %s ORDER BY need.domain
                """.formatted(LIVE, AGENT_IN_ALL.formatted("need.group_ids")), org(organizationId),
                (rs, i) -> new Blocked(rs.getString(1), List.of((String[]) rs.getArray(2).getArray())));
    }

    /**
     * Refuses credentials whose jobs no agent could take: no agent that can still connect is in the group of each
     * of them. Call it where a certificate's credentials are saved, in that transaction.
     *
     * @param userDomainCertId the certificate's domain, whose CA credential then counts too; null to leave it out
     * @param handles          secret handles of further credentials, such as the CA's of a certificate being saved
     */
    public void requireAgent(long organizationId, Long userDomainCertId, Collection<String> credentialXrefs,
                             String... handles) {
        // Shared: saves run side by side, but not beside a change of the groups.
        jdbc.queryForObject("SELECT pg_advisory_xact_lock_shared(" + LOCK_KEY + ")::text", org(organizationId),
                String.class);
        MapSqlParameterSource params = org(organizationId).addValue("udc", userDomainCertId, java.sql.Types.BIGINT)
                .addValue("credentials", distinct(credentialXrefs).toArray(String[]::new))
                .addValue("handles", Stream.of(handles).filter(Objects::nonNull).toArray(String[]::new));
        List<String> groups = jdbc.query("""
                WITH need AS (
                    SELECT ARRAY(SELECT DISTINCT c.agent_group_id FROM credential_references c
                                  WHERE c.organization_id = :org AND %s AND c.agent_group_id IS NOT NULL
                                    AND (c.credential_xref = ANY(:credentials) OR c.secret_handle = ANY(:handles)
                                         OR c.secret_handle IN (
                                         SELECT h.handle FROM renewal_schedule s
                                           JOIN domain_credential_config cfg ON cfg.id = s.domain_credential_config_id
                                          CROSS JOIN LATERAL (VALUES (s.ca_credential_handle),
                                                                     (s.acme_account_handle)) h(handle)
                                          WHERE cfg.user_domain_cert_id = :udc AND s.enabled
                                            AND s.is_deleted = false))) AS group_ids)
                SELECT g.name FROM need JOIN agent_groups g ON g.id = ANY(need.group_ids)
                 WHERE NOT %s ORDER BY lower(g.name)
                """.formatted(LIVE, AGENT_IN_ALL.formatted("need.group_ids")), params, (rs, i) -> rs.getString(1));
        if (groups.size() == 1) {
            throw new ConflictException("No agent is in the group " + quoted(groups) + ", so none could do this. "
                    + "Add an agent to the group first.");
        }
        if (!groups.isEmpty()) {
            throw new ConflictException("These credentials are in the groups " + quoted(groups)
                    + ", and no agent is in all of them. " + REMEDY);
        }
    }

    private static final String LOCK_KEY = "hashtextextended('certping:agent-groups:' || :org, 0)";

    /** One change of an organization's groups at a time, and none while a certificate's credentials are saved. */
    private void lock(long organizationId) {
        jdbc.queryForObject("SELECT pg_advisory_xact_lock(" + LOCK_KEY + ")::text", org(organizationId), String.class);
    }

    private Group require(long organizationId, long id) {
        return jdbc.query("SELECT id, name FROM agent_groups WHERE organization_id = :org AND id = :id",
                        org(organizationId).addValue("id", id),
                        (rs, i) -> group(organizationId, id, rs.getString("name")))
                .stream().findFirst().orElseThrow(() -> new ResourceNotFoundException("Agent group not found"));
    }

    private String requireName(long organizationId, String name, Long self) {
        String trimmed = name == null ? "" : name.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_NAME) {
            throw new BadRequestException("A group needs a name of at most " + MAX_NAME + " characters");
        }
        if (Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM agent_groups WHERE organization_id = :org "
                        + "AND lower(name) = lower(:name) AND id IS DISTINCT FROM :self)",
                org(organizationId).addValue("name", trimmed).addValue("self", self, java.sql.Types.BIGINT),
                Boolean.class))) {
            throw new ConflictException("A group named " + quoted(trimmed) + " exists already");
        }
        return trimmed;
    }

    private List<String> agentNames(Group group) {
        return group.agentIds().isEmpty() ? List.of() : jdbc.queryForList(
                "SELECT name FROM agent_tokens WHERE id = ANY(:ids) ORDER BY lower(name), id", new MapSqlParameterSource(
                        "ids", group.agentIds().stream().map(Long::valueOf).toArray(Long[]::new)), String.class);
    }

    private static List<String> credentialNames(Group group) {
        return group.credentials().stream().map(c -> c.description() == null || c.description().isBlank()
                ? c.credentialXref() : c.description()).toList();
    }

    private static <T> Set<T> distinct(Collection<T> values) {
        return values == null ? Set.of()
                : values.stream().filter(Objects::nonNull).collect(Collectors.toCollection(LinkedHashSet::new));
    }

    private static String quoted(String name) {
        return "\"" + name + "\"";
    }

    private static String quoted(List<String> names) {
        return names.stream().map(AgentGroupService::quoted).collect(Collectors.joining(" and "));
    }

    private static MapSqlParameterSource org(long organizationId) {
        return new MapSqlParameterSource("org", organizationId);
    }
}
