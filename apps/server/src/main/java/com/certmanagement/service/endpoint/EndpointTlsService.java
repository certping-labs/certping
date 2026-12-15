// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.endpoint;

import com.certmanagement.constants.FeatureFlags;
import com.certmanagement.dto.pqc.EndpointTls.AddRequest;
import com.certmanagement.dto.pqc.EndpointTls.CheckResponse;
import com.certmanagement.dto.pqc.EndpointTls.Detail;
import com.certmanagement.dto.pqc.EndpointTls.Endpoint;
import com.certmanagement.dto.pqc.EndpointTls.EndpointList;
import com.certmanagement.entity.EndpointTlsCheckEntity;
import com.certmanagement.entity.EndpointTlsTargetEntity;
import com.certmanagement.exception.EndpointTlsException;
import com.certmanagement.exception.ResourceNotFoundException;
import com.certmanagement.exception.ServiceUnavailableException;
import com.certmanagement.messaging.CertAgentPublisher;
import com.certmanagement.messaging.model.EndpointTlsProbeCommand;
import com.certmanagement.messaging.model.EndpointTlsProbeCommand.Probe;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Result;
import com.certmanagement.messaging.transport.AgentTokenService;
import com.certmanagement.repository.EndpointTlsCheckRepository;
import com.certmanagement.repository.EndpointTlsTargetRepository;
import com.certmanagement.service.FeatureFlagService;
import com.certmanagement.service.OrgTypeResolver;
import com.certmanagement.service.agent.AgentDirectoryService;
import com.certmanagement.service.audit.EndpointTlsAuditRecorder;
import com.certmanagement.service.pqc.PqcScore;
import com.certmanagement.util.MdcIds;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Endpoint TLS readiness: the organization's targets, probe jobs for its agent, and the results it reports.
 *
 * <p>Probes are claimed in one short transaction (which also marks them pending) and published after it commits,
 * at most {@link EndpointTlsProbeCommand#MAX_PROBES} per job; a job that cannot be published releases its claim.
 * Each result is scored once when it arrives, and only the newest {@link #HISTORY} checks of a target are kept.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class EndpointTlsService {

    public static final int HISTORY = 30;
    /** The daily recheck skips a target queued this recently, by Check now or by another replica's run. */
    static final Duration DAILY_SKIP_RECENT = Duration.ofHours(12);
    static final int MAX_MANUAL = 1000;
    static final int MAX_CHECK_XREFS = 1000;
    static final Duration CLOCK_SKEW = Duration.ofMinutes(5);
    /** The agent ran out of time before probing the host: no check is stored and the target stops pending. */
    static final String NOT_PROBED = "NOT_PROBED";
    static final Set<String> OUTCOMES = Set.of(EndpointTlsViews.COMPLETED, "NO_ADDRESS", "NOT_ALLOWED",
            "UNREACHABLE", "HANDSHAKE_FAILED");

    private static final SecureRandom RANDOM = new SecureRandom();

    private final EndpointTlsTargetRepository targets;
    private final EndpointTlsCheckRepository checks;
    private final EndpointTlsStore store;
    private final EndpointTlsViews views;
    private final EndpointTlsAuditRecorder audit;
    private final EndpointTlsProperties properties;
    private final CertAgentPublisher publisher;
    private final OrgTypeResolver orgTypeResolver;
    private final AgentTokenService agentTokens;
    private final AgentDirectoryService agents;
    private final FeatureFlagService featureFlags;
    private final TransactionTemplate transactionTemplate;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    /** A job to publish once the claim has committed. */
    record Job(EndpointTlsProbeCommand command, List<Long> targetIds) {
    }

    // ── Reads ──────────────────────────────────────────────────────────

    @Transactional(readOnly = true)
    public EndpointList list(Long organizationId) {
        OffsetDateTime now = now();
        Map<Long, EndpointTlsCheckEntity> latest = checks.findLatestPerTarget(organizationId).stream()
                .collect(Collectors.toMap(EndpointTlsCheckEntity::getTargetId, Function.identity()));
        List<Endpoint> endpoints = targets.findAllByOrganizationIdOrderByHostAscPortAsc(organizationId).stream()
                .map(t -> views.endpoint(t, latest.get(t.getId()), now))
                .toList();
        return new EndpointList(endpoints, EndpointTlsViews.summary(endpoints));
    }

    @Transactional(readOnly = true)
    public Detail detail(Long organizationId, String endpointXref) {
        EndpointTlsTargetEntity target = find(organizationId, endpointXref);
        return views.detail(target, checks.findAllByTargetIdOrderByCheckedAtDescIdDesc(target.getId()), now());
    }

    // ── Targets ────────────────────────────────────────────────────────

    @Transactional
    public Endpoint add(Long organizationId, AddRequest request, Integer userId) {
        if (request == null) {
            throw EndpointTlsException.invalid("Enter a host and a port.");
        }
        String host = EndpointHosts.normalize(request.host());
        int port = EndpointHosts.port(request.port());
        if (targets.countByOrganizationIdAndSource(organizationId, EndpointTlsTargetEntity.SOURCE_MANUAL) >= MAX_MANUAL) {
            throw EndpointTlsException.invalid("This organization has " + MAX_MANUAL
                    + " endpoints added by hand, the most allowed. Remove one to add another.");
        }
        if (targets.existsByOrganizationIdAndHostAndPort(organizationId, host, port)) {
            throw EndpointTlsException.exists();
        }
        EndpointTlsTargetEntity target;
        try {
            target = targets.saveAndFlush(EndpointTlsTargetEntity.builder()
                    .endpointXref(newXref("ept_"))
                    .organizationId(organizationId)
                    .host(host)
                    .port(port)
                    .source(EndpointTlsTargetEntity.SOURCE_MANUAL)
                    .createdAt(now())
                    .createdBy(userId)
                    .build());
        } catch (DataIntegrityViolationException e) {
            // Added by a concurrent request (or the managed sync) since the check above.
            throw EndpointTlsException.exists();
        }
        audit.targetAdded(target);
        return views.endpoint(target, null, now());
    }

    @Transactional
    public void delete(Long organizationId, String endpointXref) {
        EndpointTlsTargetEntity target = find(organizationId, endpointXref);
        if (EndpointTlsTargetEntity.SOURCE_MANAGED.equals(target.getSource())) {
            throw EndpointTlsException.managed();
        }
        targets.delete(target);
        audit.targetDeleted(target);
    }

    /**
     * Brings the organization's MANAGED targets in line with its current managed certificates: one per host on
     * port 443, wildcards skipped; a MANAGED target whose host is no longer managed is removed.
     *
     * @return how many targets were added and removed
     */
    @Transactional
    public int syncManaged(Long organizationId) {
        Set<String> hosts = store.managedDomains(organizationId).stream()
                .map(EndpointHosts::managed)
                .flatMap(java.util.Optional::stream)
                .collect(Collectors.toCollection(LinkedHashSet::new));
        List<EndpointTlsTargetEntity> managed = targets.findAllByOrganizationIdAndSource(
                organizationId, EndpointTlsTargetEntity.SOURCE_MANAGED);
        List<EndpointTlsTargetEntity> stale = managed.stream()
                .filter(t -> t.getPort() != EndpointHosts.DEFAULT_PORT || !hosts.contains(t.getHost()))
                .toList();
        targets.deleteAll(stale);
        Set<String> present = managed.stream().map(EndpointTlsTargetEntity::getHost).collect(Collectors.toSet());
        OffsetDateTime now = now();
        int added = 0;
        for (String host : hosts) {
            if (!present.contains(host) && store.insertManaged(organizationId, newXref("ept_"), host, now)) {
                added++;
            }
        }
        if (added > 0 || !stale.isEmpty()) {
            log.info("Synced managed endpoint TLS targets: organizationId={}, added={}, removed={}",
                    organizationId, added, stale.size());
        }
        return added + stale.size();
    }

    // ── Probes ─────────────────────────────────────────────────────────

    /**
     * Queues the given targets, or every target when {@code endpointXrefs} is empty, except those already
     * pending. 404 when one is not the organization's; 409 {@code NO_AGENT} when no agent could take the job,
     * {@code AGENT_OFFLINE} when none has been seen recently and the targets would only sit pending.
     */
    public CheckResponse checkNow(Long organizationId, List<String> endpointXrefs) {
        if (endpointXrefs != null && (endpointXrefs.size() > MAX_CHECK_XREFS
                || endpointXrefs.stream().anyMatch(x -> x == null || x.isBlank()))) {
            throw EndpointTlsException.invalid("Name at most " + MAX_CHECK_XREFS + " endpoints, none of them empty.");
        }
        if (!agentTokens.hasValidToken(organizationId)) {
            throw EndpointTlsException.noAgent();
        }
        if (!agents.anyOnline(organizationId)) {
            throw EndpointTlsException.agentOffline();
        }
        transactionTemplate.executeWithoutResult(status -> syncManaged(organizationId));
        List<String> wanted = endpointXrefs == null || endpointXrefs.isEmpty() ? null
                : List.copyOf(new LinkedHashSet<>(endpointXrefs));
        if (wanted != null && targets.findAllByOrganizationIdAndEndpointXrefIn(organizationId, wanted).size()
                != wanted.size()) {
            throw new ResourceNotFoundException("Endpoint not found");
        }
        List<Job> jobs = transactionTemplate.execute(status -> {
            OffsetDateTime now = now();
            return jobs(organizationId, store.claimNotPending(organizationId, wanted, now,
                    now.plus(properties.getProbeTtl())));
        });
        List<Job> published = publish(jobs);
        if (published.isEmpty() && !jobs.isEmpty()) {
            throw new ServiceUnavailableException("The check could not be started. Please try again.");
        }
        if (!published.isEmpty()) {
            transactionTemplate.executeWithoutResult(status -> published.forEach(job ->
                    audit.checkStarted(organizationId, job.command().getRequestId(), job.targetIds().size())));
        }
        return new CheckResponse(published.stream().map(j -> j.command().getRequestId()).toList(),
                published.stream().mapToInt(j -> j.targetIds().size()).sum());
    }

    /** The daily recheck of one organization: every target not queued in the last {@link #DAILY_SKIP_RECENT}. */
    public int queueDaily(Long organizationId) {
        if (!agentTokens.hasValidToken(organizationId)) {
            log.debug("Daily endpoint TLS recheck skipped: no agent for organizationId={}", organizationId);
            return 0;
        }
        if (!agents.anyOnline(organizationId)) {
            log.info("Daily endpoint TLS recheck skipped: no agent seen recently for organizationId={}",
                    organizationId);
            return 0;
        }
        List<Job> jobs = transactionTemplate.execute(status -> {
            OffsetDateTime now = now();
            return jobs(organizationId, store.claimDue(organizationId, now.minus(DAILY_SKIP_RECENT), now,
                    now.plus(properties.getProbeTtl())));
        });
        return publish(jobs).stream().mapToInt(j -> j.targetIds().size()).sum();
    }

    private List<Job> jobs(Long organizationId, List<EndpointTlsStore.Claimed> claimed) {
        if (claimed.isEmpty()) {
            return List.of();
        }
        String orgType = orgTypeResolver.resolve(organizationId);
        String requestedAt = now().toInstant().toString();
        List<Job> jobs = new ArrayList<>();
        for (int from = 0; from < claimed.size(); from += EndpointTlsProbeCommand.MAX_PROBES) {
            List<EndpointTlsStore.Claimed> batch =
                    claimed.subList(from, Math.min(claimed.size(), from + EndpointTlsProbeCommand.MAX_PROBES));
            jobs.add(new Job(EndpointTlsProbeCommand.builder()
                    .organizationId(organizationId.toString())
                    .orgType(orgType)
                    .requestId(newXref("etp_"))
                    .correlationId(MdcIds.correlationId())
                    .requestedAt(requestedAt)
                    .probes(batch.stream().map(c -> new Probe(c.endpointXref(), c.host(), c.port())).toList())
                    .build(), batch.stream().map(EndpointTlsStore.Claimed::id).toList()));
            store.markRequest(jobs.getLast().targetIds(), jobs.getLast().command().getRequestId());
        }
        return jobs;
    }

    /** Publishes outside any transaction; returns the jobs that were sent. */
    private List<Job> publish(List<Job> jobs) {
        List<Job> sent = new ArrayList<>();
        for (Job job : jobs) {
            try {
                publisher.publishEndpointTlsProbe(job.command(), properties.getProbeTtl());
                sent.add(job);
            } catch (RuntimeException e) {
                log.warn("Failed to publish ENDPOINT_TLS_PROBE: organizationId={}, requestId={}, error={}",
                        job.command().getOrganizationId(), job.command().getRequestId(), e.getMessage());
                store.release(job.targetIds());
            }
        }
        return sent;
    }

    // ── Results ────────────────────────────────────────────────────────

    /** The agent could not run the job, for example an agent too old to know it: its targets stop waiting. */
    @Transactional
    public void agentFailed(Long organizationId, String requestId, String errorCode) {
        if (organizationId == null || requestId == null || requestId.isBlank()) {
            log.warn("Endpoint TLS agent error without an organization or request id: code={}", errorCode);
            return;
        }
        int settled = store.fail(organizationId, requestId, errorCode);
        log.info("Endpoint TLS request {} failed on the agent ({}): {} targets no longer pending",
                requestId, errorCode, settled);
    }

    /**
     * Stores an ENDPOINT_TLS_PROBE_RESPONSE. Each result must name a target of the authenticated organization;
     * a result already stored for its request (a redelivery) and one with an unknown outcome are skipped.
     *
     * @param verifiedOrganizationId the organization that sent it; the body's claim is used only when null
     */
    @Transactional
    public void persistProbeResults(JsonNode body, Long verifiedOrganizationId) {
        EndpointTlsProbeResponse response = objectMapper.treeToValue(body, EndpointTlsProbeResponse.class);
        Long organizationId = verifiedOrganizationId != null ? verifiedOrganizationId
                : parseLong(response.getOrganizationId());
        String requestId = response.getRequestId();
        if (organizationId == null || requestId == null || requestId.isBlank() || requestId.length() > 40) {
            log.warn("ENDPOINT_TLS_PROBE_RESPONSE without a usable organizationId or requestId: dropped");
            return;
        }
        if (!featureFlags.isEnabled(FeatureFlags.PQC_READINESS, organizationId)) {
            log.info("ENDPOINT_TLS_PROBE_RESPONSE dropped: PQC readiness is off for organizationId={}", organizationId);
            return;
        }
        JsonNode raw = body.path("results");
        List<Result> results = response.getResults() == null ? List.of() : response.getResults();
        int stored = 0;
        for (int i = 0; i < results.size(); i++) {
            if (store(organizationId, requestId, results.get(i), raw.get(i))) {
                stored++;
            }
        }
        log.info("ENDPOINT_TLS_PROBE_RESPONSE stored: organizationId={}, requestId={}, results={}, stored={}",
                organizationId, requestId, results.size(), stored);
    }

    private boolean store(Long organizationId, String requestId, Result result, JsonNode raw) {
        if (result == null || raw == null || result.getEndpointXref() == null) {
            return false;
        }
        EndpointTlsTargetEntity target = targets
                .findByEndpointXrefAndOrganizationId(result.getEndpointXref(), organizationId).orElse(null);
        if (target == null) {
            log.warn("ENDPOINT_TLS_PROBE_RESPONSE names endpointXref={} that organizationId={} does not have "
                    + "(deleted, or another organization's): skipped", result.getEndpointXref(), organizationId);
            return false;
        }
        if (NOT_PROBED.equals(result.getOutcome())) {
            store.settle(target.getId(), requestId);
            return false;
        }
        if (!OUTCOMES.contains(result.getOutcome())) {
            log.warn("ENDPOINT_TLS_PROBE_RESPONSE outcome={} unknown for endpointXref={}: skipped",
                    result.getOutcome(), result.getEndpointXref());
            return false;
        }
        if (checks.existsByTargetIdAndRequestId(target.getId(), requestId)) {
            return false;
        }
        checks.save(toCheck(target, organizationId, requestId, result, raw));
        store.trimHistory(target.getId(), HISTORY);
        store.settle(target.getId(), requestId);
        return true;
    }

    EndpointTlsCheckEntity toCheck(EndpointTlsTargetEntity target, Long organizationId, String requestId,
                                   Result result, JsonNode raw) {
        OffsetDateTime checkedAt = checkedAt(result.getCheckedAt());
        EndpointTlsCheckEntity.EndpointTlsCheckEntityBuilder check = EndpointTlsCheckEntity.builder()
                .targetId(target.getId())
                .organizationId(organizationId)
                .requestId(requestId)
                .checkedAt(checkedAt)
                .outcome(result.getOutcome())
                .resultJson(raw)
                .createdAt(now());
        if (EndpointTlsViews.COMPLETED.equals(result.getOutcome())) {
            PqcScore.Scored scored = PqcScore.score(result, checkedAt.toInstant());
            check.tlsVersion(truncate(result.getTlsVersion(), 20))
                    .postQuantumKeyExchange(postQuantumKeyExchange(result))
                    .score(scored.score())
                    .grade(scored.grade().label())
                    .gradeCap(scored.gradeCap() == null ? null : scored.gradeCap().name())
                    .method(PqcScore.METHOD)
                    .checksJson(objectMapper.valueToTree(scored.checks()));
        }
        return check.build();
    }

    /**
     * Whether the server accepted X25519MLKEM768, the hybrid browsers use: null when not tested. The other
     * hybrids do not count here, since harvest-now-decrypt-later exposure is rated from this column.
     */
    static Boolean postQuantumKeyExchange(Result result) {
        if (PqcScore.ACCEPTED.equals(result.getPqKeyExchange())) {
            return true;
        }
        return PqcScore.REFUSED.equals(result.getPqKeyExchange()) ? Boolean.FALSE : null;
    }

    /** The agent's time, unless it is missing, unreadable or ahead of the arrival by more than {@link #CLOCK_SKEW}. */
    private OffsetDateTime checkedAt(String value) {
        OffsetDateTime now = now();
        if (value != null) {
            try {
                OffsetDateTime reported = OffsetDateTime.parse(value).withOffsetSameInstant(ZoneOffset.UTC);
                return reported.isAfter(now.plus(CLOCK_SKEW)) ? now : reported;
            } catch (DateTimeParseException ignored) {
                // The arrival time stands in.
            }
        }
        return now;
    }

    private EndpointTlsTargetEntity find(Long organizationId, String endpointXref) {
        return targets.findByEndpointXrefAndOrganizationId(endpointXref, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Endpoint not found"));
    }

    private OffsetDateTime now() {
        return OffsetDateTime.now(clock).withOffsetSameInstant(ZoneOffset.UTC);
    }

    static String newXref(String prefix) {
        byte[] bytes = new byte[12];
        RANDOM.nextBytes(bytes);
        return prefix + HexFormat.of().formatHex(bytes);
    }

    private static String truncate(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }

    private static Long parseLong(String value) {
        try {
            return value == null ? null : Long.valueOf(value.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
