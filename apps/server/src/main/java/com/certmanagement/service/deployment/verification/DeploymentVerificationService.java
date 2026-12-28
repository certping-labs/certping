// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.deployment.verification;

import com.certmanagement.entity.AlertEntity;
import com.certmanagement.enums.AlertSeverity;
import com.certmanagement.enums.AlertStatus;
import com.certmanagement.enums.AlertTypeEnum;
import com.certmanagement.messaging.CertAgentPublisher;
import com.certmanagement.messaging.NotificationPublisher;
import com.certmanagement.messaging.model.EndpointTlsProbeCommand;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse;
import com.certmanagement.service.AlertService;
import com.certmanagement.service.OrgTypeResolver;
import com.certmanagement.service.deployment.verification.DeploymentVerificationStore.Notice;
import com.certmanagement.service.deployment.verification.DeploymentVerificationStore.Row;
import com.certmanagement.util.MdcIds;
import com.certmanagement.util.UserFacingErrorMessages;
import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Checks that the endpoints of a successful deployment serve its certificate. The state is a row of its own:
 * the deployment stays SUCCESS whatever the check finds. An agent looks at the endpoints through the
 * ENDPOINT_TLS_PROBE job, and the job {@link DeploymentVerificationCron} repeats it until every endpoint serves
 * the certificate or the time is up, so a restart loses nothing. Only the answer to the last job sent counts.
 * A waiting check whose target, setting, certificate or domain is removed is forgotten, and tells nobody.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DeploymentVerificationService {

    /** Marks a probe job as one of these, for the answers {@code CertResponseProcessor} receives. */
    static final String REQUEST_PREFIX = "dvp_";
    static final String NOTICE = "CERT_DEPLOYMENT_NOT_SERVED";

    static final String PENDING = "PENDING";
    static final String VERIFIED = "VERIFIED";
    static final String OTHER_CERTIFICATE = "OTHER_CERTIFICATE";
    static final String UNREACHABLE = "UNREACHABLE";
    static final String NOT_CHECKED = "NOT_CHECKED";
    static final String SUPERSEDED = "SUPERSEDED";

    /** An agent that takes the job later than this does not run it. */
    static final Duration JOB_TTL = Duration.ofMinutes(2);
    /** After this the answer is taken as lost and the check goes on without it. */
    static final Duration ANSWER_WAIT = Duration.ofMinutes(4);
    static final Duration FIRST_RETRY = Duration.ofSeconds(30);
    static final Duration MAX_RETRY = Duration.ofMinutes(5);

    /**
     * An endpoint and what its last check found; {@code state} is null before the first one. {@code address} is the
     * one it was found at, when the host has more than one.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Endpoint(String host, int port, String serverName, String state, String errorCode,
                           String checkedAt, String servedExpiresAt, String address) {

        Endpoint found(String newState, String code, String at, String expiresAt) {
            return new Endpoint(host, port, serverName, newState, code, at, expiresAt, null);
        }

        Endpoint at(String newAddress) {
            return new Endpoint(host, port, serverName, state, errorCode, checkedAt, servedExpiresAt, newAddress);
        }

        boolean isSameAs(Endpoint other) {
            return host.equals(other.host) && port == other.port && Objects.equals(serverName, other.serverName);
        }
    }

    private final DeploymentVerificationStore store;
    private final CertAgentPublisher agentPublisher;
    private final OrgTypeResolver orgTypeResolver;
    private final AlertService alertService;
    private final NotificationPublisher notificationPublisher;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public static boolean owns(String requestId) {
        return requestId != null && requestId.startsWith(REQUEST_PREFIX);
    }

    /** Starts the check of a deployment stored as successful, if its target asks for one. Safe to repeat. */
    @Transactional
    public void start(String deploymentRequestId, Long organizationId) {
        if (deploymentRequestId == null || organizationId == null) {
            return;
        }
        OffsetDateTime now = now();
        store.insert(organizationId, deploymentRequestId, now);
        store.supersede(organizationId, deploymentRequestId, now);
    }

    /** Sends the next probe of a due check, ends one whose last answer never came, or sends the notice it owes. */
    @Transactional
    public void advance(long id) {
        OffsetDateTime now = now();
        Row row = store.lockDue(id, now).orElse(null);
        if (row == null) {
            return;
        }
        List<Endpoint> endpoints = row.wanted();
        if (!PENDING.equals(row.status())) {
            // Not owed when the endpoints that failed were removed since; without a failed one, no agent looked.
            if (endpoints.isEmpty() || worst(endpoints) == null && worst(row.endpoints()) != null) {
                store.end(id, now);
            } else {
                store.claimNotice(id, now).ifPresent(notice ->
                        notifyNotServed(notice, codeWithoutResult(endpoints, notice.errorCode())));
            }
            return;
        }
        if (endpoints.isEmpty()) {
            forget(row, now);
            return;
        }
        if (row.expectedFingerprint() == null) {
            store.finish(id, endpoints, NOT_CHECKED, "VERIFY_FINGERPRINT_UNKNOWN", now);
            return;
        }
        if (lastAttempt(row) || allVerified(endpoints)) {
            settle(row, endpoints, "VERIFY_NOT_RUN");
            return;
        }
        List<EndpointTlsProbeCommand.Probe> probes = new ArrayList<>();
        for (int i = 0; i < endpoints.size(); i++) {
            Endpoint endpoint = endpoints.get(i);
            if (!VERIFIED.equals(endpoint.state())) {
                probes.add(new EndpointTlsProbeCommand.Probe(String.valueOf(i), endpoint.host(), endpoint.port(),
                        endpoint.serverName()));
            }
        }
        String requestId = REQUEST_PREFIX + UUID.randomUUID().toString().replace("-", "").substring(0, 24);
        store.sent(id, endpoints, requestId, now, now.plus(ANSWER_WAIT));
        // The queue is a table: the job is sent if, and only if, this transaction commits.
        agentPublisher.publishEndpointTlsProbe(EndpointTlsProbeCommand.builder()
                .organizationId(String.valueOf(row.organizationId()))
                .orgType(orgTypeResolver.resolve(row.organizationId()))
                .requestId(requestId)
                .correlationId(MdcIds.correlationId())
                .requestedAt(now.toInstant().toString())
                .certificateOnly(true)
                .keyAlgorithm(keyAlgorithm(row.publicKeyAlgorithm()))
                .probes(probes)
                .build(), JOB_TTL);
    }

    /** Ends a check whatever it waits for, without a notice: its organization has deployments switched off. */
    @Transactional
    public void end(long id) {
        store.end(id, now());
    }

    /** The agent's answer to a probe job of this service. */
    @Transactional
    public void probed(JsonNode body, Long organizationId) {
        EndpointTlsProbeResponse response = objectMapper.treeToValue(body, EndpointTlsProbeResponse.class);
        Row row = awaiting(response.getRequestId(), organizationId);
        if (row == null) {
            return;
        }
        Map<String, EndpointTlsProbeResponse.Result> results = response.getResults() == null ? Map.of()
                : response.getResults().stream().filter(r -> r != null && r.getEndpointXref() != null)
                .collect(Collectors.toMap(EndpointTlsProbeResponse.Result::getEndpointXref, r -> r, (a, b) -> a));
        List<Endpoint> endpoints = new ArrayList<>(row.endpoints());
        for (int i = 0; i < endpoints.size(); i++) {
            EndpointTlsProbeResponse.Result result = results.get(String.valueOf(i));
            if (result != null && !VERIFIED.equals(endpoints.get(i).state())) {
                endpoints.set(i, judge(endpoints.get(i), result, row.expectedFingerprint()));
            }
        }
        answered(row.found(endpoints), "VERIFY_NOT_RUN");
    }

    /** The agent could not run the job, for example an agent too old to know it. */
    @Transactional
    public void agentFailed(String requestId, Long organizationId, String agentCode) {
        Row row = awaiting(requestId, organizationId);
        if (row != null) {
            answered(row,
                    "UNKNOWN_MESSAGE_TYPE".equals(agentCode) ? "VERIFY_AGENT_UNSUPPORTED" : "VERIFY_NOT_RUN");
        }
    }

    /** What the deployment history shows, by deployment id; a deployment that was not checked has no entry. */
    public Map<Long, Map<String, Object>> views(Collection<Long> deploymentIds) {
        return store.byDeployment(deploymentIds).stream().collect(Collectors.toMap(Row::deploymentId, this::view));
    }

    private Map<String, Object> view(Row row) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("status", row.status());
        view.put("attempts", row.attempts());
        view.put("lastCheckedAt", row.lastAttemptAt());
        view.put("retryUntil", row.deadlineAt());
        view.put("completedAt", row.completedAt());
        // As for deployments, the code itself is not exposed.
        view.put("userMessage", row.errorCode() == null ? null : UserFacingErrorMessages.forCode(row.errorCode()));
        view.put("endpoints", row.endpoints().stream().map(e -> {
            Map<String, Object> endpoint = new LinkedHashMap<>();
            endpoint.put("host", e.host());
            endpoint.put("port", e.port());
            endpoint.put("serverName", e.serverName());
            endpoint.put("status", e.state() == null ? PENDING : e.state());
            endpoint.put("checkedAt", e.checkedAt());
            endpoint.put("servedExpiresAt", e.servedExpiresAt());
            endpoint.put("userMessage", e.errorCode() == null ? null
                    : (e.address() == null ? "" : "Address " + e.address() + ": ") + UserFacingErrorMessages.forCode(e.errorCode()));
            return endpoint;
        }).toList());
        return view;
    }

    private Row awaiting(String requestId, Long organizationId) {
        Row row = organizationId == null || requestId == null ? null
                : store.lockAwaiting(organizationId, requestId).orElse(null);
        if (row == null) {
            log.info("Ignoring a late or repeated deployment check result: requestId={}", requestId);
        }
        return row;
    }

    /** The probe asked about the row's endpoints by position, so the ones no longer wanted leave only here. */
    private void answered(Row row, String codeWithoutResult) {
        List<Endpoint> wanted = row.wanted();
        if (wanted.isEmpty()) {
            forget(row, now());
        } else {
            settle(row, wanted, codeWithoutResult);
        }
    }

    private void forget(Row row, OffsetDateTime now) {
        store.end(row.id(), now);
        log.info("Deployment check {} ended: its target, setting, certificate or domain was removed", row.id());
    }

    private static boolean allVerified(List<Endpoint> endpoints) {
        return endpoints.stream().allMatch(e -> VERIFIED.equals(e.state()));
    }

    private void settle(Row row, List<Endpoint> endpoints, String codeWithoutResult) {
        OffsetDateTime now = now();
        if (allVerified(endpoints)) {
            store.finish(row.id(), endpoints, VERIFIED, null, now);
            log.info("Deployment check {} verified after {} attempt(s)", row.id(), row.attempts());
        } else if (lastAttempt(row)) {
            conclude(row, endpoints, now, codeWithoutResult);
        } else {
            OffsetDateTime next = now.plus(backoff(row.attempts()));
            store.retry(row.id(), endpoints, codeWithoutResult(endpoints, codeWithoutResult),
                    next.isAfter(row.deadlineAt()) ? row.deadlineAt() : next);
        }
    }

    private void conclude(Row row, List<Endpoint> endpoints, OffsetDateTime now, String codeWithoutResult) {
        if (store.replaced(row.id())) {
            store.finish(row.id(), endpoints, SUPERSEDED, null, now);
            return;
        }
        Endpoint worst = worst(endpoints);
        String status = worst == null ? NOT_CHECKED : worst.state();
        String code = worst != null ? worst.errorCode()
                : row.errorCode() != null ? row.errorCode() : codeWithoutResult;
        store.finish(row.id(), endpoints, status, code, now);
        log.warn("Deployment check {} ended as {} after {} attempt(s): {}", row.id(), status, row.attempts(), code);
    }

    /** The endpoint that decides a check that failed; null when none was looked at. */
    private static Endpoint worst(List<Endpoint> endpoints) {
        for (String state : List.of(OTHER_CERTIFICATE, UNREACHABLE, NOT_CHECKED)) {
            for (Endpoint endpoint : endpoints) {
                if (state.equals(endpoint.state())) {
                    return endpoint;
                }
            }
        }
        return null;
    }

    private static String codeWithoutResult(List<Endpoint> endpoints, String code) {
        Endpoint worst = worst(endpoints);
        return worst == null ? code : worst.errorCode();
    }

    /** The certificate counts as served only when every address the agent looked at serves it. */
    private static Endpoint judge(Endpoint endpoint, EndpointTlsProbeResponse.Result result, String expected) {
        String at = result.getCheckedAt();
        List<EndpointTlsProbeResponse.Address> addresses = Objects.requireNonNullElse(result.getAddresses(), List.of());
        if ("NOT_PROBED".equals(result.getOutcome())) {
            return judge(endpoint, result.getOutcome(), null, null, at, expected);
        }
        // An agent from before these fields asks for the host's default certificate, or looks at one address only.
        if (endpoint.serverName() != null && !endpoint.serverName().equals(result.getServerName())
                || addresses.isEmpty() && "HANDSHAKE_COMPLETED".equals(result.getOutcome())) {
            return endpoint.found(NOT_CHECKED, "VERIFY_AGENT_UNSUPPORTED", at, null);
        }
        if (addresses.isEmpty()) {
            return judge(endpoint, result.getOutcome(), null, null, at, expected);
        }
        List<Endpoint> found = addresses.stream()
                .map(a -> judge(endpoint, a.getOutcome(), a.getSha256Fingerprint(), a.getNotAfter(), at, expected)
                        .at(addresses.size() > 1 ? a.getAddress() : null)).toList();
        Endpoint worst = worst(found);
        if (worst != null) {
            return worst;
        }
        boolean allSeen = result.getAddressesSkipped() == null || result.getAddressesSkipped() == 0;
        return endpoint.found(VERIFIED, allSeen ? null : "VERIFY_ADDRESSES_SKIPPED", at, found.getFirst().servedExpiresAt());
    }

    private static Endpoint judge(Endpoint endpoint, String outcome, String served, String expiresAt, String at,
                                  String expected) {
        return switch (Objects.requireNonNullElse(outcome, "")) {
            case "HANDSHAKE_COMPLETED" -> hex(expected).equals(hex(served))
                    ? endpoint.found(VERIFIED, null, at, expiresAt)
                    : endpoint.found(OTHER_CERTIFICATE, "VERIFY_OTHER_CERTIFICATE", at, expiresAt);
            case "NO_ADDRESS" -> endpoint.found(UNREACHABLE, "VERIFY_NO_ADDRESS", at, null);
            case "UNREACHABLE" -> endpoint.found(UNREACHABLE, "VERIFY_UNREACHABLE", at, null);
            case "HANDSHAKE_FAILED" -> endpoint.found(UNREACHABLE, "VERIFY_TLS_FAILED", at, null);
            case "NOT_ALLOWED" -> endpoint.found(NOT_CHECKED, "VERIFY_ADDRESS_NOT_ALLOWED", at, null);
            default -> endpoint.found(NOT_CHECKED, "VERIFY_NOT_RUN", at, null);
        };
    }

    /** The job's name for the key of the deployed certificate; null for one the agent need not tell apart. */
    private static String keyAlgorithm(String publicKeyAlgorithm) {
        String name = publicKeyAlgorithm == null ? "" : publicKeyAlgorithm.toUpperCase(Locale.ROOT);
        return name.startsWith("RSA") ? "RSA" : name.startsWith("EC") ? "ECDSA" : null;
    }

    private void notifyNotServed(Notice notice, String errorCode) {
        String message = UserFacingErrorMessages.forCode(errorCode);
        // An existing alert type: servers of the previous release still read this table during an upgrade.
        alertService.saveAlert(AlertEntity.builder()
                .organizationId(notice.organizationId())
                .domain(notice.domain())
                .alertType(AlertTypeEnum.DEPLOYMENT_FAILURE)
                .status(AlertStatus.FAILED)
                .severity(AlertSeverity.WARNING)
                .message("The certificate was deployed, but the check after it did not pass. " + message)
                .errorCode(errorCode)
                .correlationId(notice.correlationId())
                .unread(true)
                .build());
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("domain", notice.domain());
        details.put("targetType", notice.targetType());
        details.put("userDomainCertId", notice.userDomainCertId());
        details.put("deploymentId", notice.requestId());
        details.put("errorMessage", message);
        details.put("requestId", notice.requestId() + ":not-served");
        notificationPublisher.publish(NOTICE, String.valueOf(notice.organizationId()), notice.certificateXref(), details);
    }

    /** The attempt made once the time was up is the last one, so a server that was down still looks once. */
    private static boolean lastAttempt(Row row) {
        return row.lastAttemptAt() != null && !row.lastAttemptAt().isBefore(row.deadlineAt());
    }

    static Duration backoff(int attempts) {
        Duration delay = FIRST_RETRY.multipliedBy(1L << Math.clamp(attempts - 1, 0, 10));
        return delay.compareTo(MAX_RETRY) > 0 ? MAX_RETRY : delay;
    }

    private static String hex(String fingerprint) {
        return fingerprint == null ? "" : fingerprint.replaceAll("[^0-9A-Fa-f]", "").toUpperCase(Locale.ROOT);
    }

    private OffsetDateTime now() {
        return OffsetDateTime.now(clock).withOffsetSameInstant(ZoneOffset.UTC);
    }
}
