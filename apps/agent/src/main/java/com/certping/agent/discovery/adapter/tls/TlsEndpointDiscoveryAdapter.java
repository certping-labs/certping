// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.discovery.adapter.tls;

import com.certping.agent.discovery.DiscoveryAdapter;
import com.certping.agent.discovery.DiscoveryAdapterFor;
import com.certping.agent.discovery.DiscoveryResult;
import com.certping.agent.discovery.adapter.tls.TlsEndpointScope.Endpoint;
import com.certping.agent.exception.PermanentAgentException;
import com.certping.agent.exception.RetryableAgentException;
import com.certping.agent.exception.TransientAgentException;
import com.certping.agent.model.enums.TargetType;
import com.certping.agent.model.message.CertDiscoveryMessage;
import com.certping.agent.model.message.DiscoveredCertEntry;
import com.certping.agent.model.message.DiscoveryFailedScope;
import com.certping.agent.model.message.DiscoveryFailedScope.ScopeType;
import com.certping.agent.model.message.TlsEndpointData.Protocol;
import com.certping.agent.tlsprobe.EndpointTlsProber;
import com.certping.agent.tlsprobe.StartTls;
import com.certping.agent.tlsprobe.TlsEndpointScan;
import com.certping.agent.util.MdcContextPropagator;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * Discovers the certificates that TLS endpoints serve by connecting to each one once. The scan is active, so
 * the scope must carry the operator's approval, and it is held to {@value TlsEndpointScope#MAX_ENDPOINTS}
 * endpoints, {@value #PARALLEL} connections at once and one new connection every {@value #START_INTERVAL_MILLIS} ms.
 * These limits hold for the whole agent, because it runs one scan at a time. Another scan goes back to the queue
 * and is tried again, so scans never take more than one of the agent's job slots.
 *
 * <p>A host or address the scope names must answer: when it does not, it is a failed scope and the server
 * keeps what it knew. An address inside a range need not serve TLS, so one that does not is only left out.
 * An error of the agent itself says nothing about the address, so it is a failed scope in both cases.
 */
@Slf4j
@Component
@DiscoveryAdapterFor(TargetType.TLS_ENDPOINTS)
public class TlsEndpointDiscoveryAdapter implements DiscoveryAdapter {

    static final int PARALLEL = 16;
    static final int START_INTERVAL_MILLIS = 50;
    /** Every response repeats the failed scopes, so past this many one scope stands for all of them. */
    static final int MAX_FAILED_SCOPES = 100;
    private static final EndpointTlsProber.Budgets BUDGETS =
            new EndpointTlsProber.Budgets(Duration.ofSeconds(5), Duration.ofSeconds(2), Duration.ofSeconds(8));

    /** Its retry count in {@code agent.retry.max-retries-by-reason} ends the wait before the server gives the scan up. */
    public static final String BUSY = "DISCOVERY_TLS_BUSY";
    private static final Duration BUSY_RETRY = Duration.ofSeconds(30);
    /**
     * How old a command may be when its scan starts. A postponed copy outlives the hour the server gave the command,
     * and by then the targets may have been removed. Waiting takes at most 55 minutes, which leaves 5 for clocks
     * that differ; the server gives the scan up after 75.
     */
    private static final Duration MAX_AGE = Duration.ofHours(1);
    /** Failures to scan at all: the scan threw, or no connection could be opened, as when out of file handles. */
    private static final Set<String> AGENT_ERRORS = Set.of("SCAN_ERROR", "CONNECT_FAILED");

    /** One connection to one endpoint; {@code startTls} is null when the port starts with TLS. */
    @FunctionalInterface
    interface Scanner {
        TlsEndpointScan scan(String host, int port, StartTls startTls);
    }

    private final ObjectMapper objectMapper;
    private final Clock clock;
    private final Scanner scanner;
    private final Duration startInterval;
    private final Semaphore running = new Semaphore(1);

    @Autowired
    public TlsEndpointDiscoveryAdapter(ObjectMapper objectMapper, Clock agentClock) {
        this(objectMapper, agentClock, new EndpointTlsProber(agentClock, BUDGETS)::scan, Duration.ofMillis(START_INTERVAL_MILLIS));
    }

    TlsEndpointDiscoveryAdapter(ObjectMapper objectMapper, Clock clock, Scanner scanner, Duration startInterval) {
        this.objectMapper = objectMapper;
        this.clock = clock;
        this.scanner = scanner;
        this.startInterval = startInterval;
    }

    @Override
    public List<DiscoveredCertEntry> discover(CertDiscoveryMessage message) {
        return discoverWithFailedScopes(message).certificates();
    }

    @Override
    public DiscoveryResult discoverWithFailedScopes(CertDiscoveryMessage message) {
        List<Endpoint> endpoints = parse(message.getCredentialScopeJson()).endpoints();
        requireRecent(message.getRequestedAt());
        if (!running.tryAcquire()) {
            throw new RetryableAgentException(BUSY, "Another TLS endpoint scan is running on this agent", BUSY_RETRY);
        }
        try {
            return scanAll(message, endpoints);
        } finally {
            running.release();
        }
    }

    /** A missing or unreadable time is refused, and so is one far ahead: neither shows how old the command is. */
    private void requireRecent(String requestedAt) {
        Duration age;
        try {
            age = Duration.between(OffsetDateTime.parse(requestedAt == null ? "" : requestedAt).toInstant(), clock.instant());
        } catch (DateTimeParseException e) {
            throw new PermanentAgentException("DISCOVERY_TLS_EXPIRED", "The scan command does not say when it was requested");
        }
        if (age.abs().compareTo(MAX_AGE) > 0) {
            throw new PermanentAgentException("DISCOVERY_TLS_EXPIRED", "The scan was requested " + age.toMinutes()
                    + " minutes ago by this agent's clock; the limit is " + MAX_AGE.toMinutes());
        }
    }

    private DiscoveryResult scanAll(CertDiscoveryMessage message, List<Endpoint> endpoints) {
        log.info("Starting TLS endpoint discovery: organizationId={}, endpoints={}", message.getOrganizationId(), endpoints.size());
        List<DiscoveredCertEntry> certificates = new ArrayList<>();
        List<DiscoveryFailedScope> failed = new ArrayList<>();
        Pacer pacer = new Pacer(startInterval);
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(PARALLEL, endpoints.size()),
                Thread.ofPlatform().daemon().name("tls-discovery-", 0).factory());
        try {
            List<Future<Found>> scans = new ArrayList<>(endpoints.size());
            for (Endpoint endpoint : endpoints) {
                Callable<Found> task = () -> {
                    pacer.await();
                    return scan(endpoint);
                };
                scans.add(pool.submit(MdcContextPropagator.wrap(task)));
            }
            for (int i = 0; i < endpoints.size(); i++) {
                Found found = result(scans.get(i), endpoints.get(i));
                if (found.certificate() != null) {
                    certificates.add(found.certificate());
                } else if (endpoints.get(i).named() || AGENT_ERRORS.contains(found.failure().getErrorCode())) {
                    failed.add(found.failure());
                }
            }
        } finally {
            pool.shutdownNow();
        }
        return new DiscoveryResult(certificates, failed.size() <= MAX_FAILED_SCOPES ? failed
                : List.of(DiscoveryFailedScope.of(ScopeType.TLS_ENDPOINT, null, "TOO_MANY_FAILURES",
                        failed.size() + " endpoints could not be read")));
    }

    private TlsEndpointScope parse(String json) {
        if (json == null || json.isBlank()) {
            throw TlsEndpointScope.invalid("it is missing");
        }
        TlsEndpointScope scope;
        try {
            scope = objectMapper.readValue(json, TlsEndpointScope.class);
        } catch (JacksonException e) {
            throw TlsEndpointScope.invalid("it is not valid JSON of the expected form");
        }
        if (scope == null) {
            throw TlsEndpointScope.invalid("it is missing");
        }
        return scope;
    }

    /** Either the certificate the endpoint served or why there is none. */
    private record Found(DiscoveredCertEntry certificate, DiscoveryFailedScope failure) {
    }

    private Found scan(Endpoint endpoint) {
        TlsEndpointScan scan = scanner.scan(endpoint.host(), endpoint.port(), startTls(endpoint.protocol()));
        return scan.leaf() == null
                ? new Found(null, failure(endpoint, scan.result().getErrorCode(), scan.result().getErrorMessage()))
                : new Found(ServedCertificateMapper.map(endpoint, scan, clock.instant()), null);
    }

    private static Found result(Future<Found> scan, Endpoint endpoint) {
        try {
            return scan.get();
        } catch (ExecutionException e) {
            log.warn("TLS endpoint scan failed unexpectedly: port={}, exceptionType={}", endpoint.port(),
                    e.getCause().getClass().getSimpleName());
            return new Found(null, failure(endpoint, "SCAN_ERROR", "The scan of this endpoint failed on the agent"));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new TransientAgentException("DISCOVERY_TLS_INTERRUPTED", "TLS endpoint discovery was interrupted", e);
        }
    }

    private static DiscoveryFailedScope failure(Endpoint endpoint, String code, String message) {
        return DiscoveryFailedScope.of(ScopeType.TLS_ENDPOINT, ServedCertificateMapper.authority(endpoint), code, message);
    }

    private static StartTls startTls(Protocol protocol) {
        return switch (protocol) {
            case TLS -> null;
            case SMTP_STARTTLS -> StartTls.SMTP;
            case IMAP_STARTTLS -> StartTls.IMAP;
        };
    }

    /** Hands out start times at least {@code interval} apart. */
    private static final class Pacer {
        private final long interval;
        private long next = System.nanoTime();

        Pacer(Duration interval) {
            this.interval = interval.toNanos();
        }

        void await() throws InterruptedException {
            long start;
            synchronized (this) {
                start = Math.max(next, System.nanoTime());
                next = start + interval;
            }
            TimeUnit.NANOSECONDS.sleep(start - System.nanoTime());
        }
    }
}
