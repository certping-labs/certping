// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.processor;

import com.certping.agent.exception.PermanentAgentException;
import com.certping.agent.exception.TransientAgentException;
import com.certping.agent.listener.AgentMessageSender;
import com.certping.agent.model.message.EndpointTlsProbeMessage;
import com.certping.agent.model.message.EndpointTlsProbeResponse;
import com.certping.agent.model.message.EndpointTlsProbeResult;
import com.certping.agent.tlsprobe.EndpointTlsProber;
import com.certping.agent.transport.InboundContext;
import com.certping.agent.util.MdcContextPropagator;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Handles {@code ENDPOINT_TLS_PROBE}: probes every host of the job, at most {@value #PARALLEL} at once, and
 * sends one {@code ENDPOINT_TLS_PROBE_RESPONSE} with every result before completing the message. A probe
 * is never retried within a job; the server's next check is the retry.
 */
@Slf4j
@Component
public class EndpointTlsProbeProcessor {

    static final int MAX_PROBES = 50;
    static final int PARALLEL = 4;
    private static final int DEFAULT_PORT = 443;
    /** Beyond the probes' own budgets, before a probe still running is given up. */
    private static final long GRACE_MILLIS = 5_000;

    private final AgentMessageSender sender;
    private final EndpointTlsProber prober;

    @Autowired
    public EndpointTlsProbeProcessor(AgentMessageSender sender, Clock agentClock) {
        this(sender, new EndpointTlsProber(agentClock));
    }

    EndpointTlsProbeProcessor(AgentMessageSender sender, EndpointTlsProber prober) {
        this.sender = sender;
        this.prober = prober;
    }

    public void process(EndpointTlsProbeMessage message, InboundContext context) {
        List<EndpointTlsProbeMessage.Probe> probes = message.getProbes() == null ? List.of() : message.getProbes();
        if (probes.size() > MAX_PROBES) {
            throw new PermanentAgentException("ENDPOINT_TLS_TOO_MANY_PROBES",
                    "ENDPOINT_TLS_PROBE carries " + probes.size() + " probes; at most " + MAX_PROBES + " are allowed");
        }
        log.info("Processing ENDPOINT_TLS_PROBE: organizationId={}, probes={}", message.getOrganizationId(), probes.size());
        long started = System.nanoTime();

        List<EndpointTlsProbeResult> results = probeAll(probes, message);
        sender.sendEndpointTlsProbeResponse(EndpointTlsProbeResponse.builder()
                .organizationId(message.getOrganizationId())
                .requestId(message.getRequestId())
                .results(results)
                .build());
        context.complete();

        Map<EndpointTlsProbeResult.Outcome, Integer> outcomes = new TreeMap<>();
        results.forEach(result -> outcomes.merge(result.getOutcome(), 1, Integer::sum));
        log.info("ENDPOINT_TLS_PROBE complete: organizationId={}, probes={}, outcomes={}, durationMs={}",
                message.getOrganizationId(), results.size(), outcomes,
                TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
    }

    private List<EndpointTlsProbeResult> probeAll(List<EndpointTlsProbeMessage.Probe> probes, EndpointTlsProbeMessage message) {
        if (probes.isEmpty()) {
            return List.of();
        }
        int threads = Math.min(PARALLEL, probes.size());
        ExecutorService pool = Executors.newFixedThreadPool(threads, Thread.ofPlatform().daemon().name("tls-probe-", 0).factory());
        try {
            List<Future<EndpointTlsProbeResult>> running = new ArrayList<>(probes.size());
            for (EndpointTlsProbeMessage.Probe probe : probes) {
                Callable<EndpointTlsProbeResult> task =
                        () -> message.isCertificateOnly()
                                ? prober.probeCertificate(probe.getEndpointXref(), probe.getHost(), portOf(probe),
                                        probe.getServerName(), message.getKeyAlgorithm())
                                : prober.probe(probe.getEndpointXref(), probe.getHost(), portOf(probe));
                running.add(pool.submit(MdcContextPropagator.wrap(task)));
            }
            int rounds = (probes.size() + threads - 1) / threads;
            long deadline = System.nanoTime()
                    + prober.budgets().host().toNanos() * rounds + TimeUnit.MILLISECONDS.toNanos(GRACE_MILLIS);
            List<EndpointTlsProbeResult> results = new ArrayList<>(probes.size());
            for (int i = 0; i < probes.size(); i++) {
                results.add(await(running.get(i), probes.get(i), deadline));
            }
            return results;
        } finally {
            pool.shutdownNow();
        }
    }

    private EndpointTlsProbeResult await(Future<EndpointTlsProbeResult> running, EndpointTlsProbeMessage.Probe probe, long deadline) {
        try {
            return running.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            running.cancel(true);
            return prober.notProbed(probe.getEndpointXref(), probe.getHost(), portOf(probe),
                    "PROBE_TIMEOUT", "The probe did not finish within the job's time");
        } catch (ExecutionException e) {
            log.warn("Endpoint TLS probe failed unexpectedly: endpointXref={}", probe.getEndpointXref(), e.getCause());
            return prober.notProbed(probe.getEndpointXref(), probe.getHost(), portOf(probe),
                    "PROBE_ERROR", "The probe failed on the agent");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new TransientAgentException("ENDPOINT_TLS_INTERRUPTED", "Endpoint TLS probes were interrupted", e);
        }
    }

    private static int portOf(EndpointTlsProbeMessage.Probe probe) {
        return probe.getPort() == null ? DEFAULT_PORT : probe.getPort();
    }
}
