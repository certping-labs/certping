// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.processor;

import com.certping.agent.exception.PermanentAgentException;
import com.certping.agent.listener.AgentMessageSender;
import com.certping.agent.model.message.EndpointTlsProbeMessage;
import com.certping.agent.model.message.EndpointTlsProbeResponse;
import com.certping.agent.model.message.EndpointTlsProbeResult;
import com.certping.agent.tlsprobe.EndpointTlsProber;
import com.certping.agent.transport.InboundContext;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class EndpointTlsProbeProcessorTest {

    private final AgentMessageSender sender = mock(AgentMessageSender.class);
    private final InboundContext context = mock(InboundContext.class);
    private final EndpointTlsProber prober = mock(EndpointTlsProber.class);

    @Test
    void everyResultGoesInOneResponseInTheJobsOrder() {
        AtomicInteger running = new AtomicInteger();
        AtomicInteger mostAtOnce = new AtomicInteger();
        when(prober.budgets()).thenReturn(EndpointTlsProber.Budgets.DEFAULT);
        when(prober.probe(anyString(), anyString(), anyInt())).thenAnswer(invocation -> {
            mostAtOnce.accumulateAndGet(running.incrementAndGet(), Math::max);
            Thread.sleep(50);
            running.decrementAndGet();
            return EndpointTlsProbeResult.builder().endpointXref(invocation.getArgument(0))
                    .host(invocation.getArgument(1)).port(invocation.getArgument(2))
                    .outcome(EndpointTlsProbeResult.Outcome.UNREACHABLE).build();
        });

        new EndpointTlsProbeProcessor(sender, prober).process(job(10), context);

        ArgumentCaptor<EndpointTlsProbeResponse> sent = ArgumentCaptor.forClass(EndpointTlsProbeResponse.class);
        verify(sender).sendEndpointTlsProbeResponse(sent.capture());
        verify(context).complete();
        assertThat(sent.getValue().getOrganizationId()).isEqualTo("42");
        assertThat(sent.getValue().getRequestId()).isEqualTo("etp_1");
        assertThat(sent.getValue().getResults()).extracting(EndpointTlsProbeResult::getEndpointXref)
                .containsExactlyElementsOf(IntStream.range(0, 10).mapToObj(i -> "ept_" + i).toList());
        assertThat(sent.getValue().getResults().getFirst().getPort()).isEqualTo(8443);
        assertThat(mostAtOnce.get()).isBetween(1, EndpointTlsProbeProcessor.PARALLEL);
    }

    @Test
    void aProbeThatOutlivesTheJobIsReportedNotProbed() {
        EndpointTlsProber real = new EndpointTlsProber(Clock.systemUTC());
        when(prober.budgets()).thenReturn(new EndpointTlsProber.Budgets(Duration.ZERO, Duration.ZERO, Duration.ZERO));
        when(prober.probe(anyString(), anyString(), anyInt())).thenAnswer(invocation -> {
            Thread.sleep(10_000);
            return null;
        });
        when(prober.notProbed(anyString(), anyString(), anyInt(), anyString(), anyString())).thenAnswer(invocation ->
                real.notProbed(invocation.getArgument(0), invocation.getArgument(1), invocation.getArgument(2),
                        invocation.getArgument(3), invocation.getArgument(4)));

        new EndpointTlsProbeProcessor(sender, prober).process(job(1), context);

        ArgumentCaptor<EndpointTlsProbeResponse> sent = ArgumentCaptor.forClass(EndpointTlsProbeResponse.class);
        verify(sender).sendEndpointTlsProbeResponse(sent.capture());
        assertThat(sent.getValue().getResults()).singleElement().satisfies(result -> {
            assertThat(result.getOutcome()).isEqualTo(EndpointTlsProbeResult.Outcome.NOT_PROBED);
            assertThat(result.getErrorCode()).isEqualTo("PROBE_TIMEOUT");
        });
    }

    @Test
    void aCertificateOnlyJobAsksForTheNamedServerAndSkipsTheOtherChecks() {
        when(prober.budgets()).thenReturn(EndpointTlsProber.Budgets.DEFAULT);
        when(prober.probeCertificate("ept_0", "host0.corp", 8443, "app.corp", "RSA")).thenReturn(
                EndpointTlsProbeResult.builder().endpointXref("ept_0").host("host0.corp").port(8443)
                        .serverName("app.corp").outcome(EndpointTlsProbeResult.Outcome.UNREACHABLE).build());
        EndpointTlsProbeMessage message = job(1);
        message.setCertificateOnly(true);
        message.setKeyAlgorithm("RSA");
        message.getProbes().getFirst().setServerName("app.corp");

        new EndpointTlsProbeProcessor(sender, prober).process(message, context);

        ArgumentCaptor<EndpointTlsProbeResponse> sent = ArgumentCaptor.forClass(EndpointTlsProbeResponse.class);
        verify(sender).sendEndpointTlsProbeResponse(sent.capture());
        assertThat(sent.getValue().getResults()).singleElement()
                .extracting(EndpointTlsProbeResult::getServerName).isEqualTo("app.corp");
        verify(prober, never()).probe(anyString(), anyString(), anyInt());
    }

    @Test
    void anEmptyJobSendsAnEmptyResponse() {
        EndpointTlsProbeMessage message = job(0);
        message.setProbes(null);

        new EndpointTlsProbeProcessor(sender, prober).process(message, context);

        ArgumentCaptor<EndpointTlsProbeResponse> sent = ArgumentCaptor.forClass(EndpointTlsProbeResponse.class);
        verify(sender).sendEndpointTlsProbeResponse(sent.capture());
        assertThat(sent.getValue().getResults()).isEmpty();
        verify(context).complete();
    }

    @Test
    void moreThanFiftyProbesAreRefused() {
        assertThatThrownBy(() -> new EndpointTlsProbeProcessor(sender, prober).process(job(51), context))
                .isInstanceOf(PermanentAgentException.class);
        verify(sender, never()).sendEndpointTlsProbeResponse(any());
        verify(context, never()).complete();
    }

    private static EndpointTlsProbeMessage job(int probes) {
        EndpointTlsProbeMessage message = new EndpointTlsProbeMessage();
        message.setOrganizationId("42");
        message.setRequestId("etp_1");
        message.setProbes(IntStream.range(0, probes).mapToObj(i -> {
            EndpointTlsProbeMessage.Probe probe = new EndpointTlsProbeMessage.Probe();
            probe.setEndpointXref("ept_" + i);
            probe.setHost("host" + i + ".corp");
            probe.setPort(8443);
            return probe;
        }).toList());
        return message;
    }
}
