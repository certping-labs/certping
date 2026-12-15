// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.endpoint;

import com.certmanagement.dto.pqc.EndpointTls.AddRequest;
import com.certmanagement.dto.pqc.EndpointTls.CheckResponse;
import com.certmanagement.entity.EndpointTlsTargetEntity;
import com.certmanagement.exception.EndpointTlsException;
import com.certmanagement.exception.ResourceNotFoundException;
import com.certmanagement.messaging.CertAgentPublisher;
import com.certmanagement.messaging.model.EndpointTlsProbeCommand;
import com.certmanagement.messaging.transport.AgentTokenService;
import com.certmanagement.repository.EndpointTlsCheckRepository;
import com.certmanagement.repository.EndpointTlsTargetRepository;
import com.certmanagement.service.FeatureFlagService;
import com.certmanagement.service.OrgTypeResolver;
import com.certmanagement.service.agent.AgentDirectoryService;
import com.certmanagement.service.audit.EndpointTlsAuditRecorder;
import com.certmanagement.service.cbom.PqcReadinessService;
import com.certmanagement.testing.Transactions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class EndpointTlsServiceTest {

    private static final long ORG = 42L;
    private static final Instant NOW = Instant.parse("2026-12-10T10:00:00Z");

    private final EndpointTlsTargetRepository targets = mock(EndpointTlsTargetRepository.class);
    private final EndpointTlsCheckRepository checks = mock(EndpointTlsCheckRepository.class);
    private final EndpointTlsStore store = mock(EndpointTlsStore.class);
    private final EndpointTlsAuditRecorder audit = mock(EndpointTlsAuditRecorder.class);
    private final CertAgentPublisher publisher = mock(CertAgentPublisher.class);
    private final AgentTokenService agentTokens = mock(AgentTokenService.class);
    private final AgentDirectoryService agents = mock(AgentDirectoryService.class);
    private final OrgTypeResolver orgTypes = mock(OrgTypeResolver.class);
    private final ObjectMapper json = JsonMapper.builder().build();
    private EndpointTlsService service;

    @BeforeEach
    void setUp() {
        service = new EndpointTlsService(targets, checks, store,
                new EndpointTlsViews(new PqcReadinessService(null, null, null, null), json), audit, new EndpointTlsProperties(),
                publisher, orgTypes, agentTokens, agents, mock(FeatureFlagService.class), Transactions.inline(), json,
                Clock.fixed(NOW, ZoneOffset.UTC));
        when(orgTypes.resolve(ORG)).thenReturn("B2B");
        when(agentTokens.hasValidToken(ORG)).thenReturn(true);
        when(agents.anyOnline(ORG)).thenReturn(true);
        when(targets.saveAndFlush(any())).thenAnswer(i -> i.getArgument(0));
    }

    private static EndpointTlsTargetEntity target(String host, String source) {
        return EndpointTlsTargetEntity.builder().id((long) host.hashCode()).endpointXref("ept_" + host)
                .organizationId(ORG).host(host).port(443).source(source).build();
    }

    // ── Managed sync ───────────────────────────────────────────────────

    @Test
    void theSyncAddsManagedHosts_skipsWildcards_andRemovesStaleOnes() {
        when(store.managedDomains(ORG)).thenReturn(List.of("kept.example.com", "new.example.com",
                "*.wild.example.com", "NEW.example.com"));
        EndpointTlsTargetEntity kept = target("kept.example.com", "MANAGED");
        EndpointTlsTargetEntity stale = target("gone.example.com", "MANAGED");
        when(targets.findAllByOrganizationIdAndSource(ORG, "MANAGED")).thenReturn(List.of(kept, stale));
        when(store.insertManaged(eq(ORG), anyString(), anyString(), any())).thenReturn(true);

        int changed = service.syncManaged(ORG);

        verify(store).insertManaged(eq(ORG), org.mockito.ArgumentMatchers.matches("^ept_[0-9a-f]{24}$"),
                eq("new.example.com"), any());
        verify(store, times(1)).insertManaged(anyLong(), anyString(), anyString(), any());
        verify(targets).deleteAll(List.of(stale));
        assertThat(changed).isEqualTo(2);
    }

    @Test
    void aManualTargetOnTheSameHostIsLeftAlone() {
        when(store.managedDomains(ORG)).thenReturn(List.of("intranet.example.com"));
        when(targets.findAllByOrganizationIdAndSource(ORG, "MANAGED")).thenReturn(List.of());
        when(store.insertManaged(eq(ORG), anyString(), eq("intranet.example.com"), any())).thenReturn(false);

        assertThat(service.syncManaged(ORG)).isZero();
        verify(targets).deleteAll(List.of());
    }

    // ── Targets ────────────────────────────────────────────────────────

    @Test
    void addingAHostTrimsAndLowerCasesIt_andRecordsIt() {
        var added = service.add(ORG, new AddRequest("  Intranet.Corp. ", 8443), 5);

        assertThat(added.host()).isEqualTo("intranet.corp");
        assertThat(added.port()).isEqualTo(8443);
        assertThat(added.source()).isEqualTo("MANUAL");
        assertThat(added.endpointXref()).matches("^ept_[0-9a-f]{24}$");
        assertThat(added.lastCheck()).isNull();
        verify(audit).targetAdded(any());
    }

    @Test
    void thePortDefaultsTo443() {
        assertThat(service.add(ORG, new AddRequest("10.0.0.5", null), 5).port()).isEqualTo(443);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "*.example.com", "https://example.com", "example.com:443", "bad_host.example",
            "-lead.example.com", "999.1.1.1", "1.2.3", "a..b"})
    void anInvalidHostIsRefused(String host) {
        assertThatThrownBy(() -> service.add(ORG, new AddRequest(host, 443), 5))
                .isInstanceOfSatisfying(EndpointTlsException.class,
                        e -> assertThat(e.getCode()).isEqualTo("INVALID_ENDPOINT"));
        verify(targets, never()).saveAndFlush(any());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1, 65536})
    void aPortOutOfRangeIsRefused(int port) {
        assertThatThrownBy(() -> service.add(ORG, new AddRequest("example.com", port), 5))
                .isInstanceOfSatisfying(EndpointTlsException.class,
                        e -> assertThat(e.getCode()).isEqualTo("INVALID_ENDPOINT"));
    }

    @Test
    void ipv6LiteralsAreAccepted() {
        assertThat(service.add(ORG, new AddRequest("[2001:DB8::1]", null), 5).host()).isEqualTo("2001:db8::1");
    }

    @Test
    void anExistingHostAndPortIsAConflict() {
        when(targets.existsByOrganizationIdAndHostAndPort(ORG, "example.com", 443)).thenReturn(true);

        assertThatThrownBy(() -> service.add(ORG, new AddRequest("example.com", 443), 5))
                .isInstanceOfSatisfying(EndpointTlsException.class,
                        e -> assertThat(e.getCode()).isEqualTo("ENDPOINT_EXISTS"));
    }

    @Test
    void aManagedTargetCannotBeDeleted() {
        when(targets.findByEndpointXrefAndOrganizationId("ept_m", ORG))
                .thenReturn(java.util.Optional.of(target("m.example.com", "MANAGED")));

        assertThatThrownBy(() -> service.delete(ORG, "ept_m"))
                .isInstanceOfSatisfying(EndpointTlsException.class,
                        e -> assertThat(e.getCode()).isEqualTo("ENDPOINT_MANAGED"));
        verify(targets, never()).delete(any());
    }

    @Test
    void anotherOrganizationsTargetIsNotFound() {
        when(targets.findByEndpointXrefAndOrganizationId("ept_other", ORG)).thenReturn(java.util.Optional.empty());

        assertThatThrownBy(() -> service.delete(ORG, "ept_other")).isInstanceOf(ResourceNotFoundException.class);
        assertThatThrownBy(() -> service.detail(ORG, "ept_other")).isInstanceOf(ResourceNotFoundException.class);
    }

    // ── Check now ──────────────────────────────────────────────────────

    private static List<EndpointTlsStore.Claimed> claimed(int count) {
        return IntStream.range(0, count)
                .mapToObj(i -> new EndpointTlsStore.Claimed(i, "ept_" + i, "h" + i + ".example.com", 443)).toList();
    }

    @Test
    void checkingEveryTargetQueuesJobsOfAtMost50() {
        when(store.claimNotPending(eq(ORG), isNull(), any(), any())).thenReturn(claimed(120));

        CheckResponse response = service.checkNow(ORG, List.of());

        ArgumentCaptor<EndpointTlsProbeCommand> sent = ArgumentCaptor.forClass(EndpointTlsProbeCommand.class);
        verify(publisher, times(3)).publishEndpointTlsProbe(sent.capture(), eq(Duration.ofMinutes(30)));
        assertThat(sent.getAllValues()).extracting(c -> c.getProbes().size()).containsExactly(50, 50, 20);
        assertThat(sent.getAllValues()).allSatisfy(c -> {
            assertThat(c.getRequestId()).matches("^etp_[0-9a-f]{24}$");
            assertThat(c.getOrganizationId()).isEqualTo("42");
            assertThat(c.getOrgType()).isEqualTo("B2B");
            assertThat(c.getRequestedAt()).isEqualTo("2026-12-10T10:00:00Z");
        });
        assertThat(response.queued()).isEqualTo(120);
        assertThat(response.requestIds()).hasSize(3);
        verify(audit).checkStarted(ORG, response.requestIds().get(0), 50);
        verify(audit).checkStarted(ORG, response.requestIds().get(1), 50);
        verify(audit).checkStarted(ORG, response.requestIds().get(2), 20);
        verify(store).markRequest(IntStream.range(100, 120).mapToObj(i -> (long) i).toList(),
                response.requestIds().get(2));
    }

    @Test
    void aCheckNamingAnEmptyOrTooManyEndpointsIsRefused() {
        List<String> withNull = new java.util.ArrayList<>(List.of("ept_a"));
        withNull.add(null);

        for (List<String> xrefs : List.of(withNull, List.of(" "),
                IntStream.range(0, 1001).mapToObj(i -> "ept_" + i).toList())) {
            assertThatThrownBy(() -> service.checkNow(ORG, xrefs)).isInstanceOfSatisfying(EndpointTlsException.class,
                    e -> assertThat(e.getCode()).isEqualTo("INVALID_ENDPOINT"));
        }
        verifyNoInteractions(publisher);
    }

    @Test
    void addingBeyondTheManualLimitIsRefused() {
        when(targets.countByOrganizationIdAndSource(ORG, "MANUAL")).thenReturn(1000L);

        assertThatThrownBy(() -> service.add(ORG, new AddRequest("one-more.example.com", 443), 1))
                .isInstanceOfSatisfying(EndpointTlsException.class,
                        e -> assertThat(e.getCode()).isEqualTo("INVALID_ENDPOINT"));
        verify(targets, never()).saveAndFlush(any());
    }

    @Test
    void checkNowSyncsTheManagedTargetsFirst() {
        when(store.managedDomains(ORG)).thenReturn(List.of("new.example.com"));
        when(store.claimNotPending(eq(ORG), isNull(), any(), any())).thenReturn(List.of());

        service.checkNow(ORG, null);

        verify(store).insertManaged(eq(ORG), anyString(), eq("new.example.com"), any());
    }

    @Test
    void withoutAnAgentNothingIsQueued() {
        when(agentTokens.hasValidToken(ORG)).thenReturn(false);

        assertThatThrownBy(() -> service.checkNow(ORG, null))
                .isInstanceOfSatisfying(EndpointTlsException.class, e -> assertThat(e.getCode()).isEqualTo("NO_AGENT"));
        verifyNoInteractions(store, publisher);
    }

    @Test
    void withAValidTokenButNoAgentSeenRecentlyNothingIsQueued() {
        when(agents.anyOnline(ORG)).thenReturn(false);

        assertThatThrownBy(() -> service.checkNow(ORG, List.of("ept_a")))
                .isInstanceOfSatisfying(EndpointTlsException.class, e -> {
                    assertThat(e.getCode()).isEqualTo("AGENT_OFFLINE");
                    assertThat(e.getMessage()).contains("Start the agent or reconnect it");
                });
        verifyNoInteractions(store, publisher);
    }

    @Test
    void aTargetOfAnotherOrganizationIsNotFound() {
        when(targets.findAllByOrganizationIdAndEndpointXrefIn(ORG, List.of("ept_mine", "ept_theirs")))
                .thenReturn(List.of(target("mine.example.com", "MANUAL")));

        assertThatThrownBy(() -> service.checkNow(ORG, List.of("ept_mine", "ept_theirs")))
                .isInstanceOf(ResourceNotFoundException.class);
        verifyNoInteractions(publisher);
    }

    @Test
    void aJobThatCannotBePublishedReleasesItsTargets() {
        when(store.claimNotPending(eq(ORG), isNull(), any(), any())).thenReturn(claimed(60));
        doThrow(new IllegalStateException("queue down")).doNothing()
                .when(publisher).publishEndpointTlsProbe(any(), any());

        CheckResponse response = service.checkNow(ORG, null);

        verify(store).release(IntStream.range(0, 50).mapToObj(i -> (long) i).toList());
        assertThat(response.queued()).isEqualTo(10);
        assertThat(response.requestIds()).hasSize(1);
    }

    @Test
    void nothingToQueueIsNotRecorded() {
        when(store.claimNotPending(eq(ORG), isNull(), any(), any())).thenReturn(List.of());

        CheckResponse response = service.checkNow(ORG, null);

        assertThat(response.queued()).isZero();
        assertThat(response.requestIds()).isEmpty();
        verify(audit, never()).checkStarted(anyLong(), anyString(), anyInt());
    }

    @Test
    void theDailyRecheckSkipsAnOrganizationWithoutAnAgent() {
        when(agentTokens.hasValidToken(ORG)).thenReturn(false);

        assertThat(service.queueDaily(ORG)).isZero();
        verify(store, never()).claimDue(anyLong(), any(), any(), any());
        verify(store, never()).release(anyCollection());
    }

    @Test
    void theDailyRecheckSkipsAnOrganizationWhoseAgentIsNotSeenRecently() {
        when(agents.anyOnline(ORG)).thenReturn(false);

        assertThat(service.queueDaily(ORG)).isZero();
        verify(store, never()).claimDue(anyLong(), any(), any(), any());
        verifyNoInteractions(publisher);
    }
}
