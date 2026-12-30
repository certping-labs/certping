// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.messaging;

import com.certmanagement.controller.AgentGatewayController;
import com.certmanagement.controller.AgentGatewayController.GatewayMessage;
import com.certmanagement.controller.AgentGatewayController.SendRequest;
import com.certmanagement.controller.AgentGatewayController.SettleRequest;
import com.certmanagement.exception.ConflictException;
import com.certmanagement.exception.ResourceNotFoundException;
import com.certmanagement.exception.BadRequestException;
import com.certmanagement.audit.AuditRecorder;
import com.certmanagement.messaging.transport.AgentTokenService;
import com.certmanagement.messaging.transport.PostgresMessageQueue;
import com.certmanagement.messaging.transport.PostgresMessageQueue.ReceivedMessage;
import com.certmanagement.messaging.transport.TransportMessage;
import com.certmanagement.messaging.transport.TransportProperties;
import com.certmanagement.service.agent.AgentGroupService;
import com.certmanagement.service.agent.AgentGroupService.Group;
import com.certmanagement.service.audit.AgentGroupAuditRecorder;
import com.certmanagement.entity.CredentialReferenceEntity;
import com.certmanagement.repository.CertDeploymentConfigRepository;
import com.certmanagement.repository.CredentialReferenceRepository;
import com.certmanagement.repository.DomainCredentialConfigRepository;
import com.certmanagement.repository.OrganizationRepository;
import com.certmanagement.repository.RenewalScheduleRepository;
import com.certmanagement.service.audit.CredentialAuditRecorder;
import com.certmanagement.service.cert.AgentSecretWriter;
import com.certmanagement.service.cert.CredJsonDispatcher;
import com.certmanagement.service.cert.CredentialReferenceService;
import com.certmanagement.service.cert.KubernetesDeploymentConfigValidator;
import com.certmanagement.service.deployment.config.DeploymentScopeValidatorRegistry;
import com.certmanagement.service.lifecycle.FeatureLifecycleLock;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Agent groups against a real database: which agent is handed a job, what an agent may do to a job and answer, and
 * which groups can be saved.
 */
@Testcontainers(disabledWithoutDocker = true)
class AgentGroupsPostgresTest {

    @Container
    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

    private static JdbcTemplate jdbc;
    private static TransactionTemplate tx;

    private TransportProperties props;
    private PostgresMessageQueue queue;
    private AgentTokenService tokens;
    private AgentGatewayController gateway;
    private AuditRecorder audit;
    private AgentGroupService groups;
    private long org;
    private String inbound;
    private AgentTokenService.CreatedToken inside;
    private AgentTokenService.CreatedToken outside;

    @BeforeAll
    static void migrate() {
        Flyway.configure().dataSource(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())
                .locations("classpath:db/migration").load().migrate();
        DriverManagerDataSource dataSource = new DriverManagerDataSource(
                POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
        jdbc = new JdbcTemplate(dataSource);
        tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
    }

    @BeforeEach
    void setUp() {
        jdbc.update("DELETE FROM message_queue");
        jdbc.update("DELETE FROM credential_references");
        jdbc.update("DELETE FROM agent_groups");
        jdbc.update("DELETE FROM agent_tokens");
        props = new TransportProperties();
        props.setLockDuration(Duration.ofSeconds(30));
        props.setMaxDeliveryCount(3);
        props.setMaxReceiveWait(Duration.ofSeconds(1));
        ObjectMapper mapper = JsonMapper.builderWithJackson2Defaults().build();
        queue = new PostgresMessageQueue(jdbc, mapper, props);
        tokens = new AgentTokenService(jdbc, props);
        gateway = new AgentGatewayController(queue, tokens, props);
        audit = mock(AuditRecorder.class);
        groups = new AgentGroupService(new NamedParameterJdbcTemplate(jdbc), props, new AgentGroupAuditRecorder(audit));
        org = newOrg();
        inbound = org + "-agent-inbound";
        inside = tokens.create(org, "inside", "alice");
        outside = tokens.create(org, "outside", "alice");
    }

    // ---- who is handed a job --------------------------------------------------------------

    @Test
    void anAgentOutsideTheGroupNeverGetsItsJobsButStillGetsTheOthers() {
        credential("dns-edge", "DNS", "secret/edge");
        credential("dns-open", "DNS", "secret/open");
        group("Edge", List.of(inside), "dns-edge");
        send("CERT_ISSUANCE", "{\"requestId\":\"r1\",\"dnsCredentialHandle\":\"secret/edge\"}");
        send("CERT_ISSUANCE", "{\"requestId\":\"r2\",\"dnsCredentialHandle\":\"secret/open\"}");

        assertThat(requestIds(queue.receive(inbound, 10, id(outside)))).containsExactly("r2");
        assertThat(queue.receive(inbound, 10, id(outside))).isEmpty();
        assertThat(requestIds(queue.receive(inbound, 10, id(inside)))).containsExactly("r1");
    }

    @Test
    void withoutGroupsEveryAgentGetsEveryJobAndEveryResultIsAccepted() {
        credential("dns", "DNS", "secret/dns");
        send("CERT_ISSUANCE", "{\"requestId\":\"r1\",\"dnsCredentialHandle\":\"secret/dns\"}");

        assertThat(requestIds(queue.receive(inbound, 10, id(outside)))).containsExactly("r1");
        assertThat(queue.refuseResult(org, id(inside), "CERT_ISSUANCE_RESPONSE", "{\"requestId\":\"r1\"}")).isEmpty();
        // An agent may still put any message on its own queue, as before.
        gateway.send(auth(inside), new SendRequest("inbound", null, "{\"requestId\":\"x\"}", null, null, null));
        assertThat(requestIds(queue.receive(inbound, 10, id(outside)))).containsExactly("x");
    }

    /** Wherever the command carries the handle, and under whatever field name ending in "handle(s)". */
    @ParameterizedTest
    @ValueSource(strings = {
            "{\"dnsCredentialHandle\":\"secret/edge\"}",
            "{\"caCredentialHandle\":\"secret/edge\"}",
            "{\"deploymentCredHandle\":\"secret/edge\"}",
            "{\"specialDeploymentCredHandle\":\"secret/edge\"}",
            "{\"sanDomains\":[{\"domain\":\"b\",\"dnsCredentialHandle\":\"secret/edge\"}]}",
            "{\"secretHandles\":[\"other\",\"secret/edge\"]}"})
    void aHandleAnywhereInTheCommandKeepsTheJobInItsGroup(String body) {
        credential("cred", "DEPLOYMENT", "secret/edge");
        group("Edge", List.of(inside), "cred");
        send("ANY_COMMAND", body);

        assertThat(queue.receive(inbound, 10, id(outside))).isEmpty();
        assertThat(queue.receive(inbound, 10, id(inside))).hasSize(1);
    }

    /** The issue job makes the private key the deployment needs: an outsider must not make it. */
    @ParameterizedTest
    @ValueSource(strings = {"CERT_ISSUANCE", "CERT_RENEWAL", "CERT_REVOCATION_COMMAND", "CERT_SECRET_DELETE_COMMAND",
            "CERT_OWN_SECRET_DELETE"})
    void everyJobOfACertificateIsForTheGroupOfItsDeploymentTarget(String type) {
        credential("dns", "DNS", "secret/dns");
        credential("vault", "DEPLOYMENT", "secret/vault");
        String cert = certificate("www.example.com", "dns", "vault");
        group("Edge", List.of(inside), "vault");
        send(type, "{\"requestId\":\"r\",\"certificateXref\":\"" + cert + "\",\"dnsCredentialHandle\":\"secret/dns\"}");

        assertThat(queue.receive(inbound, 10, id(outside))).isEmpty();
        assertThat(queue.receive(inbound, 10, id(inside))).hasSize(1);
    }

    /** A credential without a secret (instance profile, workload identity) appears in no command. */
    @Test
    void aCredentialWithoutAHandleIsFoundThroughTheDeploymentOrTheScan() {
        jdbc.update("INSERT INTO credential_references (credential_xref, organization_id, provider, type, config) "
                + "VALUES ('ambient', ?, 'AWS_ACM', 'DEPLOYMENT', '{\"authMode\":\"INSTANCE_PROFILE\"}')", org);
        group("Edge", List.of(inside), "ambient");
        jdbc.update("INSERT INTO deployments (request_id, organization_id, certificate_xref, target_type, flow_type, "
                + "status, requested_at, deployment_credential_xref) VALUES ('dep', ?, 'c', 'AWS_ACM', 'MANUAL', "
                + "'REQUESTED', NOW(), 'ambient')", org);
        jdbc.update("INSERT INTO discovery_scan (request_id, organization_id, target_type, credential_xref, scope_key, "
                + "status, requested_at) VALUES ('scan', ?, 'AWS_ACM', 'ambient', 'k', 'DISPATCHED', NOW())", org);
        try {
            send("CERT_DEPLOYMENT", "{\"requestId\":\"dep\"}");
            send("CERT_DISCOVERY", "{\"requestId\":\"scan\"}");

            assertThat(queue.receive(inbound, 10, id(outside))).isEmpty();
            assertThat(requestIds(queue.receive(inbound, 10, id(inside)))).containsExactly("dep", "scan");
        } finally {
            jdbc.update("DELETE FROM deployments");
            jdbc.update("DELETE FROM discovery_scan");
        }
    }

    @Test
    void aJobForTwoGroupsGoesOnlyToAnAgentInBoth() {
        AgentTokenService.CreatedToken both = tokens.create(org, "both", "alice");
        credential("dns", "DNS", "secret/dns");
        credential("vault", "DEPLOYMENT", "secret/vault");
        group("DNS", List.of(inside, both), "dns");
        group("Edge", List.of(outside, both), "vault");
        send("CERT_DEPLOYMENT", "{\"a\":{\"dnsHandle\":\"secret/dns\"},\"deploymentCredHandle\":\"secret/vault\"}");

        assertThat(queue.receive(inbound, 10, id(inside))).isEmpty();
        assertThat(queue.receive(inbound, 10, id(outside))).isEmpty();
        assertThat(queue.receive(inbound, 10, id(both))).hasSize(1);
    }

    /** The groups count as they are when the job is handed out, on a first delivery and on a redelivery. */
    @Test
    void aChangeOfTheGroupAppliesToJobsAlreadyQueuedAndToRedeliveries() {
        credential("dns", "DNS", "secret/dns");
        send("CERT_ISSUANCE", "{\"requestId\":\"r\",\"dnsCredentialHandle\":\"secret/dns\"}");
        ReceivedMessage first = queue.receive(inbound, 1, id(outside)).get(0);
        group("Edge", List.of(inside), "dns");
        assertThat(queue.abandon(inbound, first.id(), first.lockToken(), id(outside))).isTrue();

        assertThat(queue.receive(inbound, 1, id(outside))).isEmpty();
        assertThat(queue.receive(inbound, 1, id(inside))).hasSize(1);
        jdbc.update("UPDATE message_queue SET locked_until = NOW() - INTERVAL '1 second'");
        queue.sweep();
        assertThat(queue.receive(inbound, 1, id(outside))).isEmpty();
        assertThat(queue.receive(inbound, 1, id(inside))).hasSize(1);
    }

    @Test
    void groupsOfAnotherOrganizationChangeNothing() {
        long other = newOrg();
        AgentTokenService.CreatedToken theirs = tokens.create(other, "theirs", "bob");
        credential("dns", "DNS", "secret/dns");
        jdbc.update("INSERT INTO credential_references (credential_xref, organization_id, provider, type, secret_handle) "
                + "VALUES ('theirs-dns', ?, 'CLOUDFLARE', 'DNS', 'secret/dns')", other);
        inTx(() -> groups.create(other, "Edge", List.of(theirs.token().id()), List.of("theirs-dns")));
        send("CERT_ISSUANCE", "{\"dnsCredentialHandle\":\"secret/dns\"}");

        assertThat(queue.receive(inbound, 1, id(outside))).hasSize(1);
        assertThatThrownBy(() -> inTx(() -> groups.create(org, "Mine", List.of(theirs.token().id()), List.of())))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> inTx(() -> groups.create(org, "Mine", List.of(), List.of("theirs-dns"))))
                .isInstanceOf(BadRequestException.class);
        String theirGroup = groups.overview(other).groups().get(0).id();
        assertThatThrownBy(() -> inTx(() -> groups.update(org, Long.parseLong(theirGroup), "x", List.of(), List.of())))
                .isInstanceOf(ResourceNotFoundException.class);
        assertThatThrownBy(() -> inTx(() -> {
            groups.delete(org, Long.parseLong(theirGroup));
            return null;
        })).isInstanceOf(ResourceNotFoundException.class);
        assertThat(groups.overview(org).groups()).isEmpty();
    }

    @Test
    void agentsPollingTogetherEachGetOnlyTheirJobsAndEachJobOnce() throws Exception {
        credential("dns", "DNS", "secret/dns");
        group("Edge", List.of(inside), "dns");
        int jobs = 120;
        for (int i = 0; i < jobs; i++) {
            send("CERT_ISSUANCE", "{\"requestId\":\"r" + i + "\"" + (i % 2 == 0
                    ? ",\"dnsCredentialHandle\":\"secret/dns\"" : "") + "}");
        }
        Map<String, Long> givenTo = new ConcurrentHashMap<>();
        Set<String> twice = ConcurrentHashMap.newKeySet();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<?>> done = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            long agent = id(i % 2 == 0 ? inside : outside);
            done.add(pool.submit(() -> {
                start.await();
                for (int empty = 0; empty < 20; ) {
                    List<ReceivedMessage> got = queue.receive(inbound, 3, agent);
                    empty = got.isEmpty() ? empty + 1 : 0;
                    for (String requestId : requestIds(got)) {
                        if (givenTo.put(requestId, agent) != null) {
                            twice.add(requestId);
                        }
                    }
                }
                return null;
            }));
        }
        start.countDown();
        for (Future<?> f : done) {
            f.get();
        }
        pool.shutdown();

        assertThat(twice).isEmpty();
        assertThat(givenTo).hasSize(jobs);
        assertThat(givenTo.entrySet().stream().filter(e -> Integer.parseInt(e.getKey().substring(1)) % 2 == 0))
                .allSatisfy(e -> assertThat(e.getValue()).isEqualTo(id(inside)));
    }

    // ---- what an agent may do to a job ----------------------------------------------------

    @Test
    void onlyTheAgentThatHoldsAJobCanSettleItEvenWithItsLockToken() throws Exception {
        send("CERT_ISSUANCE", "{\"requestId\":\"r\"}");
        GatewayMessage held = gateway.receive(auth(inside), null, 1, 0).get(0);
        SettleRequest lock = new SettleRequest(held.lockToken(), "Bad", "why");

        assertThat(gateway.renewLock(auth(outside), held.id(), null, lock).getStatusCode()).isEqualTo(HttpStatus.GONE);
        assertThat(gateway.abandon(auth(outside), held.id(), null, lock).getStatusCode()).isEqualTo(HttpStatus.GONE);
        assertThat(gateway.deadLetter(auth(outside), held.id(), null, lock).getStatusCode()).isEqualTo(HttpStatus.GONE);
        assertThat(gateway.complete(auth(outside), held.id(), null, lock).getStatusCode()).isEqualTo(HttpStatus.GONE);

        assertThat(gateway.renewLock(auth(inside), held.id(), null, lock).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(gateway.complete(auth(inside), held.id(), null, lock).getStatusCode().is2xxSuccessful()).isTrue();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM message_queue", Integer.class)).isZero();
    }

    @Test
    void anAgentsRetryStaysInTheGroupAndItCanPutBackOnlyAJobItHolds() throws Exception {
        credential("dns", "DNS", "secret/dns");
        group("Edge", List.of(inside), "dns");
        String body = "{\"requestId\":\"r\",\"dnsCredentialHandle\":\"secret/dns\"}";
        send("CERT_ISSUANCE", body);
        SendRequest retry = new SendRequest("inbound", null, body, Map.of("MessageType", "CERT_DEPLOYMENT"), null, null);
        assertThatThrownBy(() -> gateway.send(auth(outside), retry)).isInstanceOfSatisfying(ResponseStatusException.class,
                e -> assertThat(e.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN));

        GatewayMessage held = gateway.receive(auth(inside), null, 1, 0).get(0);
        gateway.send(auth(inside), retry);
        gateway.complete(auth(inside), held.id(), null, new SettleRequest(held.lockToken(), null, null));

        assertThat(queue.receive(inbound, 1, id(outside))).isEmpty();
        ReceivedMessage again = queue.receive(inbound, 1, id(inside)).get(0);
        assertThat(again.applicationProperties()).as("a retry is the same job").containsEntry("MessageType", "CERT_ISSUANCE");
    }

    // ---- what an agent may answer ---------------------------------------------------------

    @Test
    void aResultIsAppliedOnlyFromTheAgentThatWasGivenTheJob() {
        credential("dns", "DNS", "secret/dns");
        group("Edge", List.of(inside), "dns");
        send("CERT_ISSUANCE", "{\"requestId\":\"r\",\"certificateXref\":\"cert-1\",\"dnsCredentialHandle\":\"secret/dns\"}");
        queue.receive(inbound, 1, id(inside));
        String result = "{\"organizationId\":\"" + org + "\",\"requestId\":\"r\",\"certificateXref\":\"cert-1\"}";

        verify(answer(outside, "CERT_ISSUANCE_RESPONSE", result), never()).process(any(), any(), any(), any(), any());
        assertThat(deadReasons()).containsExactly("JobNotGiven");
        verify(answer(inside, "CERT_ISSUANCE_RESPONSE", result)).process(any(), any(), any(), any(), any());
    }

    @Test
    void aResultMustFitTheJobInTypeAndInEveryIdItNames() {
        group("Edge", List.of(inside));
        send("CERT_ISSUANCE", "{\"requestId\":\"r\",\"certificateXref\":\"cert-1\"}");
        send("CERT_DISCOVERY", "{\"requestId\":\"s\",\"targetType\":\"AWS_ACM\"}");
        queue.receive(inbound, 5, id(inside));

        assertThat(refused("CERT_ISSUANCE_RESPONSE", "{\"requestId\":\"r\",\"certificateXref\":\"cert-1\"}")).isFalse();
        assertThat(refused("CERT_DISCOVERY_COMPLETE", "{\"requestId\":\"s\",\"targetType\":\"AWS_ACM\"}")).isFalse();
        assertThat(refused("AGENT_ERROR", "{\"requestId\":\"r\",\"certificateXref\":\"cert-1\","
                + "\"originalMessageType\":\"CERT_ISSUANCE\"}")).isFalse();
        assertThat(refused("AGENT_HEALTH_HEARTBEAT", "{}")).isFalse();

        assertThat(refused("CERT_ISSUANCE_RESPONSE", "{\"requestId\":\"r\",\"certificateXref\":\"cert-2\"}")).isTrue();
        assertThat(refused("CERT_ISSUANCE_RESPONSE", "{\"certificateXref\":\"cert-1\"}")).isTrue();
        assertThat(refused("CERT_REVOCATION_RESPONSE", "{\"requestId\":\"r\",\"certificateXref\":\"cert-1\"}")).isTrue();
        assertThat(refused("AGENT_ERROR", "{\"requestId\":\"r\",\"originalMessageType\":\"CERT_REVOCATION_COMMAND\"}"))
                .isTrue();
        assertThat(refused("SOMETHING_NEW", "{\"requestId\":\"r\"}")).isTrue();
        assertThat(refused("CERT_ISSUANCE_RESPONSE", "not json")).isTrue();
    }

    /** The lock may run out, and the job be settled, before the result is read. */
    @Test
    void aResultIsStillAcceptedAfterItsJobWasSettled() {
        group("Edge", List.of(inside));
        send("CERT_ISSUANCE", "{\"requestId\":\"r\"}");
        ReceivedMessage held = queue.receive(inbound, 1, id(inside)).get(0);
        queue.complete(inbound, held.id(), held.lockToken(), id(inside));
        queue.sweep();
        assertThat(refused("CERT_ISSUANCE_RESPONSE", "{\"requestId\":\"r\"}")).isFalse();

        jdbc.update("UPDATE agent_job_claims SET claimed_at = NOW() - make_interval(secs => ?)",
                props.getDeadLetterRetention().toSeconds() + 60);
        queue.sweep();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM agent_job_claims", Integer.class)).isZero();
    }

    // ---- servers of the previous release --------------------------------------------------

    /** What the previous release runs to hand out a job, without the columns it does not know. */
    private int claimAsThePreviousRelease() {
        return jdbc.update("UPDATE message_queue SET status = 'LEASED', delivery_count = delivery_count + 1, "
                + "lock_token = gen_random_uuid(), locked_until = NOW() + INTERVAL '30 seconds' "
                + "WHERE channel = ? AND status = 'READY'", inbound);
    }

    @Test
    void aServerOfThePreviousReleaseHandsOutNoJobOnceTheOrganizationHasAGroup() {
        send("CERT_ISSUANCE", "{\"requestId\":\"r\"}");
        assertThat(claimAsThePreviousRelease()).as("no groups: as before").isEqualTo(1);
        jdbc.update("UPDATE message_queue SET status = 'READY', lock_token = NULL, locked_until = NULL");
        group("Edge", List.of(inside));

        assertThat(claimAsThePreviousRelease()).isZero();
        assertThat(queue.receive(inbound, 1, id(outside))).hasSize(1);
    }

    @Test
    void aJobThePreviousReleaseQueuedWaitsUntilTheSweepKnowsWhoseItIs() {
        credential("dns", "DNS", "secret/dns");
        jdbc.update("INSERT INTO message_queue (channel, message_id, body, properties, available_at) VALUES "
                + "(?, 'old', '{\"requestId\":\"r\",\"dnsCredentialHandle\":\"secret/dns\"}', "
                + "'{\"MessageType\":\"CERT_ISSUANCE\"}', NOW())", inbound);
        group("Edge", List.of(inside), "dns");

        assertThat(queue.receive(inbound, 1, id(inside))).as("not known yet").isEmpty();
        queue.sweep();
        assertThat(queue.receive(inbound, 1, id(outside))).isEmpty();
        assertThat(queue.receive(inbound, 1, id(inside))).hasSize(1);
        assertThat(refused("CERT_ISSUANCE_RESPONSE", "{\"requestId\":\"r\"}")).isFalse();
    }

    // ---- which groups can be saved --------------------------------------------------------

    @Test
    void aGroupThatWouldLeaveACertificateWithoutAnAgentIsRefused() {
        credential("dns", "DNS", "secret/dns");
        credential("vault", "DEPLOYMENT", "secret/vault");
        certificate("www.example.com", "dns", "vault");
        group("DNS", List.of(inside), "dns");

        assertThatThrownBy(() -> group("Edge", List.of(outside), "vault")).isInstanceOf(ConflictException.class)
                .hasMessage("The certificate for www.example.com uses credentials of the groups \"DNS\" and \"Edge\", and "
                        + "no agent is in all of them. Put one agent in all of these groups, or keep the certificate's "
                        + "credentials in one group.");
        assertThat(groups.overview(org).groups()).extracting(Group::name).as("nothing saved").containsExactly("DNS");

        Group edge = group("Edge", List.of(inside, outside), "vault");
        assertThatThrownBy(() -> inTx(() -> groups.update(org, Long.parseLong(edge.id()), "Edge",
                List.of(id(outside)), List.of("vault")))).isInstanceOf(ConflictException.class);
    }

    @Test
    void credentialsNoAgentCanUseTogetherAreRefusedWhenACertificateIsSaved() {
        credential("dns", "DNS", "secret/dns");
        credential("vault", "DEPLOYMENT", "secret/vault");
        credential("ca", "CA", "secret/ca");
        group("DNS", List.of(inside), "dns");
        Group edge = group("Edge", List.of(outside), "vault");

        requireAgent(List.of("dns"));
        requireAgent(List.of("vault"));
        assertThatThrownBy(() -> requireAgent(List.of("dns", "vault"))).isInstanceOf(ConflictException.class)
                .hasMessageStartingWith("These credentials are in the groups \"DNS\" and \"Edge\", and no agent is in all");
        assertThatThrownBy(() -> requireAgent(List.of("dns"), "secret/vault")).isInstanceOf(ConflictException.class);

        inTx(() -> groups.update(org, Long.parseLong(edge.id()), "Edge", List.of(id(inside)), List.of("vault")));
        requireAgent(List.of("dns", "vault"));
        tokens.revoke(org, id(inside));
        assertThatThrownBy(() -> requireAgent(List.of("vault"))).isInstanceOf(ConflictException.class)
                .hasMessage("No agent is in the group \"Edge\", so none could do this. Add an agent to the group first.");
    }

    @Test
    void jobsNoAgentCanTakeAreShown() {
        credential("dns", "DNS", "secret/dns");
        group("Edge", List.of(inside), "dns");
        send("CERT_RENEWAL", "{\"dnsCredentialHandle\":\"secret/dns\"}");
        send("CERT_RENEWAL", "{}");
        assertThat(groups.overview(org).waiting()).isEmpty();

        tokens.revoke(org, id(inside));

        assertThat(groups.overview(org).waiting()).singleElement().satisfies(waiting -> {
            assertThat(waiting.groups()).containsExactly("Edge");
            assertThat(waiting.jobs()).isEqualTo(1);
        });
    }

    @Test
    void aGroupWithCredentialsIsNotDeletedAndNamesAreUnique() {
        credential("dns", "DNS", "secret/dns");
        long edge = Long.parseLong(group("Edge", List.of(inside), "dns").id());

        assertThatThrownBy(() -> group("edge", List.of())).isInstanceOf(ConflictException.class);
        assertThatThrownBy(() -> group(" ", List.of())).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> inTx(() -> {
            groups.delete(org, edge);
            return null;
        })).isInstanceOf(ConflictException.class);

        inTx(() -> groups.update(org, edge, "Edge", List.of(id(inside)), List.of()));
        inTx(() -> {
            groups.delete(org, edge);
            return null;
        });
        assertThat(groups.overview(org).groups()).isEmpty();
    }

    @Test
    void everyAssignmentIsAuditedAlsoForTheGroupACredentialLeaves() {
        credential("dns", "DNS", "secret/dns");
        group("Edge", List.of(inside), "dns");
        group("Core", List.of(outside), "dns");

        assertThat(mockingDetails(audit).getInvocations().stream().map(i -> i.getArgument(0).toString()))
                .hasSize(3)
                .anySatisfy(e -> assertThat(e).contains("agent_group.created", "Edge", "inside", "dns"))
                .anySatisfy(e -> assertThat(e).contains("agent_group.created", "Core", "outside", "dns"))
                .anySatisfy(e -> assertThat(e).contains("agent_group.updated", "Edge"));
        assertThat(groups.overview(org).groups()).filteredOn(g -> g.name().equals("Edge"))
                .singleElement().satisfies(g -> assertThat(g.credentials()).isEmpty());
    }

    // ---- deep health check ----------------------------------------------------------------

    @Test
    void theSecretsOfDifferentGroupsAreNeverInOneJob() {
        credential("dns", "DNS", "secret/dns");
        credential("vault", "DEPLOYMENT", "secret/vault");
        String cert = certificate("www.example.com", "dns", "vault");
        jdbc.update("UPDATE certificates SET cert_secret_handle = 'secret/cert' WHERE certificate_xref = ?", cert);
        List<String> handles = List.of("secret/dns", "secret/open", "secret/vault", "secret/cert");
        assertThat(queue.splitByGroups(org, handles)).containsExactly(handles);

        group("Edge", List.of(inside), "vault");

        assertThat(queue.splitByGroups(org, handles)).containsExactly(
                List.of("secret/dns", "secret/open"), List.of("secret/vault", "secret/cert"));
        send("AGENT_DEEP_HEALTH_CHECK", "{\"secretHandles\":[\"secret/cert\"]}");
        assertThat(queue.receive(inbound, 1, id(outside))).isEmpty();
        assertThat(queue.receive(inbound, 1, id(inside))).hasSize(1);
    }

    /** A path saved with spaces around it is checked as saved, so it stays with its group's agents. */
    @Test
    void aPaddedSecretPathStaysInItsGroup() {
        credential("vault", "DEPLOYMENT", " secret/vault ");
        group("Edge", List.of(inside), "vault");

        assertThat(queue.splitByGroups(org, List.of("secret/open", " secret/vault "))).containsExactly(
                List.of("secret/open"), List.of(" secret/vault "));
        send("AGENT_DEEP_HEALTH_CHECK", "{\"secretHandles\":[\" secret/vault \"]}");
        assertThat(queue.receive(inbound, 1, id(outside))).isEmpty();
        assertThat(queue.receive(inbound, 1, id(inside))).hasSize(1);
    }

    // ---- a credential's secret moves, or the credential is deleted ------------------------

    /** Certificates name their CA credential by its secret only, so its new path has to reach them. */
    @Test
    void aNewPathOfACaCredentialKeepsItsCertificatesInTheGroup() {
        credential("dns", "DNS", "secret/dns");
        ca("ca-prod", "secret/ca-old");
        String cert = certificateOfCa("www.example.com", "secret/ca-old");
        long other = newOrg();
        String theirs = certificateOfCa(other, "their.example.com", "secret/ca-old");
        group("Prod", List.of(inside), "ca-prod");
        String renewal = "{\"requestId\":\"r1\",\"certificateXref\":\"" + cert
                + "\",\"dnsCredentialHandle\":\"secret/dns\",\"caCredentialHandle\":\"%s\"}";
        send("CERT_RENEWAL", renewal.formatted("secret/ca-old"));

        changePath("ca-prod", "secret/ca-new");

        assertThat(caHandles("certificates", cert)).containsExactly("secret/ca-new");
        assertThat(caHandles("renewal_schedule", cert)).as("renewals read the new path").containsExactly("secret/ca-new");
        assertThat(caHandles("certificates", theirs)).as("another organization's").containsExactly("secret/ca-old");
        send("CERT_RENEWAL", renewal.replace("r1", "r2").formatted("secret/ca-old"));
        send("CERT_RENEWAL", renewal.replace("r1", "r3").formatted("secret/ca-new"));
        send("CERT_DEPLOYMENT", "{\"requestId\":\"r4\",\"certificateXref\":\"" + cert + "\"}");
        assertThat(queue.receive(inbound, 10, id(outside))).isEmpty();
        assertThat(requestIds(queue.receive(inbound, 10, id(inside)))).containsExactlyInAnyOrder("r1", "r2", "r3", "r4");
    }

    /** Changed by an older server, or while a renewal was being saved: nothing says which credential it was. */
    @Test
    void aCertificateWithAnUnknownCaPathIsKeptFromAgentsOutsideTheGroupsOfThatCa() {
        ca("ca-prod", "secret/ca-new");
        String cert = certificateOfCa("www.example.com", "secret/ca-old");
        group("Prod", List.of(inside), "ca-prod");
        send("CERT_RENEWAL", "{\"requestId\":\"r\",\"certificateXref\":\"" + cert
                + "\",\"caCredentialHandle\":\"secret/ca-old\"}");

        assertThat(queue.receive(inbound, 10, id(outside))).isEmpty();
        assertThat(queue.receive(inbound, 10, id(inside))).hasSize(1);
    }

    @Test
    void aPathTwoCredentialsShareStaysWithTheOtherAndIsRefusedAcrossGroups() {
        ca("ca-one", "secret/ca");
        ca("ca-two", "secret/ca");
        String cert = certificateOfCa("www.example.com", "secret/ca");
        changePath("ca-one", "secret/one");
        assertThat(caHandles("certificates", cert)).containsExactly("secret/ca");

        changePath("ca-one", "secret/ca");
        group("Prod", List.of(inside), "ca-one");
        assertThatThrownBy(() -> changePath("ca-one", "secret/one")).isInstanceOf(ConflictException.class)
                .hasMessageContaining("same secret");
        assertThat(caHandles("certificates", cert)).containsExactly("secret/ca");
    }

    /** The deep check reads the CA paths of certificates and of their renewal schedules. */
    @ParameterizedTest
    @ValueSource(strings = {"certificates", "renewal_schedule"})
    void theDeepCheckOfAnUnknownCaPathIsKeptInTheGroupsOfThatCa(String table) {
        ca("ca-prod", "secret/ca-new");
        ca("ca-open", "secret/ca-open");
        certificateOfCa("www.example.com", "secret/ca-new");
        jdbc.update("UPDATE " + table + " SET ca_credential_handle = 'secret/ca-old'");
        group("Prod", List.of(inside), "ca-prod");
        assertThat(queue.splitByGroups(org, List.of("secret/ca-open", "secret/ca-old"))).hasSize(2);
        send("AGENT_DEEP_HEALTH_CHECK", "{\"requestId\":\"old\",\"secretHandles\":[\"secret/ca-old\"]}");
        send("AGENT_DEEP_HEALTH_CHECK", "{\"requestId\":\"open\",\"secretHandles\":[\"secret/ca-open\"]}");

        assertThat(requestIds(queue.receive(inbound, 10, id(outside)))).containsExactly("open");
        assertThat(requestIds(queue.receive(inbound, 10, id(inside)))).containsExactly("old");
    }

    /** A renewal being saved locks the certificate, then its schedule. */
    @Test
    void aNewPathWaitsForARenewalBeingSavedInsteadOfADeadlock() throws Exception {
        ca("ca-prod", "secret/ca-old");
        String cert = certificateOfCa("www.example.com", "secret/ca-old");
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<?> change = inTx(() -> {
                jdbc.update("UPDATE certificates SET status = 'RENEWING' WHERE certificate_xref = ?", cert);
                Future<?> started = pool.submit(() -> changePath("ca-prod", "secret/ca-new"));
                await(() -> jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted)",
                        Boolean.class));
                jdbc.update("UPDATE renewal_schedule SET enabled = false WHERE certificate_xref = ?", cert);
                return started;
            });
            change.get(30, TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
        }
        assertThat(caHandles("certificates", cert)).containsExactly("secret/ca-new");
        assertThat(caHandles("renewal_schedule", cert)).containsExactly("secret/ca-new");
    }

    /** Both credentials would then count for the certificates of either. */
    @Test
    void aNewPathThatACaCredentialOfAnotherGroupHasIsRefusedWhenEitherHasCertificates() {
        ca("ca-one", "secret/one");
        ca("ca-two", "secret/two");
        String cert = certificateOfCa("www.example.com", "secret/one");
        group("One", List.of(inside), "ca-one");
        group("Two", List.of(outside), "ca-two");

        assertThatThrownBy(() -> changePath("ca-one", "secret/two")).isInstanceOf(ConflictException.class);
        assertThatThrownBy(() -> changePath("ca-two", "secret/one")).isInstanceOf(ConflictException.class);
        assertThat(caHandles("certificates", cert)).containsExactly("secret/one");
    }

    @Test
    void anUnknownCaPathIsRepairedByGoingBackToItAndForthAgain() {
        ca("ca-prod", "secret/ca-new");
        ca("ca-other", "secret/other");
        String cert = certificateOfCa("www.example.com", "secret/ca-old");
        String current = certificateOfCa("new.example.com", "secret/ca-new");
        group("Prod", List.of(inside), "ca-prod");
        group("Other", List.of(outside), "ca-other");

        changePath("ca-prod", "secret/ca-old");
        changePath("ca-prod", "secret/ca-new");

        for (String xref : List.of(cert, current)) {
            assertThat(caHandles("certificates", xref)).containsExactly("secret/ca-new");
            assertThat(caHandles("renewal_schedule", xref)).containsExactly("secret/ca-new");
        }
        send("CERT_RENEWAL", "{\"certificateXref\":\"" + cert + "\"}");
        assertThat(queue.receive(inbound, 1, id(outside))).isEmpty();
        assertThat(queue.receive(inbound, 1, id(inside))).as("no longer for every credential of the CA").hasSize(1);
    }

    /** An expired certificate can still be renewed with the credential; a deleted one cannot. */
    @Test
    void aDeletedCertificateDoesNotKeepASharedPathFromChangingButAnExpiredOneDoes() {
        ca("ca-one", "secret/ca");
        ca("ca-two", "secret/ca");
        String cert = certificateOfCa("www.example.com", "secret/ca");
        group("Prod", List.of(inside), "ca-one");

        jdbc.update("UPDATE certificates SET status = 'EXPIRED' WHERE certificate_xref = ?", cert);
        assertThatThrownBy(() -> changePath("ca-one", "secret/one")).isInstanceOf(ConflictException.class);
        jdbc.update("UPDATE certificates SET status = 'DELETED', deleted_at = NOW() WHERE certificate_xref = ?", cert);
        changePath("ca-one", "secret/one");
        assertThat(caHandles("certificates", cert)).as("stays with the other").containsExactly("secret/ca");
    }

    @Test
    void aGroupWhoseOnlyCredentialWasDeletedCanBeDeletedOnceItsJobsAreDone() {
        credential("dns", "DNS", "secret/dns");
        long edge = Long.parseLong(group("Edge", List.of(inside), "dns").id());
        send("CERT_SECRET_DELETE_COMMAND", "{\"requestId\":\"r\",\"dnsCredentialHandle\":\"secret/dns\"}");
        jdbc.update("UPDATE credential_references SET status = 'DELETED' WHERE credential_xref = 'dns'");

        assertThat(groups.overview(org).groups()).singleElement()
                .satisfies(g -> assertThat(g.credentials()).isEmpty());
        inTx(() -> groups.update(org, edge, "Edge", List.of(id(inside)), List.of()));
        assertThatThrownBy(() -> deleteGroup(edge)).isInstanceOf(ConflictException.class).hasMessageContaining("queued");
        assertThat(queue.receive(inbound, 1, id(outside))).isEmpty();
        ReceivedMessage held = queue.receive(inbound, 1, id(inside)).get(0);
        assertThatThrownBy(() -> deleteGroup(edge)).as("it can still come back").isInstanceOf(ConflictException.class);
        queue.complete(inbound, held.id(), held.lockToken(), id(inside));

        deleteGroup(edge);
        assertThat(groups.overview(org).groups()).isEmpty();
    }

    @Test
    void aDeletedCredentialDoesNotCountBesideANewOneWithTheSamePath() {
        credential("old", "DNS", "secret/dns");
        group("Old", List.of(outside), "old");
        jdbc.update("UPDATE credential_references SET status = 'DELETED' WHERE credential_xref = 'old'");
        send("CERT_ISSUANCE", "{\"requestId\":\"r1\",\"dnsCredentialHandle\":\"secret/dns\"}");
        credential("new", "DNS", "secret/dns");
        group("New", List.of(inside), "new");
        send("CERT_ISSUANCE", "{\"requestId\":\"r2\",\"dnsCredentialHandle\":\"secret/dns\"}");

        requireAgent(List.of(), "secret/dns");
        assertThat(requestIds(queue.receive(inbound, 10, id(outside)))).containsExactly("r1");
        assertThat(requestIds(queue.receive(inbound, 10, id(inside)))).containsExactly("r2");
        assertThatThrownBy(() -> group("Again", List.of(inside), "old")).isInstanceOf(BadRequestException.class);
    }

    @Test
    void aRetryCountsADeploymentTargetAddedSinceTheJobWasQueued() throws Exception {
        credential("dns", "DNS", "secret/dns");
        credential("vault", "DEPLOYMENT", "secret/vault");
        group("Edge", List.of(inside), "vault");
        String cert = certificate("www.example.com", "dns", "dns");
        String body = "{\"requestId\":\"r\",\"certificateXref\":\"" + cert + "\"}";
        send("CERT_ISSUANCE", body);
        GatewayMessage held = gateway.receive(auth(outside), null, 1, 0).get(0);
        jdbc.update("UPDATE domain_credential_config SET deployment_targets = '[\"vault\"]'");
        gateway.send(auth(outside), new SendRequest("inbound", null, body, null, null, null));
        gateway.complete(auth(outside), held.id(), null, new SettleRequest(held.lockToken(), null, null));

        assertThat(queue.receive(inbound, 1, id(outside))).isEmpty();
        assertThat(queue.receive(inbound, 1, id(inside))).hasSize(1);
    }

    /** The processor ignores it, as before there were groups. */
    @Test
    void aResultWithoutATypeIsLeftToTheProcessor() {
        assertThat(refused(null, "{\"requestId\":\"r\"}")).isFalse();
        group("Edge", List.of(inside));
        assertThat(refused(null, "{\"requestId\":\"r\"}")).isFalse();
    }

    // ---- helpers --------------------------------------------------------------------------

    private void ca(String xref, String handle) {
        credential(xref, "CA", handle);
        jdbc.update("UPDATE credential_references SET provider = 'DIGICERT' WHERE credential_xref = ?", xref);
    }

    private String certificateOfCa(String domain, String caHandle) {
        return certificateOfCa(org, domain, caHandle);
    }

    /** A certificate, and its renewal schedule, with the ungrouped DNS credential {@code dns}. */
    private String certificateOfCa(long organizationId, String domain, String caHandle) {
        String cert = certificate(organizationId, domain, "dns", "dns");
        jdbc.update("UPDATE certificates SET ca_provider = 'DIGICERT', ca_credential_handle = ? "
                + "WHERE certificate_xref = ?", caHandle, cert);
        jdbc.update("INSERT INTO renewal_schedule (certificate_xref, domain_credential_config_id, valid_to, "
                + "renewal_eligible_at, ca_provider, ca_credential_handle, enabled) SELECT c.certificate_xref, cfg.id, "
                + "NOW(), NOW(), c.ca_provider, c.ca_credential_handle, true FROM certificates c "
                + "JOIN domain_credential_config cfg USING (user_domain_cert_id) WHERE c.certificate_xref = ?", cert);
        return cert;
    }

    private static List<String> caHandles(String table, String cert) {
        return jdbc.queryForList("SELECT ca_credential_handle FROM " + table + " WHERE certificate_xref = ?",
                String.class, cert);
    }

    /** As the credential page does it, with the database behind the service's repository. */
    private void changePath(String xref, String path) {
        CredentialReferenceEntity entity = jdbc.queryForObject("SELECT id, type, provider, secret_handle "
                + "FROM credential_references WHERE credential_xref = ?", (rs, i) -> CredentialReferenceEntity.builder()
                .id(rs.getLong(1)).organizationId(org).credentialXref(xref).type(rs.getString(2))
                .provider(rs.getString(3)).secretHandle(rs.getString(4)).status("ACTIVE").build(), xref);
        CredentialReferenceRepository credentials = mock(CredentialReferenceRepository.class);
        when(credentials.findByCredentialXrefAndOrganizationId(xref, org)).thenReturn(Optional.of(entity));
        when(credentials.save(entity)).thenAnswer(saved -> {
            jdbc.update("UPDATE credential_references SET secret_handle = ? WHERE id = ?", entity.getSecretHandle(),
                    entity.getId());
            return entity;
        });
        CredentialReferenceService service = new CredentialReferenceService(credentials,
                mock(DomainCredentialConfigRepository.class), mock(CertDeploymentConfigRepository.class),
                mock(OrganizationRepository.class), mock(KubernetesDeploymentConfigValidator.class),
                mock(DeploymentScopeValidatorRegistry.class), JsonMapper.builderWithJackson2Defaults().build(),
                mock(CredJsonDispatcher.class), mock(AgentSecretWriter.class), mock(RenewalScheduleRepository.class),
                mock(FeatureLifecycleLock.class), mock(CredentialAuditRecorder.class), jdbc);
        inTx(() -> service.updateCredential(org, xref, path, null, null));
    }

    private static void await(Supplier<Boolean> condition) {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (!condition.get()) {
            assertThat(System.nanoTime()).as("still waiting").isLessThan(end);
            Thread.onSpinWait();
        }
    }

    private void deleteGroup(long id) {
        inTx(() -> {
            groups.delete(org, id);
            return null;
        });
    }

    private static long newOrg() {
        return jdbc.queryForObject("INSERT INTO organizations (name, domain, slug, org_type, is_deleted) VALUES "
                + "('Org ' || md5(random()::text), md5(random()::text) || '.test', 'org-' || md5(random()::text), 'B2B', "
                + "false) RETURNING id", Long.class);
    }

    private void credential(String xref, String type, String handle) {
        jdbc.update("INSERT INTO credential_references (credential_xref, organization_id, provider, type, secret_handle, "
                + "description) VALUES (?, ?, 'CLOUDFLARE', ?, ?, ?)", xref, org, type, handle, xref);
    }

    private String certificate(String domain, String dns, String target) {
        return certificate(org, domain, dns, target);
    }

    private static String certificate(long organizationId, String domain, String dns, String target) {
        Long udc = jdbc.queryForObject("INSERT INTO user_domain_certificate (organization_id, domain) VALUES (?, ?) "
                + "RETURNING id", Long.class, organizationId, domain);
        jdbc.update("INSERT INTO domain_credential_config (user_domain_cert_id, dns_config, deployment_targets) VALUES "
                + "(?, jsonb_build_object('example.com', ?::text), jsonb_build_array(?::text))", udc, dns, target);
        return jdbc.queryForObject("INSERT INTO certificates (certificate_xref, user_domain_cert_id, ca_provider) VALUES "
                + "('cert-' || md5(random()::text), ?, 'LETS_ENCRYPT') RETURNING certificate_xref", String.class, udc);
    }

    private Group group(String name, List<AgentTokenService.CreatedToken> agents, String... credentials) {
        return inTx(() -> groups.create(org, name, agents.stream().map(AgentGroupsPostgresTest::id).toList(),
                List.of(credentials)));
    }

    private void requireAgent(List<String> credentials, String... handles) {
        inTx(() -> {
            groups.requireAgent(org, null, credentials, handles);
            return null;
        });
    }

    private static <T> T inTx(Supplier<T> work) {
        return tx.execute(status -> work.get());
    }

    private void send(String type, String body) {
        TransportMessage m = new TransportMessage(body);
        m.getApplicationProperties().put("MessageType", type);
        queue.send(inbound, m);
    }

    private boolean refused(String type, String body) {
        return queue.refuseResult(org, id(inside), type, body).isPresent();
    }

    /** Sends {@code body} as {@code agent}'s result through the gateway and lets the server's worker handle it. */
    private CertResponseProcessor answer(AgentTokenService.CreatedToken agent, String type, String body) {
        gateway.send(auth(agent), new SendRequest("outbound", null, body, Map.of("MessageType", type), null, null));
        CertResponseProcessor processor = mock(CertResponseProcessor.class);
        doAnswer(inv -> {
            ((Runnable) inv.getArgument(3)).run();
            return null;
        }).when(processor).process(anyString(), anyString(), any(), any(), any());
        QueueAgentResponseWorker worker = new QueueAgentResponseWorker(queue, processor, props,
                JsonMapper.builderWithJackson2Defaults().build());
        try {
            queue.receive(props.getOutboundQueue(), 1).forEach(worker::handle);
        } finally {
            worker.stop();
        }
        return processor;
    }

    private static List<String> deadReasons() {
        return jdbc.queryForList("SELECT dead_reason FROM message_queue WHERE status = 'DEAD'", String.class);
    }

    private static List<String> requestIds(List<ReceivedMessage> messages) {
        return messages.stream().map(m -> m.body().replaceAll(".*\"requestId\":\"([^\"]+)\".*", "$1")).toList();
    }

    private static long id(AgentTokenService.CreatedToken token) {
        return token.token().id();
    }

    private static String auth(AgentTokenService.CreatedToken token) {
        return "Bearer " + token.plainToken();
    }
}
