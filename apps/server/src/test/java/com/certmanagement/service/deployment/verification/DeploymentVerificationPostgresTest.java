// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.deployment.verification;

import com.certmanagement.messaging.CertAgentPublisher;
import com.certmanagement.messaging.NotificationPublisher;
import com.certmanagement.messaging.model.EndpointTlsProbeCommand;
import com.certmanagement.service.AlertService;
import com.certmanagement.service.OrgTypeResolver;
import com.certmanagement.service.scheduler.SchedulerExecutionPolicy;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** V8 on PostgreSQL: one deployment check from the stored success to its end, driven by the job and a test clock. */
@Testcontainers(disabledWithoutDocker = true)
@DataJpaTest(properties = {"spring.jpa.hibernate.ddl-auto=none", "spring.flyway.enabled=false"})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
@Import({DeploymentVerificationService.class, DeploymentVerificationStore.class, DeploymentVerificationCron.class,
        DeploymentVerificationPostgresTest.Beans.class})
class DeploymentVerificationPostgresTest {

    @Container
    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

    private static final String NEW = "AA:BB:" + "11:".repeat(29) + "FF";
    private static final String NEW_AS_PROBED = "aabb" + "11".repeat(29) + "ff";
    private static final String OLD_AS_PROBED = "cc".repeat(32);

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
    }

    @BeforeAll
    static void migrate() {
        Flyway.configure().dataSource(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())
                .locations("classpath:db/migration").load().migrate();
    }

    /** A clock the test moves. */
    static final class TestClock extends Clock {
        private Instant now = Instant.parse("2026-12-01T10:00:00Z");

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }

        void advance(Duration by) {
            now = now.plus(by);
        }
    }

    @TestConfiguration
    static class Beans {
        @Bean
        ObjectMapper objectMapper() {
            return JsonMapper.builder().build();
        }

        @Bean
        TestClock clock() {
            return new TestClock();
        }
    }

    @MockitoBean private CertAgentPublisher agentPublisher;
    @MockitoBean private OrgTypeResolver orgTypeResolver;
    @MockitoBean private AlertService alertService;
    @MockitoBean private NotificationPublisher notificationPublisher;
    @MockitoBean private SchedulerExecutionPolicy executionPolicy;

    @Autowired private DeploymentVerificationService service;
    @Autowired private DeploymentVerificationCron cron;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private TestClock clock;

    private final ObjectMapper json = JsonMapper.builder().build();
    private long org;
    private long udc;
    private long credential;

    @BeforeEach
    void setUp() {
        jdbc.update("DELETE FROM deployment_verification");
        when(executionPolicy.canProcessForOrg(anyString(), anyLong())).thenReturn(true);
        when(orgTypeResolver.resolve(anyLong())).thenReturn("B2B");
        org = jdbc.queryForObject("INSERT INTO organizations (name, domain, slug, org_type, is_deleted) VALUES "
                + "('Org ' || md5(random()::text), md5(random()::text) || '.test', 'org-' || md5(random()::text), 'B2B', false) "
                + "RETURNING id", Long.class);
        udc = jdbc.queryForObject("INSERT INTO user_domain_certificate (organization_id, domain) VALUES (?, 'www.example.com') "
                + "RETURNING id", Long.class, org);
        credential = 7;
        configure("{\"endpoints\":[{\"host\":\"www.example.com\",\"port\":443}],\"retryMinutes\":2}");
    }

    @Test
    void aTargetWithoutTheSettingIsNotChecked() {
        jdbc.update("UPDATE cert_deployment_config SET verification = NULL WHERE organization_id = ?", org);

        service.start(deployed(NEW), org);
        run();

        assertThat(jdbc.queryForObject("SELECT count(*) FROM deployment_verification", Long.class)).isZero();
        verify(agentPublisher, never()).publishEndpointTlsProbe(any(), any());
    }

    @Test
    void theJobHasNothingToDoUntilACheckIsDue() {
        assertThat(cron.nothingToDo()).isTrue();

        service.start(deployed(NEW), org);
        assertThat(cron.nothingToDo()).isFalse();
        run();

        assertThat(cron.nothingToDo()).isTrue();
        verify(agentPublisher).publishEndpointTlsProbe(any(), any());
    }

    @Test
    void anEndpointServingTheDeployedCertificateIsVerified() {
        String deployment = deployed(NEW);
        service.start(deployment, org);
        service.start(deployment, org);
        assertThat(status(deployment)).isEqualTo("PENDING");

        run();
        EndpointTlsProbeCommand probe = lastProbe();
        assertThat(probe.getCertificateOnly()).isTrue();
        assertThat(probe.getProbes()).containsExactly(new EndpointTlsProbeCommand.Probe("0", "www.example.com", 443));
        answer(probe, served("0", NEW_AS_PROBED));
        run();

        assertThat(status(deployment)).isEqualTo("VERIFIED");
        verify(agentPublisher, times(1)).publishEndpointTlsProbe(any(), any());
        verify(notificationPublisher, never()).publish(any(), any(), any(), any());
        assertThat(jdbc.queryForObject("SELECT status FROM deployments WHERE request_id = ?", String.class, deployment))
                .isEqualTo("SUCCESS");
    }

    @Test
    void itKeepsLookingUntilTheEndpointSwitches() {
        String deployment = deployed(NEW);
        service.start(deployment, org);
        run();
        answer(lastProbe(), served("0", OLD_AS_PROBED));
        assertThat(status(deployment)).isEqualTo("PENDING");

        run();
        verify(agentPublisher, times(1)).publishEndpointTlsProbe(any(), any());
        clock.advance(DeploymentVerificationService.FIRST_RETRY);
        run();
        answer(lastProbe(), served("0", NEW_AS_PROBED));

        assertThat(status(deployment)).isEqualTo("VERIFIED");
    }

    @Test
    void anEndpointThatNeverSwitchesIsToldAboutOnceAndTheDeploymentStaysSuccessful() {
        String deployment = deployed(NEW);
        service.start(deployment, org);
        neverSwitches(OLD_AS_PROBED);
        run();
        run();

        assertThat(status(deployment)).isEqualTo("OTHER_CERTIFICATE");
        ArgumentCaptor<Map<String, Object>> details = ArgumentCaptor.captor();
        verify(notificationPublisher, times(1)).publish(eq("CERT_DEPLOYMENT_NOT_SERVED"), eq(String.valueOf(org)),
                anyString(), details.capture());
        assertThat(details.getValue()).containsEntry("domain", "www.example.com")
                .containsEntry("deploymentId", deployment).containsEntry("requestId", deployment + ":not-served");
        verify(alertService, times(1)).saveAlert(any());
        assertThat(jdbc.queryForObject("SELECT status FROM deployments WHERE request_id = ?", String.class, deployment))
                .isEqualTo("SUCCESS");
    }

    @Test
    void aNoticeThatCouldNotBeSentIsSentLater() {
        doThrow(new IllegalStateException("down")).doNothing().when(notificationPublisher).publish(any(), any(), any(), any());
        service.start(deployed(NEW), org);
        neverSwitches(OLD_AS_PROBED);

        run();
        run();
        run();

        verify(notificationPublisher, times(2)).publish(any(), any(), any(), any());
    }

    @Test
    void anUnreachableEndpointIsReportedAsThat() {
        String deployment = deployed(NEW);
        service.start(deployment, org);
        run();
        clock.advance(Duration.ofMinutes(1));
        answer(lastProbe(), "{\"endpointXref\":\"0\",\"outcome\":\"UNREACHABLE\"}");
        clock.advance(Duration.ofMinutes(2));
        run();
        answer(lastProbe(), "{\"endpointXref\":\"0\",\"outcome\":\"NO_ADDRESS\"}");

        assertThat(status(deployment)).isEqualTo("UNREACHABLE");
        assertThat(service.views(List.of(id(deployment))).get(id(deployment)).toString())
                .contains("did not resolve").doesNotContain("VERIFY_NO_ADDRESS");
    }

    @Test
    void onlyTheEndpointsNotYetVerifiedAreProbedAgain() {
        configure("{\"endpoints\":[{\"host\":\"a.example.com\",\"port\":443},"
                + "{\"host\":\"10.0.0.5\",\"port\":8443,\"serverName\":\"b.example.com\"}],\"retryMinutes\":2}");
        String deployment = deployed(NEW);
        service.start(deployment, org);
        run();
        answer(lastProbe(), served("0", NEW_AS_PROBED) + "," + served("1", OLD_AS_PROBED, "b.example.com"));
        clock.advance(Duration.ofMinutes(1));
        run();

        assertThat(lastProbe().getProbes()).containsExactly(
                new EndpointTlsProbeCommand.Probe("1", "10.0.0.5", 8443, "b.example.com"));
        answer(lastProbe(), served("1", NEW_AS_PROBED, "b.example.com"));
        assertThat(status(deployment)).isEqualTo("VERIFIED");
    }

    @Test
    void lateRepeatedAndForeignAnswersChangeNothing() {
        String deployment = deployed(NEW);
        service.start(deployment, org);
        run();
        EndpointTlsProbeCommand lost = lastProbe();
        clock.advance(DeploymentVerificationService.ANSWER_WAIT);
        run();
        EndpointTlsProbeCommand second = lastProbe();
        assertThat(second.getRequestId()).isNotEqualTo(lost.getRequestId());

        answer(lost, served("0", NEW_AS_PROBED));
        service.probed(json.readTree(body(second, served("0", NEW_AS_PROBED))), org + 1);
        assertThat(status(deployment)).isEqualTo("PENDING");

        answer(second, served("0", NEW_AS_PROBED));
        answer(second, served("0", OLD_AS_PROBED));
        assertThat(status(deployment)).isEqualTo("VERIFIED");
    }

    @Test
    void aServerThatWasDownPastTheDeadlineStillLooksOnce() {
        String deployment = deployed(NEW);
        service.start(deployment, org);
        clock.advance(Duration.ofHours(5));

        run();
        answer(lastProbe(), served("0", NEW_AS_PROBED));

        assertThat(status(deployment)).isEqualTo("VERIFIED");
    }

    @Test
    void withoutAnyAnswerTheCheckEndsAsNotChecked() {
        String deployment = deployed(NEW);
        service.start(deployment, org);
        for (int i = 0; i < 4; i++) {
            run();
            clock.advance(DeploymentVerificationService.ANSWER_WAIT);
        }

        assertThat(status(deployment)).isEqualTo("NOT_CHECKED");
        verify(notificationPublisher, times(1)).publish(any(), any(), any(), any());
    }

    @Test
    void anAgentThatDoesNotKnowTheJobOrTheServerNameIsNotAMatch() {
        String deployment = deployed(NEW);
        service.start(deployment, org);
        run();
        service.agentFailed(lastProbe().getRequestId(), org, "UNKNOWN_MESSAGE_TYPE");
        clock.advance(Duration.ofMinutes(3));
        run();
        service.agentFailed(lastProbe().getRequestId(), org, "UNKNOWN_MESSAGE_TYPE");
        assertThat(status(deployment)).isEqualTo("NOT_CHECKED");
        assertThat(service.views(List.of(id(deployment))).get(id(deployment)).get("userMessage").toString())
                .contains("too old");

        configure("{\"endpoints\":[{\"host\":\"10.0.0.5\",\"port\":443,\"serverName\":\"b.example.com\"}],\"retryMinutes\":2}");
        String named = deployed(NEW);
        service.start(named, org);
        clock.advance(Duration.ofMinutes(3));
        run();
        answer(lastProbe(), served("0", NEW_AS_PROBED));
        assertThat(status(named)).isEqualTo("NOT_CHECKED");
    }

    @Test
    void aNewerSuccessfulDeploymentReplacesAWaitingCheck() {
        String first = deployed(NEW);
        service.start(first, org);
        run();
        EndpointTlsProbeCommand firstProbe = lastProbe();

        String second = deployed("DD:" + NEW.substring(3));
        service.start(second, org);
        answer(firstProbe, served("0", NEW_AS_PROBED));

        assertThat(status(first)).isEqualTo("SUPERSEDED");
        assertThat(status(second)).isEqualTo("PENDING");
        // The first deployment's result arrives again, after the second one's.
        jdbc.update("DELETE FROM deployment_verification WHERE deployment_id = ?", id(first));
        service.start(first, org);
        assertThat(status(first)).isEqualTo("SUPERSEDED");
        assertThat(status(second)).isEqualTo("PENDING");
        verify(notificationPublisher, never()).publish(any(), any(), any(), any());
    }

    @Test
    void turningTheSettingOffStillEndsTheOlderCheck() {
        String first = deployed(NEW);
        service.start(first, org);
        jdbc.update("UPDATE cert_deployment_config SET verification = NULL WHERE organization_id = ?", org);

        service.start(deployed(NEW), org);

        assertThat(status(first)).isEqualTo("SUPERSEDED");
    }

    @Test
    void aFailedPublishLeavesTheCheckDue() {
        String deployment = deployed(NEW);
        service.start(deployment, org);
        doThrow(new IllegalStateException("queue down")).when(agentPublisher).publishEndpointTlsProbe(any(), any());

        assertThatThrownBy(() -> service.advance(jdbc.queryForObject(
                "SELECT id FROM deployment_verification", Long.class))).hasMessage("queue down");
        doNothing().when(agentPublisher).publishEndpointTlsProbe(any(), any());
        run();
        answer(lastProbe(), served("0", NEW_AS_PROBED));

        assertThat(status(deployment)).isEqualTo("VERIFIED");
    }

    @Test
    void anOrganizationWithDeploymentOffWaits() {
        when(executionPolicy.canProcessForOrg(anyString(), eq(org))).thenReturn(false);
        String deployment = deployed(NEW);
        service.start(deployment, org);

        run();

        assertThat(status(deployment)).isEqualTo("PENDING");
        verify(agentPublisher, never()).publishEndpointTlsProbe(any(), any());
    }

    @Test
    void theDelayDoublesUpToFiveMinutes() {
        assertThat(List.of(1, 2, 3, 4, 5, 60)).extracting(DeploymentVerificationService::backoff).containsExactly(
                Duration.ofSeconds(30), Duration.ofMinutes(1), Duration.ofMinutes(2), Duration.ofMinutes(4),
                Duration.ofMinutes(5), Duration.ofMinutes(5));
    }

    private void neverSwitches(String fingerprint) {
        for (int i = 0; i < 20 && jdbc.queryForObject("SELECT count(*) FROM deployment_verification "
                + "WHERE status = 'PENDING'", Long.class) > 0; i++) {
            run();
            if (jdbc.queryForObject("SELECT count(*) FROM deployment_verification WHERE request_id IS NOT NULL",
                    Long.class) > 0) {
                answer(lastProbe(), served("0", fingerprint));
            }
            clock.advance(Duration.ofSeconds(15));
        }
    }

    private void run() {
        while (cron.tryProcessOneEligible()) {
            // drains, as DrainRunner does
        }
    }

    private EndpointTlsProbeCommand lastProbe() {
        ArgumentCaptor<EndpointTlsProbeCommand> sent = ArgumentCaptor.captor();
        verify(agentPublisher, atLeast(1)).publishEndpointTlsProbe(sent.capture(), argThat(ttl ->
                ttl.compareTo(DeploymentVerificationService.ANSWER_WAIT) < 0));
        assertThat(DeploymentVerificationService.owns(sent.getValue().getRequestId())).isTrue();
        return sent.getValue();
    }

    private void answer(EndpointTlsProbeCommand probe, String results) {
        service.probed(json.readTree(body(probe, results)), org);
    }

    private static String body(EndpointTlsProbeCommand probe, String results) {
        return "{\"requestId\":\"" + probe.getRequestId() + "\",\"results\":[" + results + "]}";
    }

    private static String served(String endpoint, String fingerprint) {
        return served(endpoint, fingerprint, null);
    }

    private static String served(String endpoint, String fingerprint, String serverName) {
        return "{\"endpointXref\":\"" + endpoint + "\",\"outcome\":\"HANDSHAKE_COMPLETED\","
                + (serverName == null ? "" : "\"serverName\":\"" + serverName + "\",")
                + "\"certificates\":[{\"sha256Fingerprint\":\"" + fingerprint
                + "\",\"notAfter\":\"2027-01-30T00:00:00Z\"},{\"sha256Fingerprint\":\"ee\"}]}";
    }

    private void configure(String verification) {
        jdbc.update("DELETE FROM cert_deployment_config WHERE organization_id = ?", org);
        jdbc.update("INSERT INTO cert_deployment_config (organization_id, user_domain_cert_id, deployment_credential_id, "
                + "deployment_credential_xref, provider, verification) VALUES (?, ?, ?, 'cred-1', 'KUBERNETES_SECRETS', ?::jsonb)",
                org, udc, credential, verification);
    }

    private String deployed(String fingerprint) {
        jdbc.update("UPDATE certificates SET status = 'EXPIRED' WHERE user_domain_cert_id = ?", udc);
        String xref = jdbc.queryForObject("INSERT INTO certificates (certificate_xref, user_domain_cert_id, ca_provider, "
                + "status, fingerprint_sha256) VALUES (md5(random()::text), ?, 'LETS_ENCRYPT', 'ACTIVE', ?) "
                + "RETURNING certificate_xref", String.class, udc, fingerprint);
        return jdbc.queryForObject("INSERT INTO deployments (request_id, organization_id, certificate_xref, "
                + "user_domain_cert_id, deployment_credential_xref, target_type, flow_type, status, requested_at) VALUES "
                + "(md5(random()::text), ?, ?, ?, 'cred-1', 'KUBERNETES_SECRETS', 'MANUAL', 'SUCCESS', now()) "
                + "RETURNING request_id", String.class, org, xref, udc);
    }

    private long id(String deployment) {
        return jdbc.queryForObject("SELECT id FROM deployments WHERE request_id = ?", Long.class, deployment);
    }

    private String status(String deployment) {
        return jdbc.queryForObject("SELECT status FROM deployment_verification WHERE deployment_id = ?", String.class,
                id(deployment));
    }
}
