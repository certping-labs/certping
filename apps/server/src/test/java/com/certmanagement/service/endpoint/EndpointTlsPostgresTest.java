// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.endpoint;

import com.certmanagement.dto.pqc.EndpointTls.AddRequest;
import com.certmanagement.dto.pqc.EndpointTls.Detail;
import com.certmanagement.dto.pqc.EndpointTls.Endpoint;
import com.certmanagement.dto.pqc.EndpointTls.EndpointList;
import com.certmanagement.exception.EndpointTlsException;
import com.certmanagement.exception.ResourceNotFoundException;
import com.certmanagement.messaging.CertAgentPublisher;
import com.certmanagement.messaging.transport.AgentTokenService;
import com.certmanagement.messaging.transport.TransportProperties;
import com.certmanagement.service.FeatureFlagService;
import com.certmanagement.service.OrgTypeResolver;
import com.certmanagement.service.agent.AgentDirectoryService;
import com.certmanagement.service.audit.EndpointTlsAuditRecorder;
import com.certmanagement.dto.pqc.PqcReadinessReport.HndlRisk;
import com.certmanagement.repository.EndpointTlsCheckRepository;
import com.certmanagement.repository.EndpointTlsCheckRepository.HndlEvidence;
import com.certmanagement.service.cbom.HndlEndpoints;
import com.certmanagement.service.cbom.pqc.HndlAssessor;
import com.certmanagement.service.cbom.PqcReadinessService;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.when;

/**
 * V3 on PostgreSQL: the tables and their constraints, adding and listing targets, consuming the contract's
 * ENDPOINT_TLS_PROBE_RESPONSE, the history kept to 30, pending, organization isolation and the managed sync.
 */
@Testcontainers(disabledWithoutDocker = true)
@DataJpaTest(properties = {"spring.jpa.hibernate.ddl-auto=none", "spring.flyway.enabled=false"})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
@Import({EndpointTlsService.class, EndpointTlsStore.class, EndpointTlsViews.class, EndpointTlsProperties.class,
        PqcReadinessService.class, HndlEndpoints.class, EndpointTlsPostgresTest.Beans.class})
class EndpointTlsPostgresTest {

    @Container
    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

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

    @TestConfiguration
    static class Beans {
        @Bean
        ObjectMapper objectMapper() {
            return JsonMapper.builder().build();
        }

        @Bean
        Clock clock() {
            return Clock.systemUTC();
        }
    }

    /** The contract's sample response, verbatim but for the ids it abbreviates. */
    private static final String CONTRACT_RESPONSE = """
            {
              "organizationId": "42",
              "requestId": "etp_3f2c...",
              "results": [ {
                "endpointXref": "ept_9a1b...",
                "host": "example.com",
                "port": 443,
                "checkedAt": "2026-12-10T10:00:03Z",
                "outcome": "HANDSHAKE_COMPLETED",
                "tlsVersion": "TLS 1.3",
                "cipherSuite": "TLS_AES_256_GCM_SHA384",
                "pqKeyExchange": "ACCEPTED",
                "otherPqGroups": "NOT_TESTED",
                "tls12": { "acceptance": "REFUSED", "cipherSuite": null },
                "legacyTls": { "acceptance": "REFUSED", "cipherSuite": null },
                "chainTrust": "TRUSTED",
                "chainTruncated": false,
                "certificates": [ {
                  "subject": "CN=example.com",
                  "issuer": "CN=E7,O=Let's Encrypt,C=US",
                  "serialHex": "04ab...",
                  "notBefore": "2026-11-01T00:00:00Z",
                  "notAfter": "2027-01-30T00:00:00Z",
                  "keyAlgorithm": "ECDSA",
                  "keyBits": 384,
                  "curve": "P-384",
                  "signatureAlgorithm": "SHA384withECDSA",
                  "sha256Fingerprint": "ab12...",
                  "selfSigned": false
                } ],
                "errorCode": null,
                "errorMessage": null
              } ]
            }
            """;

    @MockitoBean private EndpointTlsAuditRecorder audit;
    @MockitoBean private CertAgentPublisher publisher;
    @MockitoBean private OrgTypeResolver orgTypes;
    @MockitoBean private AgentTokenService agentTokens;
    @MockitoBean private AgentDirectoryService agents;
    @MockitoBean private FeatureFlagService featureFlags;

    @Autowired private EndpointTlsService service;
    @Autowired private HndlEndpoints hndlEndpoints;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private EndpointTlsCheckRepository checks;
    @Autowired private ObjectMapper json;

    private long org;

    @BeforeEach
    void setUp() {
        org = organization();
        when(featureFlags.isEnabled(anyString(), anyLong())).thenReturn(true);
        when(agentTokens.hasValidToken(anyLong())).thenReturn(true);
        when(agents.anyOnline(anyLong())).thenReturn(true);
        when(orgTypes.resolve(anyLong())).thenReturn("B2B");
    }

    private long organization() {
        return jdbc.queryForObject("""
                INSERT INTO organizations (name, domain, slug, org_type, is_deleted)
                VALUES ('Org ' || md5(random()::text), md5(random()::text) || '.test',
                        'org-' || md5(random()::text), 'B2B', false)
                RETURNING id
                """, Long.class);
    }

    private String response(long organizationId, String requestId, String endpointXref, String checkedAt) {
        return CONTRACT_RESPONSE.replace("\"42\"", "\"" + organizationId + "\"")
                .replace("etp_3f2c...", requestId).replace("ept_9a1b...", endpointXref)
                .replace("2026-12-10T10:00:03Z", checkedAt);
    }

    private void consume(long organizationId, String body) {
        service.persistProbeResults(json.readTree(body), organizationId);
    }

    @Test
    void theMigrationEnforcesTheTargetsShape() {
        assertThatThrownBy(() -> jdbc.update("INSERT INTO endpoint_tls_target (endpoint_xref, organization_id, host, "
                + "source) VALUES ('ept_aaaaaaaaaaaaaaaaaaaaaaaa', ?, 'a.example.com', 'OTHER')", org))
                .isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbc.update("INSERT INTO endpoint_tls_target (endpoint_xref, organization_id, host, "
                + "source) VALUES ('ept_aaaaaaaaaaaaaaaaaaaaaaaa', ?, 'A.example.com', 'MANUAL')", org))
                .isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbc.update("INSERT INTO endpoint_tls_target (endpoint_xref, organization_id, host, "
                + "port, source) VALUES ('ept_aaaaaaaaaaaaaaaaaaaaaaaa', ?, 'a.example.com', 0, 'MANUAL')", org))
                .isInstanceOf(DataIntegrityViolationException.class);
        jdbc.update("INSERT INTO endpoint_tls_target (endpoint_xref, organization_id, host, source) "
                + "VALUES ('ept_bbbbbbbbbbbbbbbbbbbbbbbb', ?, 'b.example.com', 'MANUAL')", org);
        assertThat(jdbc.queryForObject("SELECT port FROM endpoint_tls_target WHERE organization_id = ?",
                Integer.class, org)).isEqualTo(443);
    }

    @Test
    void addedTargetsAreListed_onceEach() {
        Endpoint added = service.add(org, new AddRequest("Intranet.Corp", 8443), null);
        service.add(org, new AddRequest("a.example.com", null), null);

        EndpointList list = service.list(org);
        assertThat(list.endpoints()).extracting(Endpoint::host).containsExactly("a.example.com", "intranet.corp");
        assertThat(list.endpoints()).allSatisfy(e -> assertThat(e.lastCheck()).isNull());
        assertThat(list.summary().total()).isEqualTo(2);
        assertThat(list.summary().checked()).isZero();
        assertThat(list.summary().averageScore()).isNull();
        assertThat(added.endpointXref()).matches("^ept_[0-9a-f]{24}$");
        assertThatThrownBy(() -> service.add(org, new AddRequest("intranet.corp", 8443), null))
                .isInstanceOfSatisfying(EndpointTlsException.class,
                        e -> assertThat(e.getCode()).isEqualTo("ENDPOINT_EXISTS"));
    }

    @Test
    void theContractsSampleResponseIsStoredAndScored() {
        Endpoint target = service.add(org, new AddRequest("example.com", 443), null);

        consume(org, response(org, "etp_3f2c0a0b0c0d0e0f00112233", target.endpointXref(), "2026-12-10T10:00:03Z"));
        consume(org, response(org, "etp_3f2c0a0b0c0d0e0f00112233", target.endpointXref(), "2026-12-10T10:00:03Z"));

        EndpointList list = service.list(org);
        var last = list.endpoints().get(0).lastCheck();
        assertThat(last.checkedAt()).isEqualTo("2026-12-10T10:00:03Z");
        assertThat(last.outcome()).isEqualTo("HANDSHAKE_COMPLETED");
        assertThat(last.tlsVersion()).isEqualTo("TLS 1.3");
        assertThat(last.tls13Only()).isTrue();
        assertThat(last.keyExchange()).isEqualTo("X25519MLKEM768");
        assertThat(last.postQuantumKeyExchange()).isTrue();
        assertThat(last.certificate().quantumStatus().name()).isEqualTo("DEPRECATED_2030");
        assertThat(last.certificate().cnsa10Interim()).isTrue();
        assertThat(last.certificate().note()).startsWith("Approved for now under NSA's interim CNSA 1.0");
        assertThat(last.score()).isEqualTo(95);
        assertThat(last.grade()).isEqualTo("A+");
        assertThat(last.method()).isEqualTo("pqc-score-v1");
        assertThat(list.summary()).extracting("checked", "postQuantumKeyExchange", "tls13Only", "averageScore")
                .containsExactly(1, 1, 1, 95);

        Detail detail = service.detail(org, target.endpointXref());
        assertThat(detail.checks()).hasSize(14);
        assertThat(detail.certificates()).hasSize(1);
        assertThat(detail.certificates().get(0).path("quantumStatus").asString()).isEqualTo("DEPRECATED_2030");
        assertThat(detail.certificates().get(0).path("issuer").asString()).isEqualTo("CN=E7,O=Let's Encrypt,C=US");
        assertThat(detail.history()).hasSize(1);
        assertThat(detail.history().get(0).keyExchange()).isEqualTo("X25519MLKEM768");
        assertThat(jdbc.queryForObject("SELECT cert.value->>'serialHex' FROM endpoint_tls_check c "
                + "CROSS JOIN LATERAL jsonb_array_elements(c.result_json->'certificates') AS cert "
                + "WHERE c.organization_id = ?", String.class, org)).isEqualTo("04ab...");
    }

    @Test
    void hndlReadsTheNewestCompletedCheckOfEachTargetOfTheOrganization() {
        Endpoint classical = service.add(org, new AddRequest("classical.example.com", 443), null);
        Endpoint rsa = service.add(org, new AddRequest("rsa.example.com", 443), null);
        long other = organization();
        Endpoint foreign = service.add(other, new AddRequest("classical.example.com", 443), null);
        consume(org, response(org, "etp_%024x".formatted(1), classical.endpointXref(), "2026-12-10T10:00:00Z")
                .replace("\"pqKeyExchange\": \"ACCEPTED\"", "\"pqKeyExchange\": \"REFUSED\""));
        consume(org, response(org, "etp_%024x".formatted(2), classical.endpointXref(), "2026-12-11T10:00:00Z")
                .replace("\"outcome\": \"HANDSHAKE_COMPLETED\"", "\"outcome\": \"UNREACHABLE\""));
        consume(org, response(org, "etp_%024x".formatted(3), rsa.endpointXref(), "2026-12-10T10:00:00Z")
                .replace("\"tls12\": { \"acceptance\": \"REFUSED\", \"cipherSuite\": null }",
                        "\"tls12\": { \"acceptance\": \"ACCEPTED\", "
                                + "\"cipherSuite\": \"TLS_RSA_WITH_AES_128_GCM_SHA256\" }"));
        consume(other, response(other, "etp_%024x".formatted(4), foreign.endpointXref(), "2026-12-10T10:00:00Z"));

        assertThat(checks.findHndlEvidence(org))
                .extracting(HndlEvidence::getHost, HndlEvidence::getTlsVersion,
                        HndlEvidence::getPostQuantumKeyExchange, HndlEvidence::getTls12CipherSuite)
                .containsExactlyInAnyOrder(tuple("classical.example.com", "TLS 1.3", false, null),
                        tuple("rsa.example.com", "TLS 1.3", true, "TLS_RSA_WITH_AES_128_GCM_SHA256"));
        HndlAssessor endpoints = hndlEndpoints.forOrganization(org);
        assertThat(endpoints.assess(List.of("classical.example.com"), false, null).risk()).isEqualTo(HndlRisk.HIGH);
        assertThat(endpoints.assess(List.of("rsa.example.com"), true, "keyEncipherment").reason())
                .isEqualTo(HndlAssessor.Reason.RSA_KEY_TRANSPORT);
    }

    @Test
    void onlyTheNewest30ChecksAreKept() {
        Endpoint target = service.add(org, new AddRequest("example.com", 443), null);
        Instant first = Instant.parse("2026-12-01T00:00:00Z");
        for (int i = 0; i < 35; i++) {
            consume(org, response(org, "etp_%024x".formatted(i), target.endpointXref(),
                    first.plusSeconds(3600L * i).toString()));
        }

        Detail detail = service.detail(org, target.endpointXref());
        assertThat(detail.history()).hasSize(30);
        assertThat(detail.history().get(0).checkedAt()).isEqualTo(first.plusSeconds(3600L * 34).toString());
        assertThat(detail.history().get(29).checkedAt()).isEqualTo(first.plusSeconds(3600L * 5).toString());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM endpoint_tls_check WHERE organization_id = ?",
                Integer.class, org)).isEqualTo(30);
    }

    @Test
    void aTargetIsPendingFromCheckNowUntilItsResultArrives() {
        Endpoint target = service.add(org, new AddRequest("example.com", 443), null);
        // The audit recorder needs a transaction of its caller's (propagation MANDATORY).
        doAnswer(invocation -> {
            assertThat(TransactionSynchronizationManager.isActualTransactionActive())
                    .as("audited inside a transaction").isTrue();
            return null;
        }).when(audit).checkStarted(anyLong(), anyString(), anyInt());

        var queued = service.checkNow(org, List.of(target.endpointXref()));
        assertThat(queued.queued()).isEqualTo(1);
        assertThat(service.list(org).endpoints().get(0).pending()).isTrue();
        assertThat(service.checkNow(org, null).queued()).as("already pending").isZero();

        consume(org, response(org, queued.requestIds().get(0), target.endpointXref(), "2026-12-10T10:00:03Z"));
        assertThat(service.list(org).endpoints().get(0).pending()).isFalse();
    }

    @Test
    void anAgentErrorEndsPendingAndShowsItsCodeUntilTheNextResult() {
        Endpoint target = service.add(org, new AddRequest("old-agent.example.com", 443), null);
        String request = service.checkNow(org, List.of(target.endpointXref())).requestIds().get(0);

        service.agentFailed(org, request, "UNKNOWN_MESSAGE_TYPE");
        Endpoint failed = service.list(org).endpoints().get(0);
        assertThat(failed.pending()).isFalse();
        assertThat(failed.agentError()).isEqualTo("UNKNOWN_MESSAGE_TYPE");

        String again = service.checkNow(org, List.of(target.endpointXref())).requestIds().get(0);
        assertThat(service.list(org).endpoints().get(0).agentError()).as("cleared by the new check").isNull();
        consume(org, response(org, again, target.endpointXref(), "2026-12-10T10:00:05Z"));
        assertThat(service.list(org).endpoints().get(0).agentError()).isNull();
    }

    @Test
    void aLateResultOfAnEarlierRequestLeavesTheNewerOnePending() {
        Endpoint target = service.add(org, new AddRequest("late.example.com", 443), null);
        String first = service.checkNow(org, List.of(target.endpointXref())).requestIds().get(0);
        jdbc.update("UPDATE endpoint_tls_target SET pending_until = now() - interval '1 minute' WHERE endpoint_xref = ?",
                target.endpointXref());
        String second = service.checkNow(org, List.of(target.endpointXref())).requestIds().get(0);

        consume(org, response(org, first, target.endpointXref(), "2026-12-10T10:00:03Z"));
        assertThat(service.list(org).endpoints().get(0).pending()).as("still waiting for the second").isTrue();

        consume(org, response(org, second, target.endpointXref(), "2026-12-10T10:00:04Z"));
        assertThat(service.list(org).endpoints().get(0).pending()).isFalse();
    }

    @Test
    void aHostTheAgentDidNotProbeStopsPendingWithoutACheck() {
        Endpoint target = service.add(org, new AddRequest("skipped.example.com", 443), null);
        String request = service.checkNow(org, List.of(target.endpointXref())).requestIds().get(0);

        consume(org, """
                {"organizationId":"%d","requestId":"%s","results":[{"endpointXref":"%s","host":"skipped.example.com",
                 "port":443,"checkedAt":"2026-12-10T10:00:03Z","outcome":"NOT_PROBED","errorCode":"PROBE_TIMEOUT"}]}
                """.formatted(org, request, target.endpointXref()));

        Endpoint shown = service.list(org).endpoints().get(0);
        assertThat(shown.pending()).isFalse();
        assertThat(shown.lastCheck()).isNull();
    }

    @Test
    void anotherOrganizationsTargetIsNeitherReadNorWritten() {
        Endpoint theirs = service.add(org, new AddRequest("example.com", 443), null);
        long other = organization();

        consume(other, response(other, "etp_00000000000000000000000a", theirs.endpointXref(), "2026-12-10T10:00:03Z"));

        assertThat(service.list(org).endpoints().get(0).lastCheck()).isNull();
        assertThatThrownBy(() -> service.detail(other, theirs.endpointXref()))
                .isInstanceOf(ResourceNotFoundException.class);
        assertThatThrownBy(() -> service.checkNow(other, List.of(theirs.endpointXref())))
                .isInstanceOf(ResourceNotFoundException.class);
        assertThat(service.list(other).endpoints()).isEmpty();
    }

    @Test
    void theManagedSyncFollowsCurrentManagedCertificates() {
        long udc = jdbc.queryForObject("INSERT INTO user_domain_certificate (organization_id, domain) "
                + "VALUES (?, 'Shop.Example.com') RETURNING id", Long.class, org);
        jdbc.update("INSERT INTO certificates (certificate_xref, user_domain_cert_id, ca_provider, status, san_domains) "
                + "VALUES (md5(random()::text), ?, 'LETS_ENCRYPT', 'ACTIVE', ARRAY['www.example.com', '*.example.com'])",
                udc);
        long expiredUdc = jdbc.queryForObject("INSERT INTO user_domain_certificate (organization_id, domain) "
                + "VALUES (?, 'old.example.com') RETURNING id", Long.class, org);
        jdbc.update("INSERT INTO certificates (certificate_xref, user_domain_cert_id, ca_provider, status) "
                + "VALUES (md5(random()::text), ?, 'LETS_ENCRYPT', 'EXPIRED')", expiredUdc);
        jdbc.update("INSERT INTO endpoint_tls_target (endpoint_xref, organization_id, host, source) "
                + "VALUES ('ept_cccccccccccccccccccccccc', ?, 'old.example.com', 'MANAGED')", org);
        service.add(org, new AddRequest("www.example.com", 443), null);

        service.syncManaged(org);
        service.syncManaged(org);

        assertThat(service.list(org).endpoints()).extracting(Endpoint::host, Endpoint::source).containsExactly(
                tuple("shop.example.com", "MANAGED"),
                tuple("www.example.com", "MANUAL"));
        assertThat(new EndpointTlsStore(new NamedParameterJdbcTemplate(jdbc))
                .organizationsToRecheck()).contains(org);
    }

    @Test
    void theDailyRecheckSkipsTargetsQueuedRecently() {
        Endpoint target = service.add(org, new AddRequest("example.com", 443), null);

        assertThat(service.queueDaily(org)).isEqualTo(1);
        assertThat(service.queueDaily(org)).as("a second replica's run").isZero();
        assertThat(service.checkNow(org, List.of(target.endpointXref())).queued()).as("still pending").isZero();
    }

    @Test
    void anAgentTokenNeitherRevokedNorExpiredIsAnAgent() {
        AgentTokenService tokens = new AgentTokenService(jdbc, new TransportProperties());
        assertThat(tokens.hasValidToken(org)).isFalse();

        jdbc.update("INSERT INTO agent_tokens (organization_id, name, token_hash, token_prefix, revoked_at) "
                + "VALUES (?, 'old', repeat('a', 64), 'cpa_a', now())", org);
        assertThat(tokens.hasValidToken(org)).isFalse();
        jdbc.update("INSERT INTO agent_tokens (organization_id, name, token_hash, token_prefix) "
                + "VALUES (?, 'live', repeat('b', 64), 'cpa_b')", org);
        assertThat(tokens.hasValidToken(org)).isTrue();
    }
}
