// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.policy;

import com.certmanagement.dto.pqc.CryptoPolicy.CreateRequest;
import com.certmanagement.dto.pqc.CryptoPolicy.EvaluationResult;
import com.certmanagement.dto.pqc.CryptoPolicy.PresetResult;
import com.certmanagement.dto.pqc.CryptoPolicy.Rule;
import com.certmanagement.dto.pqc.CryptoPolicy.UpdateRequest;
import com.certmanagement.dto.pqc.CryptoPolicy.Violation;
import com.certmanagement.enums.AlertSeverity;
import com.certmanagement.exception.BadRequestException;
import com.certmanagement.exception.ResourceNotFoundException;
import com.certmanagement.exception.SqlStates;
import com.certmanagement.service.AlertService;
import com.certmanagement.service.audit.CryptoPolicyAuditRecorder;
import com.certmanagement.service.audit.MonitoringAuditRecorder;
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
import org.springframework.data.domain.PageRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

/**
 * V6 on PostgreSQL: rules over managed and discovered certificates and endpoint checks, violations recorded
 * once per asset, one alert per rule with new violations, quiet re-evaluation, clearing, the unreachable
 * endpoint that keeps its violation, the CNSA 2.0 preset and organization isolation.
 */
@Testcontainers(disabledWithoutDocker = true)
@DataJpaTest(properties = {"spring.jpa.hibernate.ddl-auto=none", "spring.flyway.enabled=false"})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
@Import({CryptoPolicyService.class, CryptoPolicyStore.class, CryptoPolicyEvaluator.class, AlertService.class,
        CryptoPolicyPostgresTest.Beans.class})
class CryptoPolicyPostgresTest {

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

    @MockitoBean private CryptoPolicyAuditRecorder audit;
    @MockitoBean private MonitoringAuditRecorder monitoringAudit;

    @Autowired private CryptoPolicyService service;
    @Autowired private CryptoPolicyEvaluator evaluator;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private TransactionTemplate transactions;

    private long org;

    @BeforeEach
    void organization() {
        org = newOrganization();
    }

    @Test
    void migration_constrainsRulesAndViolations() {
        assertThatThrownBy(() -> jdbc.update("INSERT INTO crypto_policy_rule (rule_xref, organization_id, kind) "
                + "VALUES ('bad', ?, 'CERT_MIN_KEY_SIZE')", org)).isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbc.update("INSERT INTO crypto_policy_rule (rule_xref, organization_id, kind, "
                + "severity) VALUES ('cpr_aaaaaaaaaaaaaaaaaaaaaaaa', ?, 'CERT_MIN_KEY_SIZE', 'LOUD')", org))
                .isInstanceOf(DataIntegrityViolationException.class);
        long rule = jdbc.queryForObject("INSERT INTO crypto_policy_rule (rule_xref, organization_id, kind) "
                + "VALUES ('cpr_aaaaaaaaaaaaaaaaaaaaaaaa', ?, 'CERT_MIN_KEY_SIZE') RETURNING id", Long.class, org);
        assertThatThrownBy(() -> jdbc.update("INSERT INTO crypto_policy_violation (rule_id, organization_id, "
                + "asset_type, asset_ref, detail, first_seen_at, last_seen_at) VALUES (?, ?, 'HOST', 'x', 'd', now(), "
                + "now())", rule, org)).isInstanceOf(DataIntegrityViolationException.class);
        jdbc.update("INSERT INTO crypto_policy_violation (rule_id, organization_id, asset_type, asset_ref, detail, "
                + "first_seen_at, last_seen_at) VALUES (?, ?, 'ENDPOINT', 'x', 'd', now(), now())", rule, org);

        jdbc.update("DELETE FROM crypto_policy_rule WHERE id = ?", rule);

        assertThat(jdbc.queryForObject("SELECT count(*) FROM crypto_policy_violation WHERE organization_id = ?",
                Long.class, org)).isZero();
    }

    @Test
    void certificateRule_flagsManagedDiscoveredAndIot_alertsOnce_andClearsWhenFixed() {
        String weak = managedCert("weak.example.com", "RSA", 2048);
        managedCert("strong.example.com", "RSA", 4096);
        managedCert("ec.example.com", "EC", 256);
        discoveredCert("arn:aws:acm:cert/1", "legacy.example.com", "RSA_2048");
        iotCert("device-rsa", 2048);

        Rule rule = service.add(org, new CreateRequest(CryptoPolicyRuleKind.CERT_MIN_KEY_SIZE,
                CryptoPolicyParams.minKeySize("RSA", 3072), AlertSeverity.CRITICAL), 7);
        EvaluationResult first = evaluator.evaluate(org);

        assertThat(first).isEqualTo(new EvaluationResult(true, 3, 3));
        assertThat(violations(null)).extracting(Violation::assetType, Violation::assetName, Violation::detail)
                .containsExactly(tuple("IOT", "device-rsa", "RSA 2048-bit key"), tuple("DISCOVERED", "legacy.example.com", "RSA 2048-bit key"),
                        tuple("CERTIFICATE", "weak.example.com", "RSA 2048-bit key"));
        assertThat(alerts()).singleElement().satisfies(alert -> {
            assertThat(alert.type()).isEqualTo("CRYPTO_POLICY_VIOLATION");
            assertThat(alert.severity()).isEqualTo("CRITICAL");
            assertThat(alert.message()).isEqualTo("Crypto policy \"RSA keys of at least 3072 bits\": 3 new "
                    + "violations: weak.example.com, legacy.example.com, device-rsa.");
        });
        assertThat(service.list(org).rules()).singleElement().extracting(Rule::violations).isEqualTo(3L);

        assertThat(evaluator.evaluate(org)).isEqualTo(new EvaluationResult(true, 0, 3));
        assertThat(alerts()).hasSize(1);

        jdbc.update("UPDATE certificates SET key_size = 3072 WHERE certificate_xref = ?", weak);
        assertThat(evaluator.evaluate(org)).isEqualTo(new EvaluationResult(true, 0, 2));
        assertThat(violations(rule.ruleXref())).extracting(Violation::assetName)
                .containsExactly("device-rsa", "legacy.example.com");

        jdbc.update("UPDATE certificates SET key_size = 2048 WHERE certificate_xref = ?", weak);
        assertThat(evaluator.evaluate(org).newViolations()).isEqualTo(1);
        assertThat(alerts()).hasSize(2).first().extracting(AlertRow::message).isEqualTo(
                "Crypto policy \"RSA keys of at least 3072 bits\": 1 new violation: weak.example.com.");
    }

    @Test
    void endpointRule_judgesTheLastCompletedCheck_andAnUnreachableHostKeepsItsViolation() {
        long target = endpoint("api.example.com");
        endpointCheck(target, "r1", "HANDSHAKE_COMPLETED", "REFUSED");

        Rule rule = service.add(org, new CreateRequest(CryptoPolicyRuleKind.ENDPOINT_PQ_KEY_EXCHANGE,
                CryptoPolicyParams.minimum("HYBRID"), null), null);
        evaluator.evaluate(org);

        assertThat(violations(null)).extracting(Violation::assetType, Violation::assetName, Violation::detail,
                Violation::severity).containsExactly(tuple("ENDPOINT", "api.example.com:443",
                "Accepts no post-quantum hybrid key exchange", AlertSeverity.WARNING));
        assertThat(alerts()).hasSize(1);

        endpointCheck(target, "r2", "UNREACHABLE", null);
        assertThat(evaluator.evaluate(org)).isEqualTo(new EvaluationResult(true, 0, 1));

        service.add(org, new CreateRequest(CryptoPolicyRuleKind.ENDPOINT_MIN_TLS_VERSION,
                CryptoPolicyParams.minimum("TLS 1.3"), null), null);
        service.update(org, rule.ruleXref(), new UpdateRequest(false, null));
        assertThat(evaluator.evaluate(org)).isEqualTo(new EvaluationResult(true, 0, 0));
        service.update(org, rule.ruleXref(), new UpdateRequest(true, null));
        assertThat(evaluator.evaluate(org)).isEqualTo(new EvaluationResult(true, 0, 0));

        endpointCheck(target, "r3", "HANDSHAKE_COMPLETED", "ACCEPTED");
        assertThat(evaluator.evaluate(org)).isEqualTo(new EvaluationResult(true, 0, 0));
        assertThat(alerts()).hasSize(1);
    }

    @Test
    void disabledOrDeletedRule_hasNoViolations() {
        managedCert("weak.example.com", "RSA", 2048);
        Rule rule = service.add(org, new CreateRequest(CryptoPolicyRuleKind.CERT_MIN_KEY_SIZE,
                CryptoPolicyParams.minKeySize("RSA", 3072), null), null);
        evaluator.evaluate(org);

        Rule off = service.update(org, rule.ruleXref(), new UpdateRequest(false, AlertSeverity.INFO));
        evaluator.evaluate(org);

        assertThat(off.enabled()).isFalse();
        assertThat(off.severity()).isEqualTo(AlertSeverity.INFO);
        assertThat(violations(null)).isEmpty();

        service.update(org, rule.ruleXref(), new UpdateRequest(true, null));
        assertThat(evaluator.evaluate(org).newViolations()).isEqualTo(1);
        service.delete(org, rule.ruleXref());
        assertThat(violations(null)).isEmpty();
        assertThatThrownBy(() -> service.delete(org, rule.ruleXref())).isInstanceOf(ResourceNotFoundException.class);
    }

    @Test
    void add_refusesADuplicate() {
        CreateRequest request = new CreateRequest(CryptoPolicyRuleKind.ENDPOINT_MIN_GRADE,
                CryptoPolicyParams.minimum("A"), null);
        service.add(org, request, null);

        assertThatThrownBy(() -> service.add(org, request, null)).isInstanceOf(BadRequestException.class)
                .hasMessage("This rule exists already.");
    }

    @Test
    void cnsaPreset_addsItsRulesOnce_andMostAssetsFailIt() {
        managedCert("ec.example.com", "EC", 256);
        long target = endpoint("api.example.com");
        endpointCheck(target, "r1", "HANDSHAKE_COMPLETED", "ACCEPTED");

        PresetResult first = service.applyPreset(org, CryptoPolicyPreset.CNSA_2_0, null);
        PresetResult again = service.applyPreset(org, CryptoPolicyPreset.CNSA_2_0, null);
        evaluator.evaluate(org);

        assertThat(first.added()).isEqualTo(5);
        assertThat(again.added()).isZero();
        assertThat(service.list(org).rules()).hasSize(5).allSatisfy(r -> assertThat(r.preset()).isEqualTo("CNSA_2_0"));
        assertThat(violations(null)).extracting(Violation::assetName, Violation::detail).containsExactlyInAnyOrder(
                tuple("api.example.com:443", "Negotiated TLS_AES_128_GCM_SHA256"),
                tuple("ec.example.com", "ECDSA P-256 key"),
                tuple("ec.example.com", "Signed with SHA256withECDSA"),
                tuple("ec.example.com", "Signed with SHA-256"));
        assertThat(alerts()).hasSize(4);
    }

    @Test
    void organizations_areIsolated() {
        managedCert("weak.example.com", "RSA", 2048);
        service.add(org, new CreateRequest(CryptoPolicyRuleKind.CERT_MIN_KEY_SIZE,
                CryptoPolicyParams.minKeySize("RSA", 3072), null), null);
        long other = newOrganization();
        Rule foreign = service.add(other, new CreateRequest(CryptoPolicyRuleKind.CERT_MIN_KEY_SIZE,
                CryptoPolicyParams.minKeySize("RSA", 3072), null), null);

        evaluator.evaluate(org);
        evaluator.evaluate(other);

        assertThat(service.violations(other, null, null, PageRequest.of(0, 10))).isEmpty();
        assertThat(violations(null)).hasSize(1);
        assertThatThrownBy(() -> service.update(org, foreign.ruleXref(), new UpdateRequest(false, null)))
                .isInstanceOf(ResourceNotFoundException.class);
    }

    @Test
    void evaluation_skipsAnOrganizationAnotherOneIsEvaluating() throws Exception {
        AtomicReference<EvaluationResult> concurrent = new AtomicReference<>();
        transactions.executeWithoutResult(status -> {
            jdbc.queryForObject("SELECT pg_advisory_xact_lock(?, ?)", Object.class, 0x43505059, (int) org);
            Thread other = new Thread(() -> concurrent.set(evaluator.evaluate(org)));
            other.start();
            try {
                other.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });

        assertThat(concurrent.get().ran()).isFalse();
        assertThat(evaluator.evaluate(org).ran()).isTrue();
    }

    @Test
    void ruleChange_waitsForARunningEvaluation_thenGivesUp() {
        Rule rule = service.add(org, new CreateRequest(CryptoPolicyRuleKind.CERT_MIN_KEY_SIZE,
                CryptoPolicyParams.minKeySize("RSA", 3072), null), null);
        AtomicReference<Throwable> refused = new AtomicReference<>();
        transactions.executeWithoutResult(status -> {
            jdbc.queryForObject("SELECT pg_advisory_xact_lock(?, ?)::text", String.class, 0x43505059, (int) org);
            Thread other = new Thread(() -> {
                try {
                    service.delete(org, rule.ruleXref());
                } catch (Throwable e) {
                    refused.set(e);
                }
            });
            other.start();
            try {
                other.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });

        assertThat(SqlStates.isLockNotAvailable(refused.get())).isTrue();
        assertThat(service.list(org).rules()).hasSize(1);
        service.delete(org, rule.ruleXref());
        assertThat(service.list(org).rules()).isEmpty();
    }

    @Test
    void longAssetName_isClippedInTheAlert_notAbortingTheEvaluation() {
        String subjectDn = "CN=" + "a".repeat(297);
        jdbc.update("INSERT INTO discovered_cert (organization_id, request_id, target_type, resource_id, subject_dn, "
                + "key_algorithm, signature_algorithm, inventory_status) VALUES (?, 'req', 'AWS_ACM', 'arn:long', ?, "
                + "'RSA_2048', 'SHA256WITHRSA', 'PRESENT')", org, subjectDn);
        service.add(org, new CreateRequest(CryptoPolicyRuleKind.CERT_MIN_KEY_SIZE,
                CryptoPolicyParams.minKeySize("RSA", 3072), null), null);

        assertThat(evaluator.evaluate(org)).isEqualTo(new EvaluationResult(true, 1, 1));
        assertThat(violations(null)).extracting(Violation::assetName).containsExactly(subjectDn);
        assertThat(jdbc.queryForObject("SELECT char_length(domain) FROM alert WHERE organization_id = ?",
                Integer.class, org)).isEqualTo(255);
    }

    private List<Violation> violations(String ruleXref) {
        return service.violations(org, ruleXref, null, PageRequest.of(0, 50)).getContent();
    }

    @Test
    void certificateRule_readsEveryFailingCertificateAcrossPages() {
        int perInventory = CryptoPolicyEvaluator.PAGE + 1;
        for (int i = 0; i < perInventory; i++) {
            managedCert("weak-" + i + ".example.com", "RSA", 2048);
            discoveredCert("arn:aws:acm:cert/" + i, "legacy-" + i + ".example.com", "RSA_2048");
            iotCert("device-" + i, 2048);
            if (i % 100 == 0) {
                managedCert("strong-" + i + ".example.com", "RSA", 4096);
            }
        }

        service.add(org, new CreateRequest(CryptoPolicyRuleKind.CERT_MIN_KEY_SIZE,
                CryptoPolicyParams.minKeySize("RSA", 3072), null), null);

        assertThat(evaluator.evaluate(org)).isEqualTo(new EvaluationResult(true, 3 * perInventory, 3L * perInventory));
        assertThat(jdbc.queryForObject("SELECT count(DISTINCT asset_ref) FROM crypto_policy_violation "
                + "WHERE organization_id = ? AND asset_type = 'CERTIFICATE'", Long.class, org))
                .isEqualTo(perInventory);
        assertThat(evaluator.evaluate(org)).isEqualTo(new EvaluationResult(true, 0, 3L * perInventory));
    }

    private record AlertRow(String type, String severity, String message) {
    }

    private List<AlertRow> alerts() {
        return jdbc.query("SELECT alert_type, severity, message FROM alert WHERE organization_id = ? ORDER BY id DESC",
                (rs, i) -> new AlertRow(rs.getString(1), rs.getString(2), rs.getString(3)), org);
    }

    private long newOrganization() {
        return jdbc.queryForObject("""
                INSERT INTO organizations (name, domain, slug, org_type, is_deleted)
                VALUES ('Org ' || md5(random()::text), md5(random()::text) || '.test',
                        'org-' || md5(random()::text), 'B2B', false)
                RETURNING id
                """, Long.class);
    }

    private String managedCert(String domain, String algorithm, int keySize) {
        long udc = jdbc.queryForObject("INSERT INTO user_domain_certificate (organization_id, domain) VALUES (?, ?) "
                + "RETURNING id", Long.class, org, domain);
        String xref = jdbc.queryForObject("INSERT INTO certificates (certificate_xref, user_domain_cert_id, "
                + "ca_provider, status, public_key_algorithm, key_size, signature_algorithm) VALUES (md5(random()::text), "
                + "?, 'LETS_ENCRYPT', 'ACTIVE', ?, ?, ?) RETURNING certificate_xref", String.class, udc, algorithm,
                keySize, "EC".equals(algorithm) ? "SHA256withECDSA" : "SHA256withRSA");
        jdbc.update("INSERT INTO certificate_crypto_metadata (certificate_xref, common_name, curve_name) "
                + "VALUES (?, ?, ?)", xref, domain, "EC".equals(algorithm) ? "secp256r1" : null);
        return xref;
    }

    private void discoveredCert(String resourceId, String domain, String keyAlgorithm) {
        jdbc.update("INSERT INTO discovered_cert (organization_id, request_id, target_type, resource_id, domain, "
                + "key_algorithm, signature_algorithm, inventory_status) VALUES (?, 'req', 'AWS_ACM', ?, ?, ?, "
                + "'SHA256WITHRSA', 'PRESENT')", org, resourceId, domain, keyAlgorithm);
    }

    private void iotCert(String commonName, int keySize) {
        long source = jdbc.queryForObject("INSERT INTO iot_device_source (source_xref, organization_id, provider, "
                + "source_category, connection_profile_ref, display_name, first_advertised_at, last_advertised_at) "
                + "VALUES ('src_' || md5(random()::text), ?, 'INTUNE', 'ENDPOINT_MANAGEMENT', 'profile-' || md5(random()::text), 'Intune', "
                + "now(), now()) RETURNING id", Long.class, org);
        long enrollment = jdbc.queryForObject("INSERT INTO iot_certificate_enrollment (enrollment_xref, "
                + "organization_id, device_source_id, endpoint_id, transaction_id, profile_resolution_status, "
                + "enrollment_type, device_match_status, status, requested_at) VALUES ('enr_' || md5(random()::text), "
                + "?, ?, 'endpoint', md5(random()::text), 'NOT_FOUND', 'INITIAL', 'NOT_ASSERTED', 'ISSUED', now()) "
                + "RETURNING id", Long.class, org, source);
        jdbc.update("INSERT INTO iot_device_certificate (certificate_xref, enrollment_id, organization_id, "
                + "device_source_id, ca_provider, issuer_dn, serial_number, subject_dn, common_name, fingerprint_sha1, "
                + "fingerprint_sha256, valid_from, valid_to, signature_algorithm, public_key_algorithm, key_size, "
                + "is_ca, status, renewal_state, issued_at) VALUES ('iotc_' || md5(random()::text), ?, ?, ?, 'INTUNE', "
                + "'CN=Device CA', md5(random()::text), ?, ?, substr(md5(random()::text) || md5(random()::text), 1, "
                + "40), md5(random()::text) || md5(random()::text), now(), now() + interval '365 days', "
                + "'SHA256withRSA', 'RSA', ?, false, 'ISSUED', 'NONE', now())", enrollment, org, source,
                "CN=" + commonName, commonName, keySize);
    }

    private long endpoint(String host) {
        return jdbc.queryForObject("INSERT INTO endpoint_tls_target (endpoint_xref, organization_id, host, source) "
                + "VALUES ('ept_' || substr(md5(random()::text), 1, 24), ?, ?, 'MANUAL') RETURNING id", Long.class,
                org, host);
    }

    private void endpointCheck(long target, String requestId, String outcome, String pqKeyExchange) {
        String result = """
                {"outcome": "%s", "tlsVersion": "TLS 1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256",
                 "pqKeyExchange": %s, "otherPqGroups": "REFUSED",
                 "tls12": {"acceptance": "REFUSED"}, "legacyTls": {"acceptance": "REFUSED"}}
                """.formatted(outcome, pqKeyExchange == null ? "null" : "\"" + pqKeyExchange + "\"");
        jdbc.update("INSERT INTO endpoint_tls_check (target_id, organization_id, request_id, checked_at, outcome, "
                + "tls_version, grade, result_json) VALUES (?, ?, ?, now() + (SELECT count(*) FROM endpoint_tls_check) "
                + "* interval '1 second', ?, 'TLS 1.3', 'A', ?::jsonb)", target, org, requestId, outcome, result);
    }
}
