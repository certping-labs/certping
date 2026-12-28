// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cert;

import com.certmanagement.dto.cert.ConvertToAutomatedRequest;
import com.certmanagement.dto.cert.IssueManualRequest;
import com.certmanagement.entity.CertificateEntity;
import com.certmanagement.entity.CredentialReferenceEntity;
import com.certmanagement.entity.DomainCredentialConfigEntity;
import com.certmanagement.entity.RenewalScheduleEntity;
import com.certmanagement.enums.CaProvider;
import com.certmanagement.messaging.CertAgentPublisher;
import com.certmanagement.messaging.NotificationPublisher;
import com.certmanagement.repository.CertDeploymentConfigRepository;
import com.certmanagement.repository.CertificateRepository;
import com.certmanagement.repository.DomainCredentialConfigRepository;
import com.certmanagement.repository.UserDomainCertRepository;
import com.certmanagement.repository.lifecycle.CertificateLifecycleRepository;
import com.certmanagement.service.AlertService;
import com.certmanagement.service.FeatureFlagService;
import com.certmanagement.service.IssuanceKeyTypeResolver;
import com.certmanagement.service.OrgTypeResolver;
import com.certmanagement.service.audit.CertificateAuditRecorder;
import com.certmanagement.service.audit.CredentialAuditRecorder;
import com.certmanagement.service.deployment.CertDeploymentConfigService;
import com.certmanagement.service.deployment.KubernetesDeploymentConfigResolver;
import com.certmanagement.service.deployment.KubernetesNamespaceNameValidator;
import com.certmanagement.service.deployment.KubernetesSecretNameValidator;
import com.certmanagement.service.deployment.config.DeploymentResultMergerRegistry;
import com.certmanagement.service.deployment.config.DeploymentTargetsValidatorRegistry;
import com.certmanagement.service.deployment.verification.DeploymentVerificationCron;
import com.certmanagement.service.deployment.verification.DeploymentVerificationService;
import com.certmanagement.service.lifecycle.FeatureLifecycleLock;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.FilterType;
import org.springframework.context.annotation.Import;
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
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * On PostgreSQL: a target that leaves a certificate's list loses its endpoint check, and only that. The check that is
 * waiting for that target, or for a certificate or domain that is deleted, ends without a notice.
 */
@Testcontainers(disabledWithoutDocker = true)
@DataJpaTest(properties = {"spring.jpa.hibernate.ddl-auto=none", "spring.flyway.enabled=false"})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
@Import({DomainCredentialConfigService.class, CertDeploymentConfigService.class, CertPersistenceService.class,
        CertConversionService.class, CertManualIssuanceService.class, CertificateLifecycleRepository.class,
        CertificateStatusValidator.class, RemovedTargetVerificationPostgresTest.Beans.class})
@ComponentScan(basePackageClasses = DeploymentVerificationService.class,
        excludeFilters = @ComponentScan.Filter(type = FilterType.REGEX, pattern = ".*Test\\$.*"))
class RemovedTargetVerificationPostgresTest {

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
            return JsonMapper.builderWithJackson2Defaults().build();
        }

        @Bean
        Clock clock() {
            return Clock.systemUTC();
        }
    }

    @MockitoBean private CredentialReferenceService credentials;
    @MockitoBean private FeatureLifecycleLock featureLifecycleLock;
    @MockitoBean private CredentialAuditRecorder credentialAudit;
    @MockitoBean private OrgTypeResolver orgTypeResolver;
    @MockitoBean private CertificateFeatureLocks certificateFeatureLocks;
    @MockitoBean private CertificateAuditRecorder certificateAudit;
    @MockitoBean private CertIssuanceService issuanceService;
    @MockitoBean private KubernetesDeploymentConfigResolver kubernetesDeploymentConfigResolver;
    @MockitoBean private KubernetesNamespaceNameValidator namespaceNameValidator;
    @MockitoBean private KubernetesSecretNameValidator secretNameValidator;
    @MockitoBean private DeploymentResultMergerRegistry resultMergerRegistry;
    @MockitoBean private DeploymentTargetsValidatorRegistry targetsValidatorRegistry;
    @MockitoBean private CertAgentPublisher publisher;
    @MockitoBean private IssuanceKeyTypeResolver issuanceKeyTypeResolver;
    @MockitoBean private AlertService alertService;
    @MockitoBean private NotificationPublisher notificationPublisher;
    @MockitoBean private FeatureFlagService featureFlags;

    @Autowired private DomainCredentialConfigService configService;
    @Autowired private CertPersistenceService persistence;
    @Autowired private CertConversionService conversion;
    @Autowired private CertManualIssuanceService manualIssuance;
    @Autowired private CertificateLifecycleRepository lifecycle;
    @Autowired private CertificateRepository certificates;
    @Autowired private DomainCredentialConfigRepository configs;
    @Autowired private UserDomainCertRepository domains;
    @Autowired private CertDeploymentConfigRepository deploymentConfigs;
    @Autowired private DeploymentVerificationService verification;
    @Autowired private DeploymentVerificationCron verificationJob;
    @Autowired private TransactionTemplate transaction;
    @Autowired private JdbcTemplate jdbc;

    private long org;
    private long udc;
    private String certXref;

    @BeforeEach
    void aCertificateWithTwoCheckedTargets() {
        org = jdbc.queryForObject("INSERT INTO organizations (name, domain, slug, org_type, is_deleted) VALUES "
                + "('Org ' || md5(random()::text), md5(random()::text) || '.test', 'org-' || md5(random()::text), 'B2B', false) "
                + "RETURNING id", Long.class);
        udc = jdbc.queryForObject("INSERT INTO user_domain_certificate (organization_id, domain) VALUES (?, 'www.example.com') "
                + "RETURNING id", Long.class, org);
        jdbc.update("INSERT INTO domain_credential_config (user_domain_cert_id, dns_config, deployment_targets) VALUES "
                + "(?, '{\"example.com\":\"cred-dns\"}', '[\"cred-kept\",\"cred-dropped\"]')", udc);
        certXref = jdbc.queryForObject("INSERT INTO certificates (certificate_xref, user_domain_cert_id, ca_provider, "
                + "status, valid_from, valid_to, cert_secret_handle, fingerprint_sha256) VALUES "
                + "('cert-' || md5(random()::text), ?, 'LETS_ENCRYPT', 'ACTIVE', now(), now() + interval '90 days', "
                + "'handle', 'AA') RETURNING certificate_xref",
                String.class, udc);
        for (String target : List.of("cred-kept", "cred-dropped")) {
            jdbc.update("INSERT INTO cert_deployment_config (organization_id, user_domain_cert_id, "
                    + "deployment_credential_id, deployment_credential_xref, provider, config, verification) VALUES "
                    + "(?, ?, ?, ?, 'AZURE_KV', '{\"targets\":{\"name\":\"www\"}}', "
                    + "'{\"endpoints\":[{\"host\":\"www.example.com\",\"port\":443}],\"retryMinutes\":2}')",
                    org, udc, target.length(), target);
            jdbc.update("INSERT INTO deployments (request_id, organization_id, certificate_xref, user_domain_cert_id, "
                    + "deployment_credential_xref, target_type, flow_type, status, requested_at) VALUES "
                    + "(?, ?, ?, ?, ?, 'AZURE_KV', 'MANUAL', 'SUCCESS', now())", certXref + target, org, certXref, udc, target);
            verification.start(certXref + target, org);
        }
        when(featureFlags.isEnabled(anyString(), anyLong())).thenReturn(true);
        when(orgTypeResolver.resolve(anyLong())).thenReturn("B2B");
        when(credentials.getByXref(anyLong(), anyString())).thenAnswer(call -> {
            String xref = call.getArgument(1);
            boolean dns = xref.equals("cred-dns");
            return CredentialReferenceEntity.builder().id((long) xref.length()).credentialXref(xref)
                    .type(dns ? "DNS" : "DEPLOYMENT").provider(dns ? "CLOUDFLARE" : "AZURE_KV").status("ACTIVE").build();
        });
    }

    @Test
    void removedFromTheCertificate() {
        configService.removeDeploymentTarget(org, "www.example.com", "cred-dropped");

        assertOnlyTheDroppedTargetIsUnchecked();
    }

    @Test
    void leftOutOfANewIssuance() {
        jdbc.update("UPDATE certificates SET status = 'EXPIRED' WHERE certificate_xref = ?", certXref);

        transaction.executeWithoutResult(tx -> persistence.persistIssuance(certificate("PENDING"),
                DomainCredentialConfigEntity.builder().userDomainCertId(udc).dnsConfig(Map.of("example.com", "cred-dns"))
                        .deploymentTargets(List.of("cred-kept")).build(),
                RenewalScheduleEntity.builder().certificateXref(certXref + "-new").caProvider(CaProvider.LETS_ENCRYPT)
                        .validTo(OffsetDateTime.now()).renewalEligibleAt(OffsetDateTime.now()).build(),
                "req-1", "corr-1"));

        assertOnlyTheDroppedTargetIsUnchecked();
    }

    @Test
    void leftOutOfTheTargetsARenewalNames() {
        transaction.executeWithoutResult(tx -> persistence.persistRenewal(
                certificates.findByCertificateXrefAndOrganizationId(certXref, org).orElseThrow(),
                certificate("RENEWING"), configs.findByUserDomainCertId(udc).orElseThrow(), List.of("cred-kept"),
                "ACTIVE", "req-1", "corr-1"));

        assertOnlyTheDroppedTargetIsUnchecked();
    }

    @Test
    void leftOutOfAConversion() {
        ConvertToAutomatedRequest.DnsCredentialMapping mapping = new ConvertToAutomatedRequest.DnsCredentialMapping();
        mapping.setDomain("example.com");
        mapping.setCredentialXref("cred-dns");
        ConvertToAutomatedRequest request = new ConvertToAutomatedRequest();
        request.setDnsMappings(List.of(mapping));
        request.setDeploymentTargets(List.of("cred-kept"));

        conversion.convertToAutomated(org, certXref, request);

        assertOnlyTheDroppedTargetIsUnchecked();
    }

    @Test
    void droppedWithAllOthersByAManualIssuance() {
        jdbc.update("UPDATE certificates SET status = 'EXPIRED' WHERE certificate_xref = ?", certXref);
        IssueManualRequest request = new IssueManualRequest();
        request.setDomain("www.example.com");

        manualIssuance.initiateManualIssuance(org, request);

        assertThat(checked()).isEmpty();
        assertThat(waiting()).isEmpty();
        assertConfigsKept();
    }

    @Test
    void droppedWithAllOthersWhenDeploymentIsSwitchedOff() {
        assertThat(lifecycle.clearDeploymentTargets(org)).isEqualTo(2);

        assertThat(checked()).isEmpty();
        assertThat(waiting()).isEmpty();
        assertConfigsKept();
    }

    @Test
    void theCertificateIsDeleted() {
        transaction.executeWithoutResult(tx -> persistence.softDeleteAndInsertEvent(certXref, org, "ACTIVE", "req-1", "corr-1"));

        assertThat(waiting()).isEmpty();
    }

    @Test
    void theManagedDomainIsDeleted() {
        transaction.executeWithoutResult(tx -> domains.softDeleteByIdAndOrganizationId(udc, org));

        assertThat(waiting()).isEmpty();
    }

    @Test
    void theTargetsCredentialIsDeleted() {
        transaction.executeWithoutResult(tx -> deploymentConfigs.softDeleteByCredentialXref("cred-dropped"));

        assertThat(waiting()).containsExactly("cred-kept");
    }

    /** The targets whose check still runs after the job's next run, which must not have told anyone. */
    private List<String> waiting() {
        while (verificationJob.tryProcessOneEligible()) {
            // drains, as DrainRunner does
        }
        verify(alertService, never()).saveAlert(any());
        verify(notificationPublisher, never()).publish(any(), any(), any(), any());
        return jdbc.queryForList("SELECT deployment_credential_xref FROM deployment_verification "
                + "WHERE user_domain_cert_id = ? AND status = 'PENDING'", String.class, udc);
    }

    private CertificateEntity certificate(String status) {
        return CertificateEntity.builder().certificateXref(certXref + "-new").userDomainCertId(udc)
                .userDomainCert(domains.findById(udc).orElseThrow()).caProvider(CaProvider.LETS_ENCRYPT)
                .wildcard(false).san(false).status(status).build();
    }

    private void assertOnlyTheDroppedTargetIsUnchecked() {
        assertThat(checked()).containsExactly("cred-kept");
        assertThat(waiting()).containsExactly("cred-kept");
        assertConfigsKept();
    }

    private List<String> checked() {
        return jdbc.queryForList("SELECT deployment_credential_xref FROM cert_deployment_config "
                + "WHERE user_domain_cert_id = ? AND verification IS NOT NULL", String.class, udc);
    }

    private void assertConfigsKept() {
        assertThat(jdbc.queryForList("SELECT config ->> 'targets' FROM cert_deployment_config "
                + "WHERE user_domain_cert_id = ? AND NOT is_deleted", String.class, udc))
                .containsExactly("{\"name\": \"www\"}", "{\"name\": \"www\"}");
    }
}
