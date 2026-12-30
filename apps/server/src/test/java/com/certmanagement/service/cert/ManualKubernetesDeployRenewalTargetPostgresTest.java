// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cert;

import com.certmanagement.dto.cert.CertDeployRequest;
import com.certmanagement.dto.credconfig.DeploymentVerificationConfig;
import com.certmanagement.entity.CredentialReferenceEntity;
import com.certmanagement.messaging.CertAgentPublisher;
import com.certmanagement.messaging.model.CertDeploymentCommand;
import com.certmanagement.messaging.model.TargetType;
import com.certmanagement.repository.CredentialReferenceRepository;
import com.certmanagement.service.FeatureFlagService;
import com.certmanagement.service.IssuanceKeyTypeResolver;
import com.certmanagement.service.OrgTypeResolver;
import com.certmanagement.service.audit.CertificateAuditRecorder;
import com.certmanagement.service.deployment.CertDeploymentConfigService;
import com.certmanagement.service.deployment.DeploymentExecutionService;
import com.certmanagement.service.deployment.DeploymentTrackingService;
import com.certmanagement.service.deployment.KubernetesDeploymentConfigResolver;
import com.certmanagement.service.deployment.KubernetesNamespaceNameValidator;
import com.certmanagement.service.deployment.KubernetesSecretNameValidator;
import com.certmanagement.service.deployment.config.DeploymentResultMergerRegistry;
import com.certmanagement.service.deployment.config.DeploymentTargetsValidatorRegistry;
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
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * On PostgreSQL (CER-278): the Secrets a manual Kubernetes deployment names become the ones renewals use only once
 * the agent reports that deployment done. A deployment the agent refuses, for example a Secret CertPing does not own,
 * leaves the renewal target as it was.
 */
@Testcontainers(disabledWithoutDocker = true)
@DataJpaTest(properties = {"spring.jpa.hibernate.ddl-auto=none", "spring.flyway.enabled=false"})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
@Import({CertIssuanceService.class, DeploymentExecutionService.class, DeploymentTrackingService.class,
        KubernetesDeploymentConfigResolver.class, CertDeploymentConfigService.class,
        KubernetesNamespaceNameValidator.class, KubernetesSecretNameValidator.class,
        ManualKubernetesDeployRenewalTargetPostgresTest.Beans.class})
class ManualKubernetesDeployRenewalTargetPostgresTest {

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
    }

    @MockitoBean private CredentialReferenceService credentials;
    @MockitoBean private DomainCredentialConfigService domainCredentialConfigService;
    @MockitoBean private CertPersistenceService persistence;
    @MockitoBean private CertAgentPublisher publisher;
    @MockitoBean private CertificateStatusValidator statusValidator;
    @MockitoBean private RenewalDraftHelper renewalDraftHelper;
    @MockitoBean private FeatureFlagService featureFlags;
    @MockitoBean private OrgTypeResolver orgTypeResolver;
    @MockitoBean private IssuanceKeyTypeResolver issuanceKeyTypeResolver;
    @MockitoBean private AkamaiSpecialIssuanceService akamai;
    @MockitoBean private CertificateAuditRecorder certificateAudit;
    @MockitoBean private DeploymentResultMergerRegistry resultMergers;
    @MockitoBean private DeploymentTargetsValidatorRegistry targetsValidators;

    @Autowired private CertIssuanceService issuance;
    @Autowired private DeploymentExecutionService deployments;
    @Autowired private CertDeploymentConfigService deploymentConfigs;
    @Autowired private CredentialReferenceRepository credentialRepository;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private TransactionTemplate transaction;

    private long org;
    private long udc;
    private String certXref;
    private CredentialReferenceEntity cluster;

    @BeforeEach
    void anActiveCertificateAndAKubernetesTarget() {
        org = jdbc.queryForObject("INSERT INTO organizations (name, domain, slug, org_type, is_deleted) VALUES "
                + "('Org ' || md5(random()::text), md5(random()::text) || '.test', 'org-' || md5(random()::text), 'B2B', false) "
                + "RETURNING id", Long.class);
        udc = jdbc.queryForObject("INSERT INTO user_domain_certificate (organization_id, domain) VALUES (?, 'www.example.com') "
                + "RETURNING id", Long.class, org);
        certXref = jdbc.queryForObject("INSERT INTO certificates (certificate_xref, user_domain_cert_id, ca_provider, "
                + "status, valid_from, valid_to, cert_secret_handle, fingerprint_sha256) VALUES "
                + "('cert-' || md5(random()::text), ?, 'LETS_ENCRYPT', 'ACTIVE', now(), now() + interval '90 days', "
                + "'handle', 'AA') RETURNING certificate_xref", String.class, udc);
        String clusterXref = "cred-k8s-" + org;
        jdbc.update("INSERT INTO credential_references (credential_xref, organization_id, provider, type, status, "
                + "secret_handle, config) VALUES (?, ?, 'KUBERNETES_SECRETS', 'DEPLOYMENT', 'ACTIVE', 'k8s-handle', "
                + "'{\"authMethod\":\"SA_TOKEN\",\"clusterName\":\"prod\",\"namespaces\":[\"web\"]}')", clusterXref, org);
        cluster = credentialRepository.findByCredentialXrefAndOrganizationId(clusterXref, org).orElseThrow();
        when(credentials.getByXref(org, clusterXref)).thenReturn(cluster);
        when(statusValidator.isAllowedForOperation(anyString(), eq(CertificateStatusValidator.CertOperation.DEPLOY)))
                .thenReturn(true);
        when(featureFlags.isEnabled(anyString(), anyLong())).thenReturn(true);
        when(orgTypeResolver.resolve(anyLong())).thenReturn("B2B");
    }

    @Test
    void aRefusedDeploymentLeavesTheRenewalTargetUnchanged() {
        deploymentConfigs.validateAndUpsertKubernetesConfig(org, udc, cluster, secret("working-tls"), false);

        String requestId = deployManually(secret("not-ours-tls"), verification("old.example.com"));

        assertThat(lastCommand().getConfigJson()).contains("not-ours-tls");
        deployments.handleAgentFailure(requestId, org, "DEPLOY_K8S_SECRET_NOT_OWNED",
                "refusing to overwrite a Secret CertPing doesn't own", OffsetDateTime.now());

        assertThat(renewalTarget()).contains("working-tls").doesNotContain("not-ours-tls");
        assertThat(storedVerification()).isNull();
    }

    @Test
    void aSuccessfulDeploymentBecomesTheRenewalTarget() {
        deploymentConfigs.validateAndUpsertKubernetesConfig(org, udc, cluster, secret("working-tls"), false);

        String requestId = deployManually(secret("new-tls"), verification("www.example.com"));
        assertThat(renewalTarget()).contains("working-tls");

        deployments.handleAgentSuccess(requestId, org, "k8s://prod/tls-secrets/1", OffsetDateTime.now());

        assertThat(renewalTarget()).contains("new-tls").doesNotContain("working-tls");
        assertThat(storedVerification()).contains("www.example.com");
    }

    @Test
    void aRefusedFirstDeploymentLeavesNoTarget() {
        String requestId = deployManually(secret("not-ours-tls"), null);

        deployments.handleAgentFailure(requestId, org, "DEPLOY_K8S_SECRET_NOT_OWNED",
                "refusing to overwrite a Secret CertPing doesn't own", OffsetDateTime.now());

        assertThat(deploymentConfigs.findReconciledConfigJson(org, udc, cluster)).isEmpty();
    }

    @Test
    void aFirstDeploymentWithAnEndpointCheckIsAcceptedAndSavedWhenDone() {
        String requestId = deployManually(secret("first-tls"), verification("www.example.com"));
        assertThat(deploymentConfigs.findReconciledConfigJson(org, udc, cluster)).isEmpty();

        deployments.handleAgentSuccess(requestId, org, "k8s://prod/tls-secrets/1", OffsetDateTime.now());

        assertThat(renewalTarget()).contains("first-tls");
        assertThat(storedVerification()).contains("www.example.com");
    }

    @Test
    void aRedeliveredSuccessDoesNotUndoANewerDeployment() {
        String first = deployManually(secret("first-tls"), null);
        deployments.handleAgentSuccess(first, org, "k8s://prod/tls-secrets/1", OffsetDateTime.now());
        String second = deployManually(secret("second-tls"), null);
        deployments.handleAgentSuccess(second, org, "k8s://prod/tls-secrets/1", OffsetDateTime.now());

        deployments.handleAgentSuccess(first, org, "k8s://prod/tls-secrets/1", OffsetDateTime.now());

        assertThat(renewalTarget()).contains("second-tls");
    }

    @Test
    void aSecondDeliveryOfTheSameSuccessWaitsForTheFirstAndSavesNothing() throws Exception {
        deploymentConfigs.validateAndUpsertKubernetesConfig(org, udc, cluster, secret("working-tls"), false);
        String requestId = deployManually(secret("late-tls"), null);
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            AtomicReference<Future<?>> second = new AtomicReference<>();
            // This transaction stands for the first delivery: it holds the deployment's row and marks it done.
            transaction.executeWithoutResult(tx -> {
                jdbc.queryForObject("SELECT id FROM deployments WHERE request_id = ? FOR UPDATE", Long.class, requestId);
                second.set(pool.submit(() -> deployments.handleAgentSuccess(
                        requestId, org, "k8s://prod/tls-secrets/1", OffsetDateTime.now())));
                pause();
                assertThat(second.get()).isNotDone();
                jdbc.update("UPDATE deployments SET status = 'SUCCESS' WHERE request_id = ?", requestId);
            });
            second.get().get(30, TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
        }

        assertThat(renewalTarget()).contains("working-tls").doesNotContain("late-tls");
    }

    @Test
    void aTargetRemovedWhileTheAgentDeploysGetsItsSecretsButNotItsCheckBack() {
        jdbc.update("INSERT INTO domain_credential_config (user_domain_cert_id, dns_config, deployment_targets) VALUES "
                + "(?, '{}', ?::jsonb)", udc, "[\"" + cluster.getCredentialXref() + "\"]");
        String requestId = deployManually(secret("new-tls"), verification("www.example.com"));
        jdbc.update("UPDATE domain_credential_config SET deployment_targets = '[]' WHERE user_domain_cert_id = ?", udc);

        deployments.handleAgentSuccess(requestId, org, "k8s://prod/tls-secrets/1", OffsetDateTime.now());

        assertThat(renewalTarget()).contains("new-tls");
        assertThat(storedVerification()).isNull();
    }

    @Test
    void aListedTargetKeepsItsCheck() {
        jdbc.update("INSERT INTO domain_credential_config (user_domain_cert_id, dns_config, deployment_targets) VALUES "
                + "(?, '{}', ?::jsonb)", udc, "[\"" + cluster.getCredentialXref() + "\"]");
        String requestId = deployManually(secret("new-tls"), verification("www.example.com"));

        deployments.handleAgentSuccess(requestId, org, "k8s://prod/tls-secrets/1", OffsetDateTime.now());

        assertThat(storedVerification()).contains("www.example.com");
    }

    private static void pause() {
        try {
            Thread.sleep(500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Test
    void aRenewalWhileAManualDeploymentWaitsGoesToTheWorkingSecret() {
        deploymentConfigs.validateAndUpsertKubernetesConfig(org, udc, cluster, secret("working-tls"), false);
        deployManually(secret("pending-tls"), null);

        deployments.dispatchAll(org, issuanceCert(), "handle", List.of(cluster.getCredentialXref()), "AUTO_POST_RENEWAL");

        assertThat(lastCommand().getConfigJson()).contains("working-tls").doesNotContain("pending-tls");
    }

    private String deployManually(tools.jackson.databind.JsonNode nsSecretMap, DeploymentVerificationConfig check) {
        CertDeployRequest request = new CertDeployRequest();
        request.setDeploymentCredentialXref(cluster.getCredentialXref());
        request.setTargetType(TargetType.KUBERNETES_SECRETS);
        request.setConfig(nsSecretMap);
        request.setVerification(check);
        issuance.deploy(org, certXref, request);
        return lastCommand().getRequestId();
    }

    private CertDeploymentCommand lastCommand() {
        ArgumentCaptor<CertDeploymentCommand> sent = ArgumentCaptor.forClass(CertDeploymentCommand.class);
        verify(publisher, atLeastOnce()).publishDeployment(sent.capture());
        return sent.getValue();
    }

    private com.certmanagement.entity.CertificateEntity issuanceCert() {
        return com.certmanagement.entity.CertificateEntity.builder().certificateXref(certXref).userDomainCertId(udc)
                .build();
    }

    private String renewalTarget() {
        return deploymentConfigs.findReconciledConfigJson(org, udc, cluster).orElseThrow();
    }

    private String storedVerification() {
        return jdbc.queryForObject("SELECT verification::text FROM cert_deployment_config WHERE organization_id = ? "
                + "AND user_domain_cert_id = ? AND is_deleted = false", String.class, org, udc);
    }

    private static tools.jackson.databind.JsonNode secret(String name) {
        return JsonMapper.builder().build().readTree("[{\"web\":\"" + name + "\"}]");
    }

    private static DeploymentVerificationConfig verification(String host) {
        return new DeploymentVerificationConfig(List.of(new DeploymentVerificationConfig.Endpoint(host, 443, null)), 5);
    }
}
