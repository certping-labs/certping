// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service;

import com.certmanagement.security.JwtTokenProvider;
import com.certmanagement.security.PermissionGrantPolicy;
import com.certmanagement.service.audit.AuthAuditRecorder;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import com.certmanagement.dto.auth.SetupRequest;
import com.certmanagement.exception.ConflictException;
import com.certmanagement.exception.ForbiddenException;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

/** First-run setup and its one-time token, on real PostgreSQL with every migration. */
@Testcontainers(disabledWithoutDocker = true)
@DataJpaTest(properties = {
        "spring.jpa.hibernate.ddl-auto=none",
        "spring.flyway.enabled=false",
        "app.bootstrap-super-admin.username=",
        "app.bootstrap-super-admin.email=",
        "app.bootstrap-super-admin.password=",
        "app.bootstrap-super-admin.display-name="
})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({AdminUserService.class, FirstRunSetupTokenService.class, PasswordPolicy.class, LoginAttemptService.class, JacksonAutoConfiguration.class,
        com.certmanagement.service.audit.AccessAuditRecorder.class, com.certmanagement.audit.AuditRecorder.class,
        com.certmanagement.audit.AuditEventStore.class})
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class FirstRunSetupTokenPostgresTest {

    @MockitoBean private com.certmanagement.audit.AuditAsyncWriter auditAsyncWriter;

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

    @MockitoBean private PasswordEncoder passwordEncoder;
    @MockitoBean private JwtTokenProvider jwtTokenProvider;
    @MockitoBean private RefreshTokenService refreshTokenService;
    @MockitoBean private PermissionGrantPolicy grantPolicy;
    /** Sign-in events are not under test here; AuthAuditRecorderTest and AuthAuditPostgresTest cover them. */
    @MockitoBean private AuthAuditRecorder authAuditRecorder;

    @Autowired private AdminUserService adminUserService;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private PlatformTransactionManager transactionManager;

    @BeforeEach
    void clean() {
        when(passwordEncoder.encode(anyString())).thenReturn("hashed-password");
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            jdbc.execute("SET LOCAL session_replication_role = replica");
            jdbc.execute("DELETE FROM audit_events");
        });
        jdbc.execute("DELETE FROM user_roles");
        jdbc.execute("DELETE FROM user_permissions");
        jdbc.execute("DELETE FROM users");
        jdbc.execute("DELETE FROM first_run_setup_token");
    }

    private List<String> tokens() {
        return jdbc.queryForList("SELECT token FROM first_run_setup_token", String.class);
    }

    private int users() {
        return jdbc.queryForObject("SELECT count(*) FROM users", Integer.class);
    }

    private static SetupRequest request(String username, String token) {
        return SetupRequest.builder().username(username).email(username + "@example.com")
                .password("Correct-Horse-Battery-9").setupToken(token).build();
    }

    @Test
    void everyStartBeforeSetupKeepsTheSameToken() {
        adminUserService.ensureBootstrapSuperAdmin();
        List<String> first = tokens();
        adminUserService.ensureBootstrapSuperAdmin();

        assertThat(first).singleElement().satisfies(token -> assertThat(token).hasSize(32));
        assertThat(tokens()).isEqualTo(first);
    }

    @Test
    void setupFailsWithoutTheTokenAndSucceedsOnceWithIt() {
        adminUserService.ensureBootstrapSuperAdmin();
        String token = tokens().getFirst();

        for (String wrong : new String[] {null, "", "wrong", token.substring(1)}) {
            assertThatThrownBy(() -> adminUserService.createFirstSuperAdmin(request("intruder", wrong)))
                    .isInstanceOf(ForbiddenException.class).hasMessageNotContaining(token);
        }
        assertThat(users()).isZero();

        adminUserService.createFirstSuperAdmin(request("owner", " " + token + "\n"));

        assertThat(users()).isOne();
        assertThat(tokens()).isEmpty();
        assertThatThrownBy(() -> adminUserService.createFirstSuperAdmin(request("second", token)))
                .isInstanceOf(ConflictException.class);
        assertThat(users()).isOne();
    }

    @Test
    void anInstallationWithoutAStoredTokenRefusesSetup() {
        assertThatThrownBy(() -> adminUserService.createFirstSuperAdmin(request("owner", "")))
                .isInstanceOf(ForbiddenException.class);
        assertThat(users()).isZero();
    }

    @Test
    void aStartAfterSetupWritesNoToken() {
        adminUserService.ensureBootstrapSuperAdmin();
        adminUserService.createFirstSuperAdmin(request("owner", tokens().getFirst()));

        adminUserService.ensureBootstrapSuperAdmin();

        assertThat(tokens()).isEmpty();
    }
}
