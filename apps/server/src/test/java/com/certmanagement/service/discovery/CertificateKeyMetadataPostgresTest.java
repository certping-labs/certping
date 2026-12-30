// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.discovery;

import com.certmanagement.entity.DiscoveredCertEntity;
import com.certmanagement.messaging.model.CertDiscoveryResponse;
import com.certmanagement.messaging.model.DiscoveredCertEntry;
import com.certmanagement.repository.DiscoveredCertRepository;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationVersion;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.OffsetDateTime;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * V4 on a database that already holds certificates: it applies, keeps every existing row and value, leaves the
 * new key columns null on them, and then stores the ML-DSA-65 OID an agent of message version 2 reports.
 */
@Testcontainers(disabledWithoutDocker = true)
@DataJpaTest(properties = {"spring.jpa.hibernate.ddl-auto=none", "spring.flyway.enabled=false"})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class CertificateKeyMetadataPostgresTest {

    private static final String ML_DSA_65 = "2.16.840.1.101.3.4.3.18";

    @Container
    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

    private static long orgId;

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
    }

    /** Migrates to V3, fills the two tables V4 changes as a running install would have them, then runs V4. */
    @BeforeAll
    static void migrateAPopulatedDatabase() throws Exception {
        flyway(MigrationVersion.fromVersion("3")).migrate();
        try (Connection connection = DriverManager.getConnection(
                POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
             Statement statement = connection.createStatement()) {
            var org = statement.executeQuery("""
                    INSERT INTO organizations (name, domain, slug, org_type, is_deleted)
                    VALUES ('Legacy org', 'legacy.test', 'legacy-org', 'B2B', false) RETURNING id
                    """);
            org.next();
            orgId = org.getLong(1);
            statement.execute("""
                    INSERT INTO discovered_cert (organization_id, request_id, target_type, resource_id, domain,
                        key_algorithm, signature_algorithm, serial_number, inventory_status)
                    VALUES (%d, 'req-legacy', 'AWS_ACM', 'arn:aws:acm:legacy', 'legacy.test', 'RSA_2048',
                        'SHA256WITHRSA', 'AB:CD', 'PRESENT')
                    """.formatted(orgId));
            // The metadata row's certificate is not needed for the migration; skip its foreign key.
            statement.execute("""
                    SET session_replication_role = replica;
                    INSERT INTO certificate_crypto_metadata (certificate_xref, signature_algorithm_oid, common_name,
                        public_key_curve) VALUES ('cert-legacy', '1.2.840.10045.4.3.2', 'legacy.test',
                        '1.2.840.10045.3.1.7');
                    SET session_replication_role = origin;
                    """);
        }
        assertThat(flyway(MigrationVersion.LATEST).migrate().migrationsExecuted).isPositive();
    }

    private static Flyway flyway(MigrationVersion target) {
        return Flyway.configure().dataSource(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())
                .locations("classpath:db/migration").target(target).load();
    }

    @Autowired private DiscoveredCertRepository repository;
    @Autowired private JdbcTemplate jdbc;

    private final DiscoveredCertMapper mapper = new DiscoveredCertMapper();

    @Test
    void existingRowsKeepTheirValuesAndTheNewColumnsStayNull() {
        Map<String, Object> discovered = jdbc.queryForMap("""
                SELECT key_algorithm, signature_algorithm, public_key_algorithm_oid, public_key_parameter_set,
                       curve_name, key_size, signature_hash, signature_key_size
                FROM discovered_cert WHERE resource_id = 'arn:aws:acm:legacy'
                """);
        assertThat(discovered).containsEntry("key_algorithm", "RSA_2048")
                .containsEntry("signature_algorithm", "SHA256WITHRSA");
        assertThat(discovered.get("public_key_algorithm_oid")).isNull();
        assertThat(discovered.get("public_key_parameter_set")).isNull();
        assertThat(discovered.get("curve_name")).isNull();
        assertThat(discovered.get("key_size")).isNull();
        assertThat(discovered.get("signature_hash")).isNull();
        assertThat(discovered).containsEntry("signature_key_size", null);

        Map<String, Object> metadata = jdbc.queryForMap("""
                SELECT public_key_curve, signature_algorithm_oid, public_key_algorithm_oid,
                       public_key_parameter_set, curve_name, signature_hash, signature_key_size
                FROM certificate_crypto_metadata WHERE certificate_xref = 'cert-legacy'
                """);
        assertThat(metadata).containsEntry("public_key_curve", "1.2.840.10045.3.1.7")
                .containsEntry("signature_algorithm_oid", "1.2.840.10045.4.3.2");
        assertThat(metadata.get("public_key_algorithm_oid")).isNull();
        assertThat(metadata.get("curve_name")).isNull();
        assertThat(metadata).containsEntry("signature_key_size", null);
    }

    @Test
    void aVersion2DiscoveryStoresTheMlDsa65Oid() {
        DiscoveredCertEntry entry = new DiscoveredCertEntry();
        entry.setResourceId("k8s/lab/lab/mldsa-tls");
        entry.setDomain("mldsa.lab.test");
        entry.setKeyAlgorithm("ML-DSA");
        entry.setPublicKeyAlgorithmOid(ML_DSA_65);
        entry.setPublicKeyParameterSet("ML-DSA-65");
        entry.setSignatureAlgorithm("ML-DSA-65");
        entry.setSerialNumber("01");

        DiscoveredCertEntity entity = mapper.buildOrUpdate(null, orgId, "req-v2", "KUBERNETES_SECRETS", entry,
                OffsetDateTime.now(), Map.of(), CertDiscoveryResponse.KEY_METADATA_VERSION);
        repository.saveAndFlush(entity);

        assertThat(jdbc.queryForObject(
                "SELECT public_key_algorithm_oid FROM discovered_cert WHERE resource_id = 'k8s/lab/lab/mldsa-tls'",
                String.class)).isEqualTo(ML_DSA_65);
    }
}
