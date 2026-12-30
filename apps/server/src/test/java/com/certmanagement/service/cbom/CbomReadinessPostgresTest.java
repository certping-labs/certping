// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.dto.pqc.PqcReadinessReport;
import com.certmanagement.dto.pqc.PqcReadinessReport.CertDetail;
import com.certmanagement.dto.pqc.PqcReadinessReport.HndlRisk;
import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.service.discovery.DiscoveryService;
import org.cyclonedx.Version;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.parsers.JsonParser;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.data.domain.PageRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayOutputStream;
import java.io.StringWriter;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.junit.jupiter.api.Assertions.assertTimeout;

/**
 * The CBOM and the PQC readiness report on PostgreSQL after V1 to V4: the IoT queries (jsonb key usage), the
 * endpoints' newest check (DISTINCT ON), the repeatable-read transaction the CBOM streams in, the CSV export, and
 * proof 2 of CER-164: one certificate and one public-key component per certificate the report counts, plus a
 * protocol asset per checked endpoint, in a document valid against the CycloneDX 1.6 schema.
 */
@Testcontainers(disabledWithoutDocker = true)
@DataJpaTest(properties = {"spring.jpa.hibernate.ddl-auto=none", "spring.flyway.enabled=false"})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
@Import({PqcReadinessService.class, HndlEndpoints.class, CbomProjectionService.class,
        CbomReadinessPostgresTest.Beans.class})
class CbomReadinessPostgresTest {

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

    @Autowired private PqcReadinessService readiness;
    @Autowired private CbomProjectionService cbom;
    @Autowired private JdbcTemplate jdbc;

    private long org;
    private long source;
    private int sequence;

    @BeforeEach
    void setUp() {
        org = jdbc.queryForObject("""
                INSERT INTO organizations (name, domain, slug, org_type, is_deleted)
                VALUES ('Org ' || md5(random()::text), md5(random()::text) || '.test',
                        'org-' || md5(random()::text), 'B2B', false)
                RETURNING id
                """, Long.class);
        source = jdbc.queryForObject("""
                INSERT INTO iot_device_source (source_xref, organization_id, provider, source_category,
                    connection_profile_ref, display_name, first_advertised_at, last_advertised_at)
                VALUES ('src_' || md5(random()::text), ?, 'INTUNE', 'ENDPOINT_MANAGEMENT', 'profile', 'Intune',
                    now(), now())
                RETURNING id
                """, Long.class, org);
    }

    @Test
    void theCbomDescribesExactlyWhatTheReportCountsAndValidates() throws Exception {
        long domain = domain("a.example.com");
        managed(domain, "RSA", 2048, "SHA256withRSA", "RENEW_SUCCESS", "2025-01-01");
        String current = managed(domain, "EC", 256, "SHA256withECDSA", "ACTIVE", "2026-01-01");
        String kex = managed(domain("b.example.com"), "RSA", 2048, "SHA256withRSA", "ACTIVE", "2026-01-01");
        jdbc.update("INSERT INTO certificate_crypto_metadata (certificate_xref, curve_name, key_usage) VALUES (?, ?, ?)",
                current, "secp256r1", "digitalSignature");
        jdbc.update("INSERT INTO certificate_crypto_metadata (certificate_xref, key_usage) VALUES (?, ?)",
                kex, "digitalSignature, keyEncipherment");
        discovered("k8s/a", "EC-256", "AB01", null, "PRESENT");
        discovered("k8s/b", "EC-256", "AB01", false, "PRESENT");
        discovered("acm/managed", "RSA_2048", "CD02", true, "PRESENT");
        discovered("acm/gone", "RSA_2048", "EF03", null, "MISSING");
        iot("ISSUED", false, "NONE", "[\"digitalSignature\", \"keyEncipherment\"]");
        iot("ISSUED", false, "RENEWED", "[\"digitalSignature\"]");
        iot("REVOKED", false, "NONE", "[\"digitalSignature\"]");
        iot("ISSUED", true, "NONE", "[\"keyCertSign\"]");
        long endpoint = endpoint("a.example.com");
        check(endpoint, "2026-12-01T00:00:00Z", "UNREACHABLE", null, null, "{\"outcome\":\"UNREACHABLE\"}");
        check(endpoint, "2026-12-02T00:00:00Z", "HANDSHAKE_COMPLETED", "TLS 1.3", true, """
                {"outcome":"HANDSHAKE_COMPLETED","tlsVersion":"TLS 1.3","cipherSuite":"TLS_AES_256_GCM_SHA384",
                 "pqKeyExchange":"ACCEPTED","otherPqGroups":"REFUSED","tls12":{"acceptance":"REFUSED"},
                 "legacyTls":{"acceptance":"REFUSED"},"certificates":[]}
                """);
        check(endpoint("b.example.com"), "2026-12-02T00:00:00Z", "HANDSHAKE_COMPLETED", "TLS 1.3", false, """
                {"outcome":"HANDSHAKE_COMPLETED","tlsVersion":"TLS 1.3","cipherSuite":"TLS_AES_256_GCM_SHA384",
                 "pqKeyExchange":"REFUSED","tls12":{"acceptance":"REFUSED"},"certificates":[]}
                """);

        PqcReadinessReport report = readiness.summary(org);
        List<CertDetail> listed = readiness.certificates(org, null, PageRequest.of(0, 50)).getContent();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        cbom.writeCbom(org, out);

        assertThat(new JsonParser().validate(out.toByteArray(), Version.VERSION_16)).isEmpty();
        Bom bom = new JsonParser().parse(out.toByteArray());
        assertThat(report.summary().total()).isEqualTo(4);
        assertThat(report.summary().highHndlRisk()).as("b.example.com refuses the hybrid").isEqualTo(1);
        assertThat(ofType(bom, AssetType.CERTIFICATE)).hasSize(report.summary().total());
        assertThat(ofType(bom, AssetType.RELATED_CRYPTO_MATERIAL)).hasSize(report.summary().total());
        assertThat(ofType(bom, AssetType.PROTOCOL)).isNotEmpty().allSatisfy(protocol ->
                assertThat(protocol.getCryptoProperties().getProtocolProperties().getVersion()).isEqualTo("1.3"));
        assertThat(listed).extracting(CertDetail::source, CertDetail::hndlRisk)
                .containsExactlyInAnyOrder(tuple("MANAGED", HndlRisk.LOW), tuple("MANAGED", HndlRisk.HIGH),
                        tuple("DISCOVERED", HndlRisk.UNKNOWN), tuple("IOT", HndlRisk.UNKNOWN));
        Map<String, Long> sources = ofType(bom, AssetType.CERTIFICATE).stream()
                .collect(Collectors.groupingBy(c -> property(c, "certping:source"), Collectors.counting()));
        assertThat(sources).isEqualTo(Map.of("MANAGED", 2L, "DISCOVERED", 1L, "IOT", 1L));

        assertThat(readiness.certificates(org, QuantumStatus.DEPRECATED_2030, PageRequest.of(0, 50))
                .getTotalElements()).isEqualTo(4);
        StringWriter csv = new StringWriter();
        assertThat(readiness.writeCsv(org, csv, rows -> assertThat(rows).isEqualTo(4))).isEqualTo(4);
        assertThat(csv.toString().lines()).hasSize(5);
    }

    /** Issue #23, from each table: a P-256 key whose issuer signed with RSA-2048, and one without a stored size. */
    @Test
    void anRsaSignatureCarriesTheIssuersKeySizeFromEveryInventoryTable() throws Exception {
        String sized = managed(domain("a.example.com"), "EC", 256, "SHA256withRSA", "ACTIVE", "2026-01-01");
        jdbc.update("INSERT INTO certificate_crypto_metadata (certificate_xref, curve_name, signature_key_size) "
                + "VALUES (?, 'secp256r1', 2048)", sized);
        String unsized = managed(domain("b.example.com"), "EC", 256, "SHA256withRSA", "ACTIVE", "2026-01-01");
        discovered("k8s/a", "EC-256", "AB01", false, "PRESENT");
        jdbc.update("UPDATE discovered_cert SET signature_key_size = 3072 WHERE organization_id = ?", org);
        iot("ISSUED", false, "NONE", "[\"digitalSignature\"]");
        jdbc.update("UPDATE iot_device_certificate SET signature_algorithm = 'SHA256withRSA', signature_algorithm_oid = "
                + "'1.2.840.113549.1.1.11', signature_key_size = 4096 WHERE organization_id = ?", org);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        cbom.writeCbom(org, out);

        assertThat(new JsonParser().validate(out.toByteArray(), Version.VERSION_16)).isEmpty();
        List<Component> certificates = ofType(new JsonParser().parse(out.toByteArray()), AssetType.CERTIFICATE);
        assertThat(certificates).extracting(c -> property(c, "certping:source"),
                        c -> c.getCryptoProperties().getCertificateProperties().getSignatureAlgorithmRef())
                .containsExactly(tuple("MANAGED", "algorithm/signature/SHA256withRSA-2048"),
                        tuple("MANAGED", "algorithm/signature/SHA256withRSA"),
                        tuple("DISCOVERED", "algorithm/signature/SHA256withRSA-3072"),
                        tuple("IOT", "algorithm/signature/SHA256withRSA-4096"));
        assertThat(certificates).extracting(Component::getBomRef).startsWith(sized, unsized);
    }

    /**
     * A P-256 key whose issuer signed with RSA-1024, from each table, is disallowed now in the report, its filtered
     * list, the CSV and the CBOM alike; an RSA-2048 issuer and one of unknown size stay deprecated.
     */
    @Test
    void anRsaIssuerKeyUnder2048BitsIsDisallowedNowInTheReportAndTheCbom() throws Exception {
        String small = managed(domain("a.example.com"), "EC", 256, "SHA256withRSA", "ACTIVE", "2026-01-01");
        String enough = managed(domain("b.example.com"), "EC", 256, "SHA256withRSA", "ACTIVE", "2026-01-01");
        String unsized = managed(domain("c.example.com"), "EC", 256, "SHA256withRSA", "ACTIVE", "2026-01-01");
        String insert = "INSERT INTO certificate_crypto_metadata (certificate_xref, curve_name, signature_key_size) "
                + "VALUES (?, 'secp256r1', ?)";
        jdbc.update(insert, small, 1024);
        jdbc.update(insert, enough, 2048);
        jdbc.update(insert, unsized, null);
        discovered("k8s/a", "EC-256", "AB01", false, "PRESENT");
        jdbc.update("UPDATE discovered_cert SET signature_key_size = 1024 WHERE organization_id = ?", org);
        iot("ISSUED", false, "NONE", "[\"digitalSignature\"]");
        jdbc.update("UPDATE iot_device_certificate SET signature_algorithm = 'SHA256withRSA', signature_algorithm_oid = "
                + "'1.2.840.113549.1.1.11', signature_key_size = 1024 WHERE organization_id = ?", org);

        PqcReadinessReport report = readiness.summary(org);
        List<CertDetail> disallowed = readiness.certificates(org, QuantumStatus.DISALLOWED_NOW, PageRequest.of(0, 50))
                .getContent();
        StringWriter csv = new StringWriter();
        readiness.writeCsv(org, csv, rows -> { });
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        cbom.writeCbom(org, out);

        assertThat(report.summary().total()).isEqualTo(5);
        assertThat(report.summary().disallowedNow()).isEqualTo(3);
        assertThat(report.summary().deprecated2030()).isEqualTo(2);
        assertThat(disallowed).extracting(CertDetail::source, CertDetail::keyStatus, CertDetail::signatureStatus)
                .containsExactlyInAnyOrder(
                        tuple("MANAGED", QuantumStatus.DEPRECATED_2030, QuantumStatus.DISALLOWED_NOW),
                        tuple("DISCOVERED", QuantumStatus.DEPRECATED_2030, QuantumStatus.DISALLOWED_NOW),
                        tuple("IOT", QuantumStatus.DEPRECATED_2030, QuantumStatus.DISALLOWED_NOW));
        assertThat(disallowed).extracting(CertDetail::remediationAdvice)
                .allSatisfy(advice -> assertThat(advice).startsWith("The issuer signed this certificate with an RSA "
                        + "key under 2048 bits"));
        assertThat(disallowed.getFirst().certificateXref()).isEqualTo(small);
        assertThat(csv.toString().lines().filter(line -> line.contains(",DISALLOWED_NOW,"))).hasSize(3);
        Map<String, String> statuses = ofType(new JsonParser().parse(out.toByteArray()), AssetType.CERTIFICATE)
                .stream().collect(Collectors.toMap(Component::getBomRef, c -> property(c, "certping:quantumStatus")));
        assertThat(statuses).containsEntry(small, "DISALLOWED_NOW").containsEntry(enough, "DEPRECATED_2030")
                .containsEntry(unsized, "DEPRECATED_2030");
        assertThat(statuses.values()).filteredOn("DISALLOWED_NOW"::equals).hasSize(3);
    }

    /**
     * Certificates found on TLS endpoints: rated by what their endpoint negotiated, one per certificate even when
     * two share a serial number, and each unchecked endpoint a protocol component that names its certificate.
     */
    @Test
    void endpointsFoundByDiscoveryRateTheirCertificatesAndAreInTheCbom() throws Exception {
        String one = "a1".repeat(32);
        String two = "b2".repeat(32);
        served("10.0.0.5", 443, one, "01", "TLS 1.3", "X25519MLKEM768", true, "PRESENT");
        served("10.0.0.6", 8443, one, "01", "TLS 1.3", "X25519MLKEM768", true, "PRESENT");
        served("10.0.0.7", 25, two, "01", "TLS 1.2", "secp256r1", false, "PRESENT");
        served("10.0.0.8", 443, "c3".repeat(32), "01", "TLS 1.3", "x25519", false, "MISSING");
        served("b.example.com", 443, two, "01", "TLS 1.3", "x25519", false, "PRESENT");
        check(endpoint("b.example.com"), "2026-12-02T00:00:00Z", "HANDSHAKE_COMPLETED", "TLS 1.3", true, """
                {"outcome":"HANDSHAKE_COMPLETED","tlsVersion":"TLS 1.3","cipherSuite":"TLS_AES_256_GCM_SHA384",
                 "pqKeyExchange":"ACCEPTED","tls12":{"acceptance":"REFUSED"},"certificates":[]}
                """);

        List<CertDetail> listed = readiness.certificates(org, null, PageRequest.of(0, 50)).getContent();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        cbom.writeCbom(org, out);

        assertThat(readiness.summary(org).summary().total()).isEqualTo(2);
        assertThat(readiness.summary(org).summary().highHndlRisk()).isEqualTo(1);
        assertThat(listed).extracting(CertDetail::source, CertDetail::hndlRisk).containsExactlyInAnyOrder(
                tuple("DISCOVERED", HndlRisk.LOW), tuple("DISCOVERED", HndlRisk.HIGH));

        assertThat(new JsonParser().validate(out.toByteArray(), Version.VERSION_16)).isEmpty();
        Bom bom = new JsonParser().parse(out.toByteArray());
        Map<String, String> hashes = ofType(bom, AssetType.CERTIFICATE).stream()
                .collect(Collectors.toMap(c -> c.getHashes().getFirst().getValue(), Component::getBomRef));
        assertThat(hashes).containsOnlyKeys(one, two);
        Map<String, Component> protocols = ofType(bom, AssetType.PROTOCOL).stream()
                .collect(Collectors.toMap(c -> property(c, "certping:endpoint"), c -> c));
        assertThat(protocols).containsOnlyKeys("10.0.0.5:443", "10.0.0.6:8443", "10.0.0.7:25", "b.example.com:443");
        Component hybrid = protocols.get("10.0.0.6:8443");
        assertThat(property(hybrid, "certping:keyExchangeGroup")).isEqualTo("X25519MLKEM768");
        assertThat(property(hybrid, "certping:postQuantumKeyExchange")).isEqualTo("true");
        assertThat(hybrid.getCryptoProperties().getProtocolProperties().getCryptoRefArray())
                .containsExactly("algorithm/tls-group/X25519MLKEM768", hashes.get(one));
        Component classical = protocols.get("10.0.0.7:25");
        assertThat(property(classical, "certping:keyExchangeGroup")).isEqualTo("secp256r1");
        assertThat(classical.getCryptoProperties().getProtocolProperties().getVersion()).isEqualTo("1.2");
        assertThat(classical.getCryptoProperties().getProtocolProperties().getCryptoRefArray())
                .containsExactly(hashes.get(two));
        assertThat(property(protocols.get("b.example.com:443"), "certping:endpointXref")).isNotNull();
    }

    /**
     * Each source writes a serial number its own way. A stored certificate that an endpoint also serves is still one
     * certificate, and the endpoint's row stands for it, because it carries what the handshake showed.
     */
    @ParameterizedTest
    @CsvSource({"AZURE_KV, A1D, false", "AWS_ACM, 0a:1d, false", "KUBERNETES_SECRETS, 0A:1D, false",
            "KUBERNETES_SECRETS, 0A:1D, true"})
    void aStoredCertificateThatAnEndpointServesCountsOnceWithItsEvidence(String source, String serial, boolean known) throws Exception {
        String fingerprint = "a1".repeat(32);
        String expiry = "2027-03-01T00:00:00Z";
        stored(source, "store/1", serial, expiry);
        jdbc.update("UPDATE discovered_cert SET fingerprint_sha256 = ? WHERE organization_id = ?", known ? fingerprint : null, org);
        served("10.0.0.7", 443, fingerprint, "0A:1D", "TLS 1.3", "x25519", false, "PRESENT");
        jdbc.update("UPDATE discovered_cert SET not_after = CAST(? AS timestamptz) WHERE organization_id = ?", expiry, org);

        List<CertDetail> listed = readiness.certificates(org, null, PageRequest.of(0, 50)).getContent();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        cbom.writeCbom(org, out);
        Bom bom = new JsonParser().parse(out.toByteArray());

        assertThat(readiness.summary(org).summary().total()).isEqualTo(1);
        assertThat(readiness.summary(org).summary().highHndlRisk()).isEqualTo(1);
        assertThat(listed).extracting(CertDetail::certificateXref, CertDetail::hndlRisk)
                .containsExactly(tuple("tls://10.0.0.7:443", HndlRisk.HIGH));
        Component certificate = ofType(bom, AssetType.CERTIFICATE).getFirst();
        assertThat(ofType(bom, AssetType.CERTIFICATE)).hasSize(1);
        assertThat(ofType(bom, AssetType.PROTOCOL)).singleElement().satisfies(protocol ->
                assertThat(protocol.getCryptoProperties().getProtocolProperties().getCryptoRefArray())
                        .containsExactly(certificate.getBomRef()));
    }

    /** An endpoint chooses the serial it serves: with no fingerprint on one side, the expiry must match as well. */
    @Test
    void aSharedSerialAloneDoesNotMergeCertificates() {
        stored("KUBERNETES_SECRETS", "store/1", "0A:1D", "2027-03-01T00:00:00Z");
        served("10.0.0.7", 443, "a1".repeat(32), "0A:1D", "TLS 1.3", "x25519", false, "PRESENT");
        jdbc.update("UPDATE discovered_cert SET not_after = '2027-04-01T00:00:00Z' WHERE target_type = 'TLS_ENDPOINTS' "
                + "AND organization_id = ?", org);

        assertThat(readiness.summary(org).summary().total()).isEqualTo(2);
    }

    /** A row without a fingerprint may be either of two certificates, so it must not stand for both. */
    @Test
    void aRowWithoutAFingerprintDoesNotReplaceTwoDifferentCertificates() {
        for (String row : List.of("store/1", "store/2", "store/3")) {
            stored("KUBERNETES_SECRETS", row, "0A:1D", "2027-03-01T00:00:00Z");
        }
        jdbc.update("UPDATE discovered_cert SET fingerprint_sha256 = CASE resource_id WHEN 'store/2' THEN ? ELSE ? END "
                + "WHERE organization_id = ? AND resource_id <> 'store/1'", "a1".repeat(32), "b2".repeat(32), org);

        assertThat(readiness.summary(org).summary().total()).isEqualTo(2);
    }

    /** The database normalizes a serial number as the Managed match does in Java. */
    @ParameterizedTest
    @ValueSource(strings = {"0A:1D", "0a1d", "A1D", "00", "0", "00:00:01", "serial: 0x1F", "", "::", "zz"})
    void theDatabaseNormalizesSerialsAsTheServerDoes(String serial) {
        stored("AZURE_KV", "store/1", serial, "2027-03-01T00:00:00Z");

        String normalized = jdbc.queryForObject("SELECT normalized_serial FROM discovered_cert WHERE organization_id = ?",
                String.class, org);
        String expected = ReflectionTestUtils.invokeMethod(DiscoveryService.class, "normalizeSerial", serial);
        assertThat(normalized == null ? "" : normalized).isEqualTo(expected);
    }

    /** Finding the other rows of a certificate must stay an index lookup or a hash join, not a scan per row. */
    @Test
    void mergingStaysFastForAnOrganizationWithManyCertificates() {
        jdbc.update("""
                INSERT INTO discovered_cert (organization_id, request_id, target_type, resource_id, key_algorithm,
                    signature_algorithm, serial_number, managed, inventory_status, not_after)
                SELECT ?, 'req', CASE n % 2 WHEN 0 THEN 'AZURE_KV' ELSE 'AWS_ACM' END, 'store/' || n, 'EC-256',
                    'SHA256withECDSA', CASE n % 2 WHEN 0 THEN to_hex(1000000 + n / 2)
                        ELSE regexp_replace('0' || to_hex(1000000 + n / 2), '(..)(?=.)', '\\1:', 'g') END,
                    false, 'PRESENT', '2027-03-01T00:00:00Z'
                FROM generate_series(0, 39999) n
                """, org);
        jdbc.execute("ANALYZE discovered_cert");

        assertTimeout(Duration.ofSeconds(20), () -> assertThat(readiness.summary(org).summary().total()).isEqualTo(20_000));
    }

    /** The scan has no credentials, so its row is the one kind that needs neither a secret nor an ambient identity. */
    @Test
    void onlyTlsEndpointsMayBeStoredWithoutASecret() {
        String insert = """
                INSERT INTO credential_references (credential_xref, organization_id, provider, type, status, config)
                VALUES ('cred_' || md5(random()::text), ?, ?, 'DISCOVERY', 'ACTIVE', '{}')
                """;
        assertThat(jdbc.update(insert, org, "TLS_ENDPOINTS")).isEqualTo(1);
        assertThatThrownBy(() -> jdbc.update(insert, org, "AWS_ORGANIZATION"))
                .hasMessageContaining("chk_credential_references_secret_handle_ambient_auth");
    }

    private void served(String host, int port, String fingerprint, String serial, String tlsVersion, String group,
                        boolean hybrid, String inventory) {
        jdbc.update("""
                INSERT INTO discovered_cert (organization_id, request_id, target_type, resource_id, key_algorithm,
                    signature_algorithm, serial_number, managed, inventory_status, fingerprint_sha256, provider_data)
                VALUES (?, 'req', 'TLS_ENDPOINTS', ?, 'EC-256', 'SHA256withECDSA', ?, false, ?, ?,
                    jsonb_build_object('host', ?, 'port', ?, 'protocol', 'TLS', 'tlsVersion', ?, 'cipherSuite',
                        'TLS_AES_256_GCM_SHA384', 'keyExchangeGroup', ?, 'postQuantumKeyExchange', ?))
                """, org, "tls://" + host + ":" + port, serial, inventory, fingerprint, host, port, tlsVersion, group, hybrid);
    }

    private void stored(String targetType, String resourceId, String serial, String notAfter) {
        jdbc.update("""
                INSERT INTO discovered_cert (organization_id, request_id, target_type, resource_id, key_algorithm,
                    signature_algorithm, serial_number, managed, inventory_status, not_after)
                VALUES (?, 'req', ?, ?, 'EC-256', 'SHA256withECDSA', ?, false, 'PRESENT', CAST(? AS timestamptz))
                """, org, targetType, resourceId, serial, notAfter);
    }

    private static List<Component> ofType(Bom bom, AssetType type) {
        return bom.getComponents().stream().filter(c -> c.getCryptoProperties().getAssetType() == type).toList();
    }

    private static String property(Component component, String name) {
        return component.getProperties().stream().filter(p -> name.equals(p.getName())).findFirst()
                .map(p -> p.getValue()).orElse(null);
    }

    private long domain(String name) {
        return jdbc.queryForObject("INSERT INTO user_domain_certificate (organization_id, domain) VALUES (?, ?) "
                + "RETURNING id", Long.class, org, name);
    }

    private String managed(long domain, String algorithm, int keySize, String signature, String status, String day) {
        String xref = "cert_" + org + "_" + (++sequence);
        jdbc.update("""
                INSERT INTO certificates (certificate_xref, user_domain_cert_id, ca_provider, status,
                    signature_algorithm, public_key_algorithm, key_size, created_at)
                VALUES (?, ?, 'LETS_ENCRYPT', ?, ?, ?, ?, CAST(? AS timestamptz))
                """, xref, domain, status, signature, algorithm, keySize, day + "T00:00:00Z");
        return xref;
    }

    private void discovered(String resourceId, String keyAlgorithm, String serial, Boolean managed, String inventory) {
        jdbc.update("""
                INSERT INTO discovered_cert (organization_id, request_id, target_type, resource_id, key_algorithm,
                    signature_algorithm, serial_number, managed, inventory_status)
                VALUES (?, 'req', 'KUBERNETES', ?, ?, 'SHA256withRSA', ?, ?, ?)
                """, org, resourceId, keyAlgorithm, serial, managed, inventory);
    }

    private void iot(String status, boolean ca, String renewalState, String keyUsage) {
        int n = ++sequence;
        long enrollment = jdbc.queryForObject("""
                INSERT INTO iot_certificate_enrollment (enrollment_xref, organization_id, device_source_id,
                    endpoint_id, transaction_id, profile_resolution_status, enrollment_type, device_match_status,
                    status, requested_at)
                VALUES (?, ?, ?, 'endpoint', ?, 'NOT_FOUND', 'INITIAL', 'NOT_ASSERTED', 'ISSUED', now())
                RETURNING id
                """, Long.class, "enr_" + org + "_" + n, org, source, "tx_" + org + "_" + n);
        jdbc.update("""
                INSERT INTO iot_device_certificate (certificate_xref, enrollment_id, organization_id, device_source_id,
                    ca_provider, issuer_dn, serial_number, subject_dn, common_name, fingerprint_sha1,
                    fingerprint_sha256, valid_from, valid_to, signature_algorithm, signature_algorithm_oid,
                    public_key_algorithm, key_size, public_key_curve, key_usage_json, is_ca, status, renewal_state,
                    issued_at)
                VALUES (?, ?, ?, ?, 'INTUNE', 'CN=Device CA', ?, ?, ?, ?, ?, now(), now() + interval '365 days',
                    'SHA256withECDSA', '1.2.840.10045.4.3.2', 'EC', 256, 'secp256r1', CAST(? AS jsonb), ?, ?, ?, now())
                """, "iotc_" + org + "_" + n, enrollment, org, source, "SN" + org + n, "CN=device-" + n,
                "device-" + n, String.format("%040x", org * 1000 + n), String.format("%064x", org * 1000 + n),
                keyUsage, ca, status, renewalState);
    }

    private long endpoint(String host) {
        return jdbc.queryForObject("""
                INSERT INTO endpoint_tls_target (endpoint_xref, organization_id, host, port, source)
                VALUES (?, ?, ?, 443, 'MANUAL') RETURNING id
                """, Long.class, String.format("ept_%020x%04x", org, ++sequence), org, host);
    }

    private void check(long target, String checkedAt, String outcome, String tlsVersion, Boolean hybrid,
                       String result) {
        jdbc.update("""
                INSERT INTO endpoint_tls_check (target_id, organization_id, request_id, checked_at, outcome,
                    tls_version, post_quantum_key_exchange, result_json)
                VALUES (?, ?, ?, CAST(? AS timestamptz), ?, ?, ?, CAST(? AS jsonb))
                """, target, org, "req_" + target + "_" + checkedAt, checkedAt, outcome, tlsVersion, hybrid,
                result);
    }
}
