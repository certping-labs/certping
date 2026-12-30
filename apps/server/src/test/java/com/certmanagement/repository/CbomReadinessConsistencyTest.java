// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.repository;

import com.certmanagement.dto.pqc.PqcReadinessReport;
import com.certmanagement.dto.pqc.PqcReadinessReport.CertDetail;
import com.certmanagement.dto.pqc.PqcReadinessReport.HndlRisk;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository;
import com.certmanagement.repository.EndpointTlsCheckRepository.HndlEvidence;
import com.certmanagement.service.cbom.CbomProjectionService;
import com.certmanagement.service.cbom.HndlEndpoints;
import com.certmanagement.service.cbom.PqcReadinessService;
import org.cyclonedx.Version;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase.Replace;
import org.springframework.data.domain.PageRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayOutputStream;
import java.io.StringWriter;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Proof 2 of CER-164 on a real database: the CBOM describes exactly the certificates the PQC readiness report
 * counts (managed: the current one per domain; discovered: present, unmanaged, once per serial; IoT: issued,
 * not a CA, not replaced), one certificate and one public-key component each, with the same quantum status.
 * Endpoints are covered by {@code CbomProjectionServiceTest}: their newest-check query is PostgreSQL's
 * DISTINCT ON.
 */
@DataJpaTest(properties = "spring.jpa.hibernate.ddl-auto=none")
@AutoConfigureTestDatabase(replace = Replace.ANY)
class CbomReadinessConsistencyTest {

    private static final long ORG = 1L;
    private static final long OTHER_ORG = 2L;

    @Autowired private CertificateRepository certificateRepository;
    @Autowired private DiscoveredCertRepository discoveredCertRepository;
    @Autowired private IotDeviceCertificateRepository iotCertificateRepository;
    @Autowired private JdbcTemplate jdbc;

    private PqcReadinessService readiness;
    private CbomProjectionService cbom;

    @BeforeEach
    void setUp() {
        createSchema();
        EndpointTlsCheckRepository checks = mock(EndpointTlsCheckRepository.class);
        // Both managed domains refuse the hybrid group; nothing else was checked.
        when(checks.findHndlEvidence(ORG)).thenReturn(List.of(classical("d10.example.com"),
                classical("d11.example.com")));
        readiness = new PqcReadinessService(certificateRepository, discoveredCertRepository, iotCertificateRepository,
                new HndlEndpoints(checks));
        cbom = new CbomProjectionService(certificateRepository, discoveredCertRepository, iotCertificateRepository,
                mock(EndpointTlsTargetRepository.class), mock(EndpointTlsCheckRepository.class), readiness,
                JsonMapper.builder().build(), Clock.fixed(Instant.parse("2026-12-14T10:00:00Z"), ZoneOffset.UTC));
    }

    @Test
    void theCbomHasOneCertificateAndOnePublicKeyPerCertificateTheReportCounts() throws Exception {
        // Managed: a renewal lineage (only the newest counts), a second domain, a deleted cert, another org.
        managed(1, "old", 10, "RSA", 2048, "SHA256withRSA", "RENEW_SUCCESS", "2025-01-01 00:00:00Z");
        managed(2, "current", 10, "EC", 256, "SHA256withECDSA", "ACTIVE", "2026-01-01 00:00:00Z");
        managed(3, "rsa-kex", 11, "RSA", 2048, "SHA256withRSA", "ACTIVE", "2026-01-01 00:00:00Z");
        managed(4, "foreign", 20, "RSA", 2048, "SHA256withRSA", "ACTIVE", "2026-01-01 00:00:00Z");
        jdbc.update("insert into certificate_crypto_metadata (id, certificate_xref, key_usage, curve_name) "
                + "values (1, 'rsa-kex', 'digitalSignature, keyEncipherment', null), (2, 'current', null, 'secp256r1')");
        // Discovered: the same cert in two places (one serial), one CertPing manages, one gone, one other org.
        discovered(1, ORG, "k8s/a", "EC-256", "AB01", null, "PRESENT");
        discovered(2, ORG, "k8s/b", "EC-256", "AB01", false, "PRESENT");
        discovered(3, ORG, "acm/managed", "RSA_2048", "CD02", true, "PRESENT");
        discovered(4, ORG, "acm/gone", "RSA_2048", "EF03", null, "MISSING");
        discovered(5, ORG, "kv/weak", "RSA_1024", "AA04", null, "UNKNOWN");
        discovered(6, OTHER_ORG, "k8s/x", "EC-256", "AB01", null, "PRESENT");
        // IoT: issued, pending notification, a CA, renewed, revoked, other org.
        iot(1, ORG, "iot_ok", "ISSUED", false, "NONE", "[\"digitalSignature\",\"keyEncipherment\"]");
        iot(2, ORG, "iot_pending", "ISSUED_PENDING_NOTIFICATION", false, "NUDGING", "[\"digitalSignature\"]");
        iot(3, ORG, "iot_ca", "ISSUED", true, "NONE", "[]");
        iot(4, ORG, "iot_renewed", "ISSUED", false, "RENEWED", "[]");
        iot(5, ORG, "iot_revoked", "REVOKED", false, "NONE", "[]");
        iot(6, OTHER_ORG, "iot_foreign", "ISSUED", false, "NONE", "[]");

        PqcReadinessReport report = readiness.summary(ORG);
        List<CertDetail> listed = readiness.certificates(ORG, null, PageRequest.of(0, 100)).getContent();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        cbom.writeCbom(ORG, out);

        assertThat(new JsonParser().validate(out.toByteArray(), Version.VERSION_16)).isEmpty();
        Bom bom = new JsonParser().parse(out.toByteArray());
        List<Component> certificates = ofType(bom, AssetType.CERTIFICATE);
        assertThat(report.summary().total()).isEqualTo(6);
        assertThat(certificates).hasSize(report.summary().total());
        assertThat(ofType(bom, AssetType.RELATED_CRYPTO_MATERIAL)).hasSize(report.summary().total());
        assertThat(listed).hasSize(report.summary().total());
        assertThat(certificates).extracting(c -> property(c, "certping:source"))
                .containsExactly("MANAGED", "MANAGED", "DISCOVERED", "DISCOVERED", "IOT", "IOT");
        // Status by status, the CBOM agrees with the report's counters.
        Map<String, Long> statuses = certificates.stream()
                .collect(Collectors.groupingBy(c -> property(c, "certping:quantumStatus"), Collectors.counting()));
        assertThat(statuses).containsOnly(
                Map.entry("DEPRECATED_2030", (long) report.summary().deprecated2030()),
                Map.entry("DISALLOWED_NOW", (long) report.summary().disallowedNow()));
        assertThat(report.summary().highHndlRisk()).isEqualTo(2);
        StringWriter csv = new StringWriter();
        long[] announced = {-1};
        assertThat(readiness.writeCsv(ORG, csv, rows -> announced[0] = rows)).isEqualTo(report.summary().total());
        assertThat(announced[0]).isEqualTo(report.summary().total());
        assertThat(csv.toString().lines().skip(1).map(line -> line.split(",")[1]).distinct())
                .hasSize(report.summary().total());
        assertThat(listed.stream().filter(d -> d.hndlRisk() == HndlRisk.HIGH))
                .hasSize(report.summary().highHndlRisk());
        int hndl = PqcReadinessService.CSV_HEADER.indexOf("hndlRisk");
        assertThat(csv.toString().lines().skip(1).filter(line -> cells(line)[hndl].equals("HIGH")))
                .hasSize(report.summary().highHndlRisk());
        assertThat(listed.stream().collect(Collectors.groupingBy(CertDetail::source, Collectors.counting())))
                .isEqualTo(certificates.stream().collect(Collectors.groupingBy(c -> property(c, "certping:source"),
                        Collectors.counting())));
    }

    @Test
    void anEmptyOrganizationHasAnEmptyReportAndAnEmptyCbom() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        cbom.writeCbom(ORG, out);

        assertThat(readiness.summary(ORG).summary().total()).isZero();
        assertThat(new JsonParser().parse(out.toByteArray()).getComponents()).isNullOrEmpty();
    }

    /** Splits a CSV line on the commas outside quoted cells. */
    private static String[] cells(String line) {
        return line.split(",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", -1);
    }

    private static HndlEvidence classical(String host) {
        return new HndlEvidence() {
            @Override public String getHost() { return host; }
            @Override public String getTlsVersion() { return "TLS 1.3"; }
            @Override public Boolean getPostQuantumKeyExchange() { return false; }
            @Override public String getTls12CipherSuite() { return null; }
        };
    }

    private static List<Component> ofType(Bom bom, AssetType type) {
        return bom.getComponents().stream().filter(c -> c.getCryptoProperties().getAssetType() == type).toList();
    }

    private static String property(Component component, String name) {
        return component.getProperties().stream().collect(Collectors.toMap(p -> p.getName(), p -> p.getValue(),
                (a, b) -> a)).get(name);
    }

    private void managed(long id, String xref, long domain, String algorithm, int keySize, String signature,
                         String status, String createdAt) {
        jdbc.update("""
                insert into certificates (id, certificate_xref, user_domain_cert_id, ca_provider, status,
                    signature_algorithm, public_key_algorithm, key_size, created_at)
                values (?, ?, ?, 'LETS_ENCRYPT', ?, ?, ?, ?, cast(? as timestamp with time zone))
                """, id, xref, domain, status, signature, algorithm, keySize, createdAt);
    }

    private void discovered(long id, long org, String resourceId, String keyAlgorithm, String serial, Boolean managed,
                            String inventoryStatus) {
        jdbc.update("""
                insert into discovered_cert (id, organization_id, resource_id, target_type, key_algorithm,
                    signature_algorithm, serial_number, managed, inventory_status, created_at)
                values (?, ?, ?, 'KUBERNETES', ?, 'SHA256withRSA', ?, ?, ?, timestamp with time zone '2026-01-01 00:00:00Z')
                """, id, org, resourceId, keyAlgorithm, serial, managed, inventoryStatus);
    }

    private void iot(long id, long org, String xref, String status, boolean ca, String renewalState,
                     String keyUsage) {
        jdbc.update("""
                insert into iot_device_certificate (id, certificate_xref, organization_id, issuer_dn, serial_number,
                    subject_dn, common_name, fingerprint_sha256, valid_from, valid_to, signature_algorithm,
                    signature_algorithm_oid, public_key_algorithm, key_size, public_key_curve, key_usage_json,
                    extended_key_usage_oids_json, is_ca, status, renewal_state, ca_provider)
                values (?, ?, ?, 'CN=Device CA', ?, ?, ?, ?, timestamp with time zone '2026-01-01 00:00:00Z',
                    timestamp with time zone '2027-01-01 00:00:00Z', 'SHA256withECDSA', '1.2.840.10045.4.3.2', 'EC',
                    256, 'secp256r1', ? format json, '[]' format json, ?, ?, ?, 'INTUNE')
                """, id, xref, org, "0" + id, "CN=" + xref, xref, String.format("%064x", id), keyUsage, ca, status,
                renewalState);
    }

    private void createSchema() {
        for (String table : List.of("certificate_crypto_metadata", "certificates", "user_domain_certificate",
                "discovered_cert", "iot_device_certificate")) {
            jdbc.execute("drop table if exists " + table);
        }
        jdbc.execute("""
                create table user_domain_certificate (
                    id bigint primary key, organization_id bigint not null, domain varchar(255) not null,
                    is_deleted boolean not null default false)
                """);
        jdbc.execute("""
                create table certificates (
                    id bigint primary key, certificate_xref varchar(100) not null unique,
                    user_domain_cert_id bigint not null, ca_provider varchar(50) not null, issuer varchar(500),
                    serial_number varchar(100), fingerprint_sha256 varchar(200),
                    valid_from timestamp with time zone, valid_to timestamp with time zone,
                    signature_algorithm varchar(100), public_key_algorithm varchar(50), key_size int,
                    status varchar(50) not null, created_at timestamp with time zone not null,
                    deleted_at timestamp with time zone, san_domains varchar(255) array)
                """);
        jdbc.execute("""
                create table certificate_crypto_metadata (
                    id bigint primary key, certificate_xref varchar(100) not null unique,
                    signature_algorithm_oid varchar(100), subject_dn text, common_name varchar(255),
                    public_key_curve varchar(100), public_key_algorithm_oid varchar(100),
                    public_key_parameter_set varchar(100), curve_name varchar(100), signature_hash varchar(50), signature_key_size int,
                    key_usage varchar(255), extended_key_usage text, subject_key_identifier varchar(200),
                    authority_key_identifier varchar(200))
                """);
        jdbc.execute("""
                create table discovered_cert (
                    id bigint primary key, organization_id bigint not null, resource_id varchar(500) not null,
                    target_type varchar(50), domain varchar(500), subject_dn varchar(500),
                    signature_algorithm varchar(100), key_algorithm varchar(100),
                    public_key_algorithm_oid varchar(100), public_key_parameter_set varchar(100),
                    curve_name varchar(100), key_size int, signature_hash varchar(50), signature_key_size int, key_usage varchar(255),
                    extended_key_usage text, issuer text, serial_number varchar(200), fingerprint_sha256 varchar(64),
                    normalized_serial varchar(200) generated always as (nullif(upper(regexp_replace(
                        regexp_replace(serial_number, '[^0-9A-Fa-f]', ''), '^0+(?=.)', '')), '')),
                    san_domains varchar(255) array,
                    not_before timestamp with time zone, not_after timestamp with time zone, managed boolean,
                    inventory_status varchar(20) not null, created_at timestamp with time zone not null)
                """);
        jdbc.execute("""
                create table iot_device_certificate (
                    id bigint primary key, certificate_xref varchar(100) not null, organization_id bigint not null,
                    ca_provider varchar(50) not null, issuer_dn varchar(2000) not null,
                    serial_number varchar(160) not null, subject_dn varchar(2000) not null, common_name varchar(500),
                    fingerprint_sha256 varchar(64) not null, valid_from timestamp with time zone not null,
                    valid_to timestamp with time zone not null, signature_algorithm varchar(100),
                    signature_algorithm_oid varchar(100), signature_key_size int,
                    public_key_algorithm varchar(30), key_size int,
                    public_key_curve varchar(100), key_usage_json json not null,
                    extended_key_usage_oids_json json not null, subject_key_identifier varchar(255),
                    authority_key_identifier varchar(255), is_ca boolean not null, status varchar(40) not null,
                    renewal_state varchar(20) not null)
                """);
        for (long udc = 10; udc <= 11; udc++) {
            jdbc.update("insert into user_domain_certificate (id, organization_id, domain) values (?, ?, ?)",
                    udc, ORG, "d" + udc + ".example.com");
        }
        jdbc.update("insert into user_domain_certificate (id, organization_id, domain) values (20, ?, 'x.example.com')",
                OTHER_ORG);
    }
}
