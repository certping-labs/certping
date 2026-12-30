// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.repository;

import com.certmanagement.repository.CertificateRepository.CertificateKeyRow;
import com.certmanagement.repository.CertificateRepository.PqcAlgorithmCount;
import com.certmanagement.repository.CertificateRepository.PqcCertificateRow;
import com.certmanagement.repository.CertificateRepository.PqcHndlRow;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredAlgorithmCount;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredHndlRow;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredRow;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase.Replace;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

@DataJpaTest(properties = "spring.jpa.hibernate.ddl-auto=none")
@AutoConfigureTestDatabase(replace = Replace.ANY)
class CertificateRepositoryPqcTest {

    private static final long ORG = 1L;
    private static final long OTHER_ORG = 2L;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private DiscoveredCertRepository discoveredCertRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private long certificateIdSeq = 1L;

    @BeforeEach
    void setUpSchema() {
        jdbcTemplate.execute("drop table if exists certificate_crypto_metadata");
        jdbcTemplate.execute("drop table if exists certificates");
        jdbcTemplate.execute("drop table if exists user_domain_certificate");
        jdbcTemplate.execute("drop table if exists discovered_cert");
        jdbcTemplate.execute("""
                create table user_domain_certificate (
                    id bigint primary key,
                    organization_id bigint not null,
                    domain varchar(255) not null,
                    is_deleted boolean not null default false
                )
                """);
        jdbcTemplate.execute("""
                create table certificates (
                    id bigint primary key,
                    certificate_xref varchar(100) not null unique,
                    user_domain_cert_id bigint not null,
                    san_domains varchar(255) array,
                    status varchar(50) not null,
                    signature_algorithm varchar(100),
                    public_key_algorithm varchar(50),
                    key_size int,
                    created_at timestamp with time zone not null,
                    deleted_at timestamp with time zone
                )
                """);
        jdbcTemplate.execute("""
                create table certificate_crypto_metadata (
                    id bigint primary key,
                    certificate_xref varchar(100) not null unique,
                    common_name varchar(255),
                    signature_algorithm_oid varchar(100),
                    public_key_curve varchar(100),
                    public_key_algorithm_oid varchar(100),
                    public_key_parameter_set varchar(100),
                    curve_name varchar(100),
                    signature_hash varchar(50),
                    signature_key_size int,
                    key_usage varchar(255)
                )
                """);
        jdbcTemplate.execute("""
                create table discovered_cert (
                    id bigint primary key,
                    organization_id bigint not null,
                    resource_id varchar(500) not null,
                    target_type varchar(50),
                    domain varchar(500),
                    san_domains varchar(255) array,
                    subject_dn varchar(500),
                    signature_algorithm varchar(100),
                    key_algorithm varchar(100),
                    public_key_algorithm_oid varchar(100),
                    public_key_parameter_set varchar(100),
                    curve_name varchar(100),
                    key_size int,
                    signature_hash varchar(50),
                    signature_key_size int,
                    key_usage varchar(255),
                    serial_number varchar(200),
                    fingerprint_sha256 varchar(64),
                    normalized_serial varchar(200) generated always as (nullif(upper(regexp_replace(
                        regexp_replace(serial_number, '[^0-9A-Fa-f]', ''), '^0+(?=.)', '')), '')),
                    not_after timestamp with time zone,
                    managed boolean,
                    inventory_status varchar(20) not null,
                    created_at timestamp with time zone not null
                )
                """);
        for (long udc = 10; udc <= 15; udc++) {
            jdbcTemplate.update("insert into user_domain_certificate (id, organization_id, domain) values (?, ?, ?)",
                    udc, ORG, "d" + udc + ".example.com");
        }
        jdbcTemplate.update("insert into user_domain_certificate (id, organization_id, domain) values (20, ?, 'other.example.com')", OTHER_ORG);
    }

    @Test
    void countPqcAlgorithms_groupsLiveCertsOfTheOrganizationWithTheirCurve() {
        saveCert("rsa-1", 10, "SHA256withRSA", "RSA", 2048);
        saveCert("rsa-2", 11, "SHA256withRSA", "RSA", 2048);
        saveCert("ec-1", 12, "SHA384withECDSA", "EC", 384);
        saveCert("legacy", 13, null, null, null);
        saveDeletedCert("gone", 14, "RSA", 2048);
        saveCert("foreign", 20, "SHA256withRSA", "RSA", 2048);
        saveMetadata("rsa-1", "a.example.com", null, "keyEncipherment");
        saveMetadata("rsa-2", "b.example.com", null, "digitalSignature");
        saveMetadata("ec-1", null, "secp384r1", "digitalSignature");

        List<PqcAlgorithmCount> counts = certificateRepository.countPqcAlgorithmsByOrganizationId(ORG);

        assertThat(counts)
                .extracting(PqcAlgorithmCount::getPublicKeyAlgorithm, PqcAlgorithmCount::getKeySize,
                        PqcAlgorithmCount::getCurve, PqcAlgorithmCount::getCount)
                .containsExactlyInAnyOrder(
                        tuple("RSA", 2048, null, 2L),
                        tuple("EC", 384, "secp384r1", 1L),
                        tuple(null, null, null, 1L));
    }

    @Test
    void countPqcAlgorithms_countsOnlyTheCurrentCertificateOfEachLineage() {
        saveCert("first", 10, "SHA256withRSA", "RSA", 2048, "RENEW_SUCCESS");
        saveCert("second", 10, "SHA256withRSA", "RSA", 2048, "RENEW_SUCCESS");
        saveCert("current", 10, "SHA384withECDSA", "EC", 256, "ACTIVE");
        saveCert("renewal-draft", 10, null, null, null, "PENDING");
        saveCert("failed-renewal", 10, null, null, null, "RENEWAL_FAILED");
        saveCert("revoked", 11, "SHA256withRSA", "RSA", 2048, "REVOKED");
        saveCert("reissued", 11, "SHA256withRSA", "RSA", 3072, "ACTIVE");
        saveCert("never-issued", 12, null, null, null, "FAILED");

        assertThat(certificateRepository.countPqcAlgorithmsByOrganizationId(ORG))
                .extracting(PqcAlgorithmCount::getPublicKeyAlgorithm, PqcAlgorithmCount::getKeySize,
                        PqcAlgorithmCount::getCount)
                .containsExactlyInAnyOrder(tuple("EC", 256, 1L), tuple("RSA", 3072, 1L));
        assertThat(certificateRepository.findPqcRowsByOrganizationId(ORG, null, PageRequest.of(0, 10))
                .getContent()).extracting(PqcCertificateRow::getCertificateXref)
                .containsExactlyInAnyOrder("current", "reissued");
    }

    @Test
    void findPqcRows_pagesNewestFirstWithJoinedMetadata() {
        saveCert("first", 10, "SHA256withRSA", "RSA", 2048);
        saveCert("second", 11, "SHA384withECDSA", "EC", 384);
        saveCert("third", 12, null, null, null);
        saveDeletedCert("gone", 13, "RSA", 2048);
        saveCert("foreign", 20, "SHA256withRSA", "RSA", 2048);
        saveMetadata("second", "cn.example.com", "secp384r1", "digitalSignature");

        Page<PqcCertificateRow> page = certificateRepository.findPqcRowsByOrganizationId(
                ORG, null, PageRequest.of(0, 2, Sort.by(Sort.Direction.DESC, "createdAt")));

        assertThat(page.getTotalElements()).isEqualTo(3);
        assertThat(page.getContent())
                .extracting(PqcCertificateRow::getCertificateXref, PqcCertificateRow::getCommonName,
                        PqcCertificateRow::getDomain, PqcCertificateRow::getCurve, PqcCertificateRow::getKeyUsage)
                .containsExactly(
                        tuple("third", null, "d12.example.com", null, null),
                        tuple("second", "cn.example.com", "d11.example.com", "secp384r1", "digitalSignature"));
    }

    @Test
    void findPqcRows_withAlgorithmKeys_matchesNullPartsAsEmptyStrings() {
        saveCert("rsa", 10, "SHA256withRSA", "RSA", 2048);
        saveCert("ec", 11, "SHA384withECDSA", "EC", 384);
        saveCert("ec-no-size", 12, "SHA384withECDSA", "EC", null);
        saveCert("legacy", 13, null, null, null);
        saveMetadata("ec", null, "secp384r1", null);
        saveMetadata("ec-no-size", null, "secp384r1", null);

        Page<PqcCertificateRow> page = certificateRepository.findPqcRowsByOrganizationId(
                ORG, List.of("EC|384|secp384r1||||SHA384withECDSA|||", "|||||||||"),
                PageRequest.of(0, 10, Sort.by("createdAt")));

        assertThat(page.getTotalElements()).isEqualTo(2);
        assertThat(page.getContent()).extracting(PqcCertificateRow::getCertificateXref)
                .containsExactly("ec", "legacy");
    }

    @Test
    void discoveredPqc_coversPresentUnmanagedCertsOncePerSerial() {
        saveDiscovered(ORG, "k8s/default/hand-made", "EC-256", "AB01", null, "PRESENT");
        saveDiscovered(ORG, "k8s/other/same-cert", "EC-256", "AB01", false, "PRESENT");
        saveDiscovered(ORG, "acm/no-serial", "RSA_2048", null, null, "UNKNOWN");
        saveDiscovered(ORG, "acm/issued-by-certping", "RSA_2048", "CD02", true, "PRESENT");
        saveDiscovered(ORG, "acm/removed", "RSA_2048", "EF03", false, "MISSING");
        saveDiscovered(ORG, "kv/no-key", null, "0104", false, "PRESENT");
        saveDiscovered(OTHER_ORG, "k8s/foreign", "EC-256", "AB01", false, "PRESENT");

        assertThat(discoveredCertRepository.countPqcAlgorithmsByOrganizationId(ORG))
                .extracting(PqcDiscoveredAlgorithmCount::getKeyAlgorithm, PqcDiscoveredAlgorithmCount::getCount)
                .containsExactlyInAnyOrder(tuple("EC-256", 1L), tuple("RSA_2048", 1L), tuple(null, 1L));
        assertThat(discoveredCertRepository.countPqcRowsByOrganizationId(ORG, null)).isEqualTo(3);
        assertThat(discoveredCertRepository.countPqcRowsByOrganizationId(ORG, List.of("EC-256|||||||", "|||||||")))
                .isEqualTo(2);
        assertThat(discoveredCertRepository.findPqcRowsByOrganizationId(ORG, List.of("EC-256|||||||"),
                        PageRequest.of(0, 10, Sort.by("createdAt"))))
                .extracting(PqcDiscoveredRow::getResourceId)
                .containsExactly("k8s/default/hand-made");
    }

    @Test
    void streamPqcHndlRows_scrollsTheNamesKeyAndKeyUsageOfTheCurrentCertificates() {
        saveCert("first", 10, "SHA256withRSA", "RSA", 2048, "RENEW_SUCCESS");
        saveCert("current", 10, "SHA256withECDSA", "EC", 256, "ACTIVE");
        saveCert("foreign", 20, "SHA256withRSA", "RSA", 2048);
        jdbcTemplate.update("update certificates set san_domains = array['www.d10.example.com', '*.d10.example.com'] "
                + "where certificate_xref = 'current'");
        saveMetadata("current", null, null, "digitalSignature");

        try (Stream<PqcHndlRow> rows = certificateRepository.streamPqcHndlRowsByOrganizationId(ORG)) {
            assertThat(rows.toList())
                    .extracting(PqcHndlRow::getDomain, row -> List.of(row.getSanDomains()),
                            PqcHndlRow::getPublicKeyAlgorithm, PqcHndlRow::getKeyUsage)
                    .containsExactly(tuple("d10.example.com", List.of("www.d10.example.com", "*.d10.example.com"),
                            "EC", "digitalSignature"));
        }
        assertThat(certificateRepository.findPqcRowsByOrganizationId(ORG, null, PageRequest.of(0, 10)).getContent())
                .extracting(row -> List.of(row.getSanDomains()))
                .containsExactly(List.of("www.d10.example.com", "*.d10.example.com"));

        saveDiscovered(ORG, "k8s/lab/web", "RSA_2048", "AB01", null, "PRESENT");
        saveDiscovered(ORG, "acm/removed", "RSA_2048", "EF03", false, "MISSING");
        jdbcTemplate.update("update discovered_cert set domain = 'lab.example.com', san_domains = "
                + "array['*.lab.example.com'], key_usage = 'keyEncipherment' where resource_id = 'k8s/lab/web'");

        try (Stream<PqcDiscoveredHndlRow> rows = discoveredCertRepository.streamPqcHndlRowsByOrganizationId(ORG)) {
            assertThat(rows.toList())
                    .extracting(PqcDiscoveredHndlRow::getDomain, row -> List.of(row.getSanDomains()),
                            PqcDiscoveredHndlRow::getKeyAlgorithm, PqcDiscoveredHndlRow::getKeyUsage)
                    .containsExactly(tuple("lab.example.com", List.of("*.lab.example.com"), "RSA_2048",
                            "keyEncipherment"));
        }
    }

    @Test
    void pqcQueries_readTheKeyMetadataAgentsSendFromMessageVersion2() {
        saveCert("mldsa", 10, "ML-DSA-65", "ML-DSA", null);
        jdbcTemplate.update("""
                insert into certificate_crypto_metadata (id, certificate_xref, signature_algorithm_oid,
                    public_key_algorithm_oid, public_key_parameter_set, curve_name, signature_hash)
                values (?, 'mldsa', '2.16.840.1.101.3.4.3.18', '2.16.840.1.101.3.4.3.18', 'ML-DSA-65', null, null)
                """, certificateIdSeq++);

        assertThat(certificateRepository.countPqcAlgorithmsByOrganizationId(ORG))
                .extracting(PqcAlgorithmCount::getPublicKeyAlgorithmOid, PqcAlgorithmCount::getPublicKeyParameterSet,
                        PqcAlgorithmCount::getSignatureAlgorithmOid, PqcAlgorithmCount::getCount)
                .containsExactly(tuple("2.16.840.1.101.3.4.3.18", "ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1L));
        assertThat(certificateRepository.findPqcRowsByOrganizationId(ORG,
                        List.of("ML-DSA|||2.16.840.1.101.3.4.3.18|ML-DSA-65||ML-DSA-65|2.16.840.1.101.3.4.3.18||"),
                        PageRequest.of(0, 10)).getContent())
                .extracting(PqcCertificateRow::getCertificateXref)
                .containsExactly("mldsa");

        long id = certificateIdSeq++;
        jdbcTemplate.update("""
                insert into discovered_cert (id, organization_id, resource_id, key_algorithm, public_key_algorithm_oid,
                    public_key_parameter_set, curve_name, key_size, signature_hash, signature_algorithm,
                    inventory_status, created_at)
                values (?, ?, 'k8s/lab/ec', 'EC-256', '1.2.840.10045.2.1', 'P-256', 'secp256r1', 256, 'SHA-256',
                        'SHA256withECDSA', 'PRESENT', timestamp with time zone '2026-01-01 00:00:00Z')
                """, id, ORG);

        assertThat(discoveredCertRepository.countPqcAlgorithmsByOrganizationId(ORG))
                .extracting(PqcDiscoveredAlgorithmCount::getPublicKeyAlgorithmOid, PqcDiscoveredAlgorithmCount::getCurveName,
                        PqcDiscoveredAlgorithmCount::getKeySize, PqcDiscoveredAlgorithmCount::getSignatureHash)
                .containsExactly(tuple("1.2.840.10045.2.1", "secp256r1", 256, "SHA-256"));
        assertThat(discoveredCertRepository.countPqcRowsByOrganizationId(ORG,
                List.of("EC-256|1.2.840.10045.2.1|P-256|secp256r1|256|SHA256withECDSA|SHA-256|"))).isEqualTo(1);
    }

    @Test
    void newestIssuedKey_isTheNewestIssuedCertificateOfTheDomain() {
        List<String> issued = List.of("ACTIVE", "RENEWING", "EXPIRED", "REVOKING", "REVOKED", "REVOCATION_FAILED");
        insertKey(1, 10, "EXPIRED", "RSA", 2048, "2026-01-01 00:00:00Z", null);
        insertKey(2, 10, "ACTIVE", "EC", 256, "2026-03-01 00:00:00Z", null);
        insertKey(3, 10, "ACTIVE", "RSA", 3072, "2026-03-01 00:00:00Z", null);
        // Newer, but never issued or deleted: not what the target holds.
        insertKey(4, 10, "PENDING", "RSA", 4096, "2026-04-01 00:00:00Z", null);
        insertKey(5, 10, "FAILED", "RSA", 4096, "2026-04-02 00:00:00Z", null);
        insertKey(6, 10, "ACTIVE", "EC", 384, "2026-05-01 00:00:00Z", "2026-05-02 00:00:00Z");
        insertKey(7, 11, "ACTIVE", "EC", 521, "2026-06-01 00:00:00Z", null);

        // Same created_at: the higher id wins.
        assertThat(certificateRepository.findFirstByUserDomainCertIdAndStatusInOrderByCreatedAtDescIdDesc(10L, issued))
                .get().extracting(CertificateKeyRow::getPublicKeyAlgorithm, CertificateKeyRow::getKeySize)
                .containsExactly("RSA", 3072);
        assertThat(certificateRepository.findFirstByUserDomainCertIdAndStatusInOrderByCreatedAtDescIdDesc(11L, issued))
                .get().extracting(CertificateKeyRow::getPublicKeyAlgorithm, CertificateKeyRow::getKeySize)
                .containsExactly("EC", 521);
        assertThat(certificateRepository.findFirstByUserDomainCertIdAndStatusInOrderByCreatedAtDescIdDesc(12L, issued))
                .isEmpty();
    }

    private void insertKey(long id, long userDomainCertId, String status, String pubKeyAlg, Integer keySize,
                           String createdAt, String deletedAt) {
        jdbcTemplate.update("""
                insert into certificates (id, certificate_xref, user_domain_cert_id, status, public_key_algorithm,
                                          key_size, created_at, deleted_at)
                values (?, ?, ?, ?, ?, ?, cast(? as timestamp with time zone), cast(? as timestamp with time zone))
                """, id, "key-" + id, userDomainCertId, status, pubKeyAlg, keySize, createdAt, deletedAt);
    }

    private void saveCert(String xref, long userDomainCertId, String sigAlg, String pubKeyAlg, Integer keySize) {
        saveCert(xref, userDomainCertId, sigAlg, pubKeyAlg, keySize, "ACTIVE");
    }

    private void saveCert(String xref, long userDomainCertId, String sigAlg, String pubKeyAlg, Integer keySize,
                          String status) {
        long id = certificateIdSeq++;
        jdbcTemplate.update("""
                insert into certificates (id, certificate_xref, user_domain_cert_id, status, signature_algorithm,
                                          public_key_algorithm, key_size, created_at)
                values (?, ?, ?, ?, ?, ?, ?, timestamp with time zone '2026-01-01 00:00:00Z' + ? second)
                """, id, xref, userDomainCertId, status, sigAlg, pubKeyAlg, keySize, id);
    }

    private void saveDeletedCert(String xref, long userDomainCertId, String pubKeyAlg, Integer keySize) {
        long id = certificateIdSeq++;
        jdbcTemplate.update("""
                insert into certificates (id, certificate_xref, user_domain_cert_id, status, public_key_algorithm,
                                          key_size, created_at, deleted_at)
                values (?, ?, ?, 'ACTIVE', ?, ?, timestamp with time zone '2026-01-01 00:00:00Z',
                        timestamp with time zone '2026-02-01 00:00:00Z')
                """, id, xref, userDomainCertId, pubKeyAlg, keySize);
    }

    private void saveMetadata(String xref, String commonName, String curve, String keyUsage) {
        jdbcTemplate.update("""
                insert into certificate_crypto_metadata (id, certificate_xref, common_name, public_key_curve, key_usage)
                values (?, ?, ?, ?, ?)
                """, certificateIdSeq++, xref, commonName, curve, keyUsage);
    }

    private void saveDiscovered(long organizationId, String resourceId, String keyAlgorithm, String serial,
                                Boolean managed, String inventoryStatus) {
        long id = certificateIdSeq++;
        jdbcTemplate.update("""
                insert into discovered_cert (id, organization_id, resource_id, key_algorithm, serial_number, managed,
                                             inventory_status, created_at)
                values (?, ?, ?, ?, ?, ?, ?, timestamp with time zone '2026-01-01 00:00:00Z' + ? second)
                """, id, organizationId, resourceId, keyAlgorithm, serial, managed, inventoryStatus, id);
    }
}
