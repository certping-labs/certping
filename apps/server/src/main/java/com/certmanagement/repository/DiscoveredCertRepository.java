// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.repository;

import com.certmanagement.entity.DiscoveredCertEntity;
import jakarta.persistence.QueryHint;
import org.hibernate.jpa.HibernateHints;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.stream.Stream;

@Repository
public interface DiscoveredCertRepository
        extends JpaRepository<DiscoveredCertEntity, Long>,
                JpaSpecificationExecutor<DiscoveredCertEntity> {

    Optional<DiscoveredCertEntity> findByOrganizationIdAndResourceId(Long organizationId, String resourceId);

    Optional<DiscoveredCertEntity> findByIdAndOrganizationId(Long id, Long organizationId);

    /** Batch fetch — used to avoid N+1 during discovery result persistence. */
    List<DiscoveredCertEntity> findAllByOrganizationIdAndResourceIdIn(Long organizationId, List<String> resourceIds);

    long countByOrganizationId(Long organizationId);

    /** The algorithm columns the PQC classifier reads from a discovered cert. */
    interface PqcDiscoveredAlgorithmColumns {
        String getKeyAlgorithm();
        String getPublicKeyAlgorithmOid();
        String getPublicKeyParameterSet();
        String getCurveName();
        Integer getKeySize();
        String getSignatureAlgorithm();
        String getSignatureHash();
        /** Bits of the issuer's RSA key; an RSA signature below the schedule's minimum is disallowed now. */
        Integer getSignatureKeySize();
    }

    interface PqcDiscoveredAlgorithmCount extends PqcDiscoveredAlgorithmColumns {
        long getCount();
    }

    interface PqcDiscoveredRow extends PqcDiscoveredAlgorithmColumns {
        String getResourceId();
        String getDomain();
        String[] getSanDomains();
        String getSubjectDn();
        String getKeyUsage();
        String getFingerprintSha256();
    }

    /** What the HNDL risk of a discovered cert is judged from: its names, key and key usage. */
    interface PqcDiscoveredHndlRow {
        String getDomain();
        String[] getSanDomains();
        String getKeyAlgorithm();
        String getPublicKeyAlgorithmOid();
        String getKeyUsage();
        String getFingerprintSha256();
    }

    /**
     * The classifier's key of a discovered cert: its algorithm columns joined by '|', nulls as empty strings.
     * {@code PqcReadinessService.discoveredKey} builds the same string in Java.
     */
    String PQC_DISCOVERED_KEY = "CONCAT(COALESCE(d.keyAlgorithm, ''), '|', COALESCE(d.publicKeyAlgorithmOid, ''), '|', "
            + "COALESCE(d.publicKeyParameterSet, ''), '|', COALESCE(d.curveName, ''), '|', "
            + "COALESCE(CAST(d.keySize AS String), ''), '|', COALESCE(d.signatureAlgorithm, ''), '|', "
            + "COALESCE(d.signatureHash, ''), '|', COALESCE(CAST(d.signatureKeySize AS String), ''))";

    String PQC_DISCOVERED_COLUMNS = "d.keyAlgorithm AS keyAlgorithm, d.publicKeyAlgorithmOid AS publicKeyAlgorithmOid, "
            + "d.publicKeyParameterSet AS publicKeyParameterSet, d.curveName AS curveName, d.keySize AS keySize, "
            + "d.signatureAlgorithm AS signatureAlgorithm, d.signatureHash AS signatureHash, "
            + "d.signatureKeySize AS signatureKeySize";

    /*
     * The discovered certs PQC readiness covers: still present, not one CertPing manages (those are counted from
     * the certificates table), and one row per cert when it was found in several places. Rows are one cert when their
     * serial and fingerprint match. Some stores report no fingerprint, and an endpoint chooses the serial it serves,
     * so without both fingerprints the expiry must match as well. An endpoint's row stands for the others, because it
     * holds what the handshake showed; then a row with a fingerprint, which names one cert; then the oldest.
     */
    String PQC_ELIGIBLE = """
            d.organizationId = :organizationId
              AND (d.managed IS NULL OR d.managed = false)
              AND d.inventoryStatus <> com.certmanagement.entity.DiscoveryInventoryStatus.MISSING
              AND NOT EXISTS (
                  SELECT 1 FROM DiscoveredCertEntity o
                  WHERE o.organizationId = d.organizationId
                    AND o.normalizedSerial = d.normalizedSerial
                    AND (o.fingerprintSha256 = d.fingerprintSha256
                         OR ((o.fingerprintSha256 IS NULL OR d.fingerprintSha256 IS NULL)
                             AND o.notAfter IS NOT DISTINCT FROM d.notAfter))
                    AND (o.managed IS NULL OR o.managed = false)
                    AND o.inventoryStatus <> com.certmanagement.entity.DiscoveryInventoryStatus.MISSING
                    AND (CASE WHEN o.targetType = 'TLS_ENDPOINTS' THEN 2 WHEN o.fingerprintSha256 IS NULL THEN 0 ELSE 1 END
                           > CASE WHEN d.targetType = 'TLS_ENDPOINTS' THEN 2 WHEN d.fingerprintSha256 IS NULL THEN 0 ELSE 1 END
                         OR (o.id < d.id
                             AND CASE WHEN o.targetType = 'TLS_ENDPOINTS' THEN 2 WHEN o.fingerprintSha256 IS NULL THEN 0 ELSE 1 END
                               = CASE WHEN d.targetType = 'TLS_ENDPOINTS' THEN 2 WHEN d.fingerprintSha256 IS NULL THEN 0 ELSE 1 END)))
            """;

    @Query("SELECT " + PQC_DISCOVERED_COLUMNS + ", COUNT(d) AS count "
            + "FROM DiscoveredCertEntity d WHERE " + PQC_ELIGIBLE
            + " GROUP BY d.keyAlgorithm, d.publicKeyAlgorithmOid, d.publicKeyParameterSet, d.curveName, d.keySize, "
            + "d.signatureAlgorithm, d.signatureHash, d.signatureKeySize")
    List<PqcDiscoveredAlgorithmCount> countPqcAlgorithmsByOrganizationId(@Param("organizationId") Long organizationId);

    /** {@code keyAlgorithms} (nullable) restricts to rows whose {@link #PQC_DISCOVERED_KEY} is in the collection. */
    @Query("SELECT d.resourceId AS resourceId, d.domain AS domain, d.sanDomains AS sanDomains, "
            + "d.subjectDn AS subjectDn, d.keyUsage AS keyUsage, d.fingerprintSha256 AS fingerprintSha256, " + PQC_DISCOVERED_COLUMNS + " "
            + "FROM DiscoveredCertEntity d WHERE " + PQC_ELIGIBLE
            + " AND (:keyAlgorithms IS NULL OR " + PQC_DISCOVERED_KEY + " IN :keyAlgorithms)")
    List<PqcDiscoveredRow> findPqcRowsByOrganizationId(
            @Param("organizationId") Long organizationId,
            @Param("keyAlgorithms") Collection<String> keyAlgorithms,
            Pageable pageable);

    /** A {@link PqcDiscoveredRow} with its id, for reading in id order without OFFSET. */
    interface PqcDiscoveredKeysetRow extends PqcDiscoveredRow {
        Long getId();
    }

    /** The next rows after {@code afterId} in id order whose {@link #PQC_DISCOVERED_KEY} is in {@code keyAlgorithms}. */
    @Query("SELECT d.id AS id, d.resourceId AS resourceId, d.domain AS domain, d.sanDomains AS sanDomains, "
            + "d.subjectDn AS subjectDn, d.keyUsage AS keyUsage, d.fingerprintSha256 AS fingerprintSha256, " + PQC_DISCOVERED_COLUMNS + " "
            + "FROM DiscoveredCertEntity d WHERE " + PQC_ELIGIBLE
            + " AND d.id > :afterId AND " + PQC_DISCOVERED_KEY + " IN :keyAlgorithms ORDER BY d.id")
    List<PqcDiscoveredKeysetRow> findPqcRowsAfterId(
            @Param("organizationId") Long organizationId,
            @Param("keyAlgorithms") Collection<String> keyAlgorithms,
            @Param("afterId") long afterId,
            Pageable pageable);

    @Query("SELECT COUNT(d) FROM DiscoveredCertEntity d WHERE " + PQC_ELIGIBLE
            + " AND (:keyAlgorithms IS NULL OR " + PQC_DISCOVERED_KEY + " IN :keyAlgorithms)")
    long countPqcRowsByOrganizationId(
            @Param("organizationId") Long organizationId,
            @Param("keyAlgorithms") Collection<String> keyAlgorithms);

    /** Everything a CBOM component is built from, for one discovered certificate. */
    interface CbomDiscoveredRow extends PqcDiscoveredRow {
        Long getId();
        String getTargetType();
        String getIssuer();
        String getSerialNumber();
        OffsetDateTime getNotBefore();
        OffsetDateTime getNotAfter();
        String getExtendedKeyUsage();
    }

    /**
     * Scrolls the discovered certificates PQC readiness counts ({@link #PQC_ELIGIBLE}), for the CBOM. Must be
     * consumed inside a read-only transaction and closed.
     */
    @QueryHints(@QueryHint(name = HibernateHints.HINT_FETCH_SIZE, value = "500"))
    @Query("SELECT d.id AS id, d.resourceId AS resourceId, d.domain AS domain, d.sanDomains AS sanDomains, "
            + "d.subjectDn AS subjectDn, d.keyUsage AS keyUsage, d.fingerprintSha256 AS fingerprintSha256, " + PQC_DISCOVERED_COLUMNS + ", d.targetType AS targetType, d.issuer AS issuer, "
            + "d.serialNumber AS serialNumber, d.notBefore AS notBefore, d.notAfter AS notAfter, "
            + "d.extendedKeyUsage AS extendedKeyUsage "
            + "FROM DiscoveredCertEntity d WHERE " + PQC_ELIGIBLE + " ORDER BY d.id")
    Stream<CbomDiscoveredRow> streamCbomRowsByOrganizationId(@Param("organizationId") Long organizationId);

    /** Scrolls the names, key and key usage of the discovered certs the report covers; consume in a transaction. */
    @QueryHints(@QueryHint(name = HibernateHints.HINT_FETCH_SIZE, value = "500"))
    @Query("SELECT d.domain AS domain, d.sanDomains AS sanDomains, d.keyAlgorithm AS keyAlgorithm, "
            + "d.publicKeyAlgorithmOid AS publicKeyAlgorithmOid, d.keyUsage AS keyUsage, "
            + "d.fingerprintSha256 AS fingerprintSha256 "
            + "FROM DiscoveredCertEntity d WHERE " + PQC_ELIGIBLE)
    Stream<PqcDiscoveredHndlRow> streamPqcHndlRowsByOrganizationId(@Param("organizationId") Long organizationId);
}
