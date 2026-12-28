// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.entity;

import com.certmanagement.service.cbom.CertificateInventoryEntityListener;
import jakarta.persistence.*;
import lombok.*;

import java.time.OffsetDateTime;

/**
 * Stores extended X.509 cryptographic metadata extracted by the agent at issuance/renewal time.
 * Kept in a separate table to avoid bloating the certificates table.
 * Used by CbomProjectionService and future PQC readiness scoring.
 *
 * One row per certificate_xref — upserted on each issuance/renewal response.
 */
@Entity
@Table(name = "certificate_crypto_metadata")
@EntityListeners(CertificateInventoryEntityListener.class)
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class CertificateCryptoMetadataEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "certificate_xref", nullable = false, unique = true, length = 100)
    private String certificateXref;

    @Column(name = "signature_algorithm_oid", length = 100)
    private String signatureAlgorithmOid;

    @Column(name = "subject_dn", columnDefinition = "TEXT")
    private String subjectDn;

    @Column(name = "common_name", length = 255)
    private String commonName;

    /** The curve OID, as agents before message version 2 send it. */
    @Column(name = "public_key_curve", length = 100)
    private String publicKeyCurve;

    /** SubjectPublicKeyInfo algorithm OID, for example 2.16.840.1.101.3.4.3.18 (ML-DSA-65). */
    @Column(name = "public_key_algorithm_oid", length = 100)
    private String publicKeyAlgorithmOid;

    /** Parameter set or curve (ML-DSA-65, P-256); null for RSA. */
    @Column(name = "public_key_parameter_set", length = 100)
    private String publicKeyParameterSet;

    /** Curve name (secp256r1), not its OID. */
    @Column(name = "curve_name", length = 100)
    private String curveName;

    /** Digest of the issuer signature (SHA-256); null for ML-DSA and EdDSA. */
    @Column(name = "signature_hash", length = 50)
    private String signatureHash;

    /** Bits of the issuer's RSA key; null when not known or the signature is not RSA. */
    @Column(name = "signature_key_size")
    private Integer signatureKeySize;

    @Column(name = "key_usage", length = 255)
    private String keyUsage;

    @Column(name = "extended_key_usage", columnDefinition = "TEXT")
    private String extendedKeyUsage;

    @Column(name = "subject_key_identifier", length = 200)
    private String subjectKeyIdentifier;

    @Column(name = "authority_key_identifier", length = 200)
    private String authorityKeyIdentifier;

    @Column(name = "created_at", nullable = false, updatable = false, columnDefinition = "TIMESTAMPTZ")
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false, columnDefinition = "TIMESTAMPTZ")
    private OffsetDateTime updatedAt;

    @PrePersist
    protected void onCreate() {
        createdAt = OffsetDateTime.now();
        updatedAt = OffsetDateTime.now();
    }

    @PreUpdate
    protected void onUpdate() {
        updatedAt = OffsetDateTime.now();
    }
}
