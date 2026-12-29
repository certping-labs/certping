// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.dto.pqc;

import java.util.List;

/**
 * Response DTO for GET /api/v1/pqc-readiness.
 *
 * Summarises the quantum-readiness posture of an organisation's certificate
 * inventory using final NIST IR 8547 (October 2026) terminology and transition dates.
 * Per-certificate rows are served paged by GET /api/v1/pqc-readiness/certificates.
 */
public record PqcReadinessReport(Summary summary, List<AlgorithmGroup> algorithms) {

    /**
     * Organisation-level summary counts.
     *
     * @param total            total active certificates
     * @param pqcCompliant     certs using a NIST-approved PQC algorithm (FIPS 203/204/205, SP 800-208)
     * @param deprecated2030   certs whose algorithm is deprecated by NIST after 2030
     * @param disallowed2035   certs whose algorithm is disallowed by NIST after 2035
     * @param unknown          certs with no algorithm data (issued before metadata collection)
     * @param highHndlRisk     certs served by an endpoint without a hybrid post-quantum key exchange, whose
     *                         traffic can be recorded now and decrypted later
     * @param disallowedNow    certs whose key or signature NIST already disallows (RSA under 2048, DSA, SHA-1)
     * @param hybridComposite  certs with a composite ML-DSA and classical key or signature
     * @param pqcDraft         certs using FN-DSA (Falcon), whose standard FIPS 206 is not final
     */
    public record Summary(
            int total,
            int pqcCompliant,
            int deprecated2030,
            int disallowed2035,
            int unknown,
            int highHndlRisk,
            int disallowedNow,
            int hybridComposite,
            int pqcDraft
    ) {}

    /**
     * Certificates sharing one public key algorithm, key size and curve.
     *
     * @param publicKeyAlgorithm public key algorithm name (e.g. RSA, EC), null when not collected
     * @param keySize            public key size in bits
     * @param curve              EC curve name if applicable
     * @param quantumStatus      NIST-aligned quantum risk status of this algorithm
     * @param deprecationYear    year NIST deprecates this algorithm (null when none applies)
     * @param disallowedYear     year NIST disallows this algorithm (null when none applies)
     * @param certificates       number of active certificates in the group
     */
    public record AlgorithmGroup(
            String publicKeyAlgorithm,
            Integer keySize,
            String curve,
            QuantumStatus quantumStatus,
            Integer deprecationYear,
            Integer disallowedYear,
            long certificates
    ) {
        public AlgorithmGroup plus(long moreCertificates) {
            return new AlgorithmGroup(publicKeyAlgorithm, keySize, curve, quantumStatus,
                    deprecationYear, disallowedYear, certificates + moreCertificates);
        }
    }

    /**
     * Per-certificate PQC detail.
     *
     * @param certificateXref   unique cert identifier
     * @param commonName        certificate common name or domain
     * @param signatureAlgorithm full signature algorithm string (e.g. SHA256withRSA)
     * @param publicKeyAlgorithm public key algorithm name (e.g. RSA, EC), null when not collected
     * @param keySize           public key size in bits
     * @param curve             EC curve name if applicable
     * @param quantumStatus     NIST-aligned quantum risk status: the worse of keyStatus and signatureStatus, UNKNOWN for a
     *                          post-quantum key whose signature is unknown
     * @param hndlRisk          Harvest Now Decrypt Later risk from the endpoint checks of the cert's hosts
     * @param deprecationYear   year NIST deprecates this algorithm (null when none applies)
     * @param disallowedYear    year NIST disallows this algorithm (null when none applies)
     * @param complianceRef     reference standard driving this classification
     * @param remediationAdvice actionable plain-English migration advice
     * @param source            MANAGED (issued through CertPing; certificateXref is its xref), DISCOVERED
     *                          (found by discovery; certificateXref is the resource id where it was found) or IOT
     *                          (an IoT device certificate; certificateXref is its xref)
     * @param action            what to do about this certificate, by when, and how urgently
     * @param keyStatus         the status of the certificate's public key alone
     * @param signatureStatus   the status of the issuer's signature on it alone; UNKNOWN when it is not recorded or
     *                          not recognised
     */
    public record CertDetail(
            String certificateXref,
            String commonName,
            String signatureAlgorithm,
            String publicKeyAlgorithm,
            Integer keySize,
            String curve,
            QuantumStatus quantumStatus,
            HndlRisk hndlRisk,
            Integer deprecationYear,
            Integer disallowedYear,
            String complianceRef,
            String remediationAdvice,
            String source,
            Action action,
            QuantumStatus keyStatus,
            QuantumStatus signatureStatus
    ) {}

    /**
     * The fix one certificate needs. A certificate whose key is used for key exchange (keyEncipherment or
     * keyAgreement) needs its key establishment moved to ML-KEM first: traffic recorded today can be decrypted
     * later. One used only for signatures needs a post-quantum signature before the deadline.
     *
     * @param kind              the fix
     * @param priority          how urgent it is, from the status and the exposure: key exchange is exposed now
     * @param deadline          the date by which NIST IR 8547 wants it done (ISO-8601, the last day of the year
     *                          after which the algorithm is deprecated or disallowed); null when nothing is due or
     *                          it is due now (REPLACE_NOW)
     * @param deadlineReference the rule behind {@code deadline}
     * @param federalDeadline   the US federal date for the same fix (OMB M-26-15: post-quantum key establishment
     *                          for high-value assets by 31 Dec 2030; post-quantum signatures in 2031, read as 31 Dec 2031); null
     *                          when none applies
     * @param federalReference  the rule behind {@code federalDeadline}
     */
    public record Action(
            ActionKind kind,
            Priority priority,
            String deadline,
            String deadlineReference,
            String federalDeadline,
            String federalReference
    ) {}

    /** The fix a certificate needs. */
    public enum ActionKind {
        /** A NIST-approved post-quantum certificate: nothing to do. */
        NONE,
        /** Already below NIST minimums (RSA under 2048 bits, DSA, MD5 or SHA-1): replace it now. */
        REPLACE_NOW,
        /** A quantum-vulnerable key used for key exchange: move key establishment to ML-KEM, then reissue. */
        MIGRATE_KEY_EXCHANGE,
        /** A quantum-vulnerable (or draft) signature: reissue with ML-DSA or SLH-DSA. */
        MIGRATE_SIGNATURE,
        /** A composite ML-DSA certificate: plan the pure ML-DSA one once clients support it. */
        PLAN_PURE_PQC,
        /** No algorithm recorded: reissue or rediscover it so it can be classified. */
        COLLECT_METADATA
    }

    /** How urgent a fix is, most urgent first. */
    public enum Priority {
        CRITICAL,
        HIGH,
        MEDIUM,
        LOW,
        NONE
    }

    /**
     * Quantum risk status under final NIST IR 8547 (October 2026).
     *
     * <ul>
     *   <li>PQC_COMPLIANT    — a NIST-approved post-quantum algorithm: ML-DSA, SLH-DSA, ML-KEM (FIPS 203/204/205),
     *                          LMS/HSS, or XMSS by an approved OID (SP 800-208).</li>
     *   <li>DEPRECATED_2030  — a quantum-vulnerable algorithm (RSA, ECDSA, EdDSA, X25519, DH) of 112 bits or more:
     *                          NIST IR 8547 Table 2 deprecates all of them after 2030 and disallows them after 2035,
     *                          whatever their strength.</li>
     *   <li>DISALLOWED_2035  — a quantum-vulnerable algorithm disallowed after 2035 with no deprecation step; final
     *                          IR 8547 puts none here, a policy schedule without a deprecation year does.</li>
     *   <li>DISALLOWED_NOW   — already disallowed: RSA under 2048 bits, curves under 224 bits, DSA, or an issuer
     *                          signature with MD5 or SHA-1 (SP 800-131A Rev. 2, FIPS 186-5).</li>
     *   <li>HYBRID_COMPOSITE — a composite of ML-DSA and a classical algorithm.</li>
     *   <li>PQC_DRAFT        — FN-DSA (Falcon), whose standard FIPS 206 is not final.</li>
     *   <li>UNKNOWN          — algorithm data not collected, or an algorithm the catalog does not know.</li>
     * </ul>
     *
     * Reference: NIST IR 8547 (final) Tables 2 to 5 — https://csrc.nist.gov/pubs/ir/8547/final
     */
    public enum QuantumStatus {
        PQC_COMPLIANT,
        DEPRECATED_2030,
        DISALLOWED_2035,
        UNKNOWN,
        DISALLOWED_NOW,
        HYBRID_COMPOSITE,
        PQC_DRAFT;

        /** True when the status means the algorithm is quantum-vulnerable (classical). */
        public boolean quantumVulnerable() {
            return this == DEPRECATED_2030 || this == DISALLOWED_2035 || this == DISALLOWED_NOW;
        }
    }

    /**
     * Harvest Now Decrypt Later (HNDL) risk level: whether traffic to the hosts serving the certificate can be
     * recorded today and decrypted by a future quantum computer. That depends on the TLS key exchange, not on the
     * certificate's signature algorithm, so it is read from the endpoint TLS checks of the certificate's names.
     *
     * Reference: CISA Quantum Readiness Factsheet (2023), https://www.cisa.gov/sites/default/files/2023-08/Quantum%20Readiness_Final_CLEAR_508c%20%283%29.pdf
     */
    public enum HndlRisk {
        /** An endpoint serving it has no hybrid post-quantum key exchange, or uses RSA key transport on TLS 1.2. */
        HIGH,
        /** Every checked endpoint serving it negotiates a hybrid post-quantum (ML-KEM) key exchange. */
        LOW,
        /** None of its hosts has a completed endpoint check, or the hybrid was not tested. */
        UNKNOWN
    }
}
