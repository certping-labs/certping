// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.dto.pqc.PqcReadinessReport.Action;
import com.certmanagement.dto.pqc.PqcReadinessReport.ActionKind;
import com.certmanagement.dto.pqc.PqcReadinessReport.HndlRisk;
import com.certmanagement.dto.pqc.PqcReadinessReport.Priority;
import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.service.cbom.pqc.Classification;
import com.certmanagement.service.cbom.pqc.Classification.Finding;
import com.certmanagement.service.cbom.pqc.TransitionSchedule;

import java.time.LocalDate;

/**
 * Turns a certificate's classification and key usage into its fix, deadline, priority and advice.
 *
 * <p>The fix depends on what the key does. A quantum-vulnerable key used for key exchange (keyEncipherment or
 * keyAgreement) protects data that can be recorded today and decrypted once a quantum computer exists, so its
 * key establishment moves to ML-KEM first and it is a high priority. A key used only for signatures is at risk
 * once such a computer exists, not before, so it needs a post-quantum signature by the deadline.
 *
 * <p>Deadlines: NIST IR 8547 (the schedule's deprecation and disallowance years, read as the last day of the
 * year), and for US federal systems OMB M-26-15: post-quantum key establishment for high-value assets by
 * 31 December 2030 and post-quantum signatures in 2031 (its Phase 4, which names the year only; read as the
 * last day of 2031).
 */
public final class RemediationPlanner {

    static final LocalDate FEDERAL_KEY_ESTABLISHMENT = LocalDate.of(2030, 12, 31);
    static final LocalDate FEDERAL_SIGNATURES = LocalDate.of(2031, 12, 31);
    static final String FEDERAL_KEY_ESTABLISHMENT_REF =
            "OMB M-26-15: post-quantum key establishment for high-value assets";
    static final String FEDERAL_SIGNATURES_REF = "OMB M-26-15 Phase 4: post-quantum signatures in 2031";

    private static final String KEY_EXCHANGE_NOW = " Its key is also used for key exchange, so traffic recorded "
            + "with it can be decrypted later: give the replacement a signature-only key usage and move the "
            + "connection's key establishment to ML-KEM (the hybrid X25519MLKEM768 group in TLS 1.3).";

    private final TransitionSchedule schedule;

    /** The fix and the advice that explains it. */
    public record Plan(Action action, String advice) {}

    public RemediationPlanner(TransitionSchedule schedule) {
        this.schedule = schedule;
    }

    public Plan plan(Classification result, HndlRisk hndlRisk) {
        boolean keyExchange = hndlRisk == HndlRisk.HIGH;
        return switch (result.status()) {
            case PQC_COMPLIANT -> new Plan(action(ActionKind.NONE, Priority.NONE, null, null, false),
                    "No action required. Certificate uses a NIST-approved post-quantum algorithm (FIPS 203/204/205 "
                            + "or SP 800-208).");
            case HYBRID_COMPOSITE -> new Plan(action(ActionKind.PLAN_PURE_PQC, Priority.LOW, null, null, false),
                    "Certificate uses a composite of ML-DSA and a classical algorithm. It stays secure while either "
                            + "part holds; plan a pure ML-DSA certificate once your clients support it.");
            case PQC_DRAFT -> new Plan(action(ActionKind.MIGRATE_SIGNATURE, Priority.LOW, null, null, false),
                    "Certificate uses FN-DSA (Falcon), whose standard FIPS 206 is not final, so it is not "
                            + "NIST-approved yet. Use ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for certificates that "
                            + "must be compliant.");
            case UNKNOWN -> new Plan(action(ActionKind.COLLECT_METADATA, Priority.MEDIUM, null, null, false),
                    "Algorithm data not available — certificate was likely issued before cryptographic metadata "
                            + "collection was enabled. Reissue the certificate to populate algorithm details.");
            case DISALLOWED_NOW -> new Plan(
                    action(ActionKind.REPLACE_NOW, Priority.CRITICAL, null, result.reference(), keyExchange),
                    disallowedNowAdvice(result.finding()) + (keyExchange ? KEY_EXCHANGE_NOW : ""));
            case DEPRECATED_2030, DISALLOWED_2035 -> transition(result, hndlRisk);
        };
    }

    /** A quantum-vulnerable certificate on the IR 8547 timeline: a key-exchange fix or a signature fix. */
    private Plan transition(Classification result, HndlRisk hndlRisk) {
        // A key whose usage is not recorded may do key exchange: plan it as exposed rather than as signature-only.
        boolean usageUnknown = hndlRisk != HndlRisk.HIGH && hndlRisk != HndlRisk.LOW;
        boolean keyExchange = hndlRisk != HndlRisk.LOW;
        boolean deprecated = result.status() == QuantumStatus.DEPRECATED_2030;
        int year = deprecated && schedule.deprecatedAfterYear() != null
                ? schedule.deprecatedAfterYear() : schedule.disallowedAfterYear();
        LocalDate deadline = LocalDate.of(year, 12, 31);
        String deadlineReference = schedule.reference() + ": " + (deprecated ? "deprecated" : "disallowed")
                + " after " + year;
        String timeline = deprecated
                ? "deprecated by NIST after " + schedule.deprecatedAfterYear() + " and disallowed after "
                        + schedule.disallowedAfterYear() + " (" + schedule.reference() + ")"
                : "disallowed by NIST after " + schedule.disallowedAfterYear() + " (" + schedule.reference() + ")";

        // A post-quantum key under a classical issuer signature: only the issuer can fix it, whatever the key does.
        if (result.finding() == Finding.CLASSICAL_SIGNATURE) {
            return new Plan(action(ActionKind.MIGRATE_SIGNATURE, deprecated ? Priority.MEDIUM : Priority.LOW,
                    deadline, deadlineReference, false),
                    "The key is post-quantum, but the issuer signed the certificate with a quantum-vulnerable "
                            + "algorithm, " + timeline + ". Reissue it from a CA that signs with ML-DSA.");
        }
        String sizeNote = result.finding() == Finding.KEY_SIZE_UNKNOWN
                ? " Its key size is not recorded: if it is below 2048 bits (RSA) or 224 bits (EC) it is already "
                        + "disallowed."
                : "";
        if (keyExchange) {
            return new Plan(action(ActionKind.MIGRATE_KEY_EXCHANGE, Priority.HIGH, deadline, deadlineReference, true),
                    "Key-exchange fix. "
                            + (usageUnknown
                                    ? "This certificate's key usage is not recorded, so its key may be used for key "
                                            + "exchange; until you know it is not, treat it as such: traffic recorded "
                                            + "today could be decrypted once a quantum computer "
                                    : "This certificate's key is used for key exchange (keyEncipherment or "
                                            + "keyAgreement), so traffic recorded today can be decrypted once a "
                                            + "quantum computer ")
                            + "exists (Harvest Now Decrypt Later). Move the connection's key establishment to ML-KEM: "
                            + "offer the hybrid X25519MLKEM768 group in TLS 1.3 and turn off RSA key transport. Then "
                            + "reissue the certificate with a signature-only key usage. The algorithm is " + timeline
                            + "; US federal systems need post-quantum key establishment for high-value assets by "
                            + "31 December 2030 (OMB M-26-15)." + sizeNote);
        }
        return new Plan(action(ActionKind.MIGRATE_SIGNATURE, deprecated ? Priority.MEDIUM : Priority.LOW, deadline,
                deadlineReference, false),
                "Certificate signature fix. Algorithm is " + timeline + ", whatever its key size. The certificate "
                        + "is used for signatures, so nothing recorded today can be decrypted with it: reissue it "
                        + "with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), or a composite ML-DSA certificate while "
                        + "clients still need the classical algorithm, before " + deadline.getYear() + " ends. US "
                        + "federal systems need post-quantum signatures in 2031 (OMB M-26-15, Phase 4)."
                        + sizeNote);
    }

    private static String disallowedNowAdvice(Finding finding) {
        return switch (finding) {
            case WEAK_HASH -> "The issuer signed this certificate with MD5 or SHA-1, which NIST already disallows "
                    + "for signatures (SP 800-131A). Reissue it now.";
            case DSA -> "DSA is no longer approved for signing (FIPS 186-5). Reissue the certificate now with "
                    + "ML-DSA, or ECDSA P-256 or RSA-3072 until you can.";
            default -> "The key is below 112 bits of security (for example RSA under 2048 bits), which NIST already "
                    + "disallows (SP 800-131A). Reissue the certificate now.";
        };
    }

    /** {@code federal}: the key-establishment date when {@code keyExchange}, else the signature date. */
    private static Action action(ActionKind kind, Priority priority, LocalDate deadline, String deadlineReference,
                                 boolean keyExchange) {
        LocalDate federal = null;
        String federalReference = null;
        if (kind == ActionKind.MIGRATE_KEY_EXCHANGE || kind == ActionKind.REPLACE_NOW && keyExchange) {
            federal = FEDERAL_KEY_ESTABLISHMENT;
            federalReference = FEDERAL_KEY_ESTABLISHMENT_REF;
        } else if (kind == ActionKind.MIGRATE_SIGNATURE && deadline != null || kind == ActionKind.REPLACE_NOW) {
            federal = FEDERAL_SIGNATURES;
            federalReference = FEDERAL_SIGNATURES_REF;
        }
        return new Action(kind, priority, deadline == null ? null : deadline.toString(), deadlineReference,
                federal == null ? null : federal.toString(), federalReference);
    }
}
