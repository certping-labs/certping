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
import com.certmanagement.service.cbom.pqc.HndlAssessor;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Assessment;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Reason;
import com.certmanagement.service.cbom.pqc.TransitionSchedule;

import java.time.LocalDate;

/**
 * Turns a certificate's classification and its HNDL assessment into its fix, deadline, priority and advice.
 *
 * <p>The fix depends on how the hosts serving the certificate exchange keys ({@link HndlAssessor}). Without a
 * post-quantum hybrid, traffic recorded today can be decrypted once a quantum computer exists, so key
 * establishment moves to ML-KEM first and it is a high priority; a host never checked is planned as exposed until
 * it is. Where every host negotiates a hybrid, the certificate is at risk only once such a computer exists, so it
 * needs a post-quantum signature by the deadline.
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

    private final TransitionSchedule schedule;

    /** The fix and the advice that explains it. */
    public record Plan(Action action, String advice) {}

    public RemediationPlanner(TransitionSchedule schedule) {
        this.schedule = schedule;
    }

    /**
     * The certificate's own fix, with the HNDL sentence for its hosts added: key exchange is a property of the
     * servers, so even a post-quantum certificate gets it when its hosts negotiate a classical key exchange.
     */
    public Plan plan(Classification result, Assessment hndl) {
        boolean keyExchange = hndl.risk() == HndlRisk.HIGH;
        String hndlAdvice = hndlAdvice(hndl);
        return switch (result.status()) {
            case PQC_COMPLIANT -> new Plan(action(ActionKind.NONE, Priority.NONE, null, null, false),
                    "The certificate needs no change: it uses a NIST-approved post-quantum algorithm (FIPS "
                            + "203/204/205 or SP 800-208)." + hndlAdvice);
            case HYBRID_COMPOSITE -> new Plan(action(ActionKind.PLAN_PURE_PQC, Priority.LOW, null, null, false),
                    "Certificate uses a composite of ML-DSA and a classical algorithm. It stays secure while either "
                            + "part holds; plan a pure ML-DSA certificate once your clients support it." + hndlAdvice);
            case PQC_DRAFT -> new Plan(action(ActionKind.MIGRATE_SIGNATURE, Priority.LOW, null, null, false),
                    "Certificate uses FN-DSA (Falcon), whose standard FIPS 206 is not final, so it is not "
                            + "NIST-approved yet. Use ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for certificates that "
                            + "must be compliant." + hndlAdvice);
            case UNKNOWN -> new Plan(action(ActionKind.COLLECT_METADATA, Priority.MEDIUM, null, null, false),
                    (result.finding() == Finding.UNKNOWN_SIGNATURE
                            ? "The key is post-quantum, but the issuer's signature algorithm is not recorded or not "
                                    + "recognised, so the certificate cannot be called compliant. Check what the CA "
                                    + "signs with; if it is a classical algorithm, reissue from a CA that signs with "
                                    + "ML-DSA or SLH-DSA."
                            : "Algorithm data not available: the certificate was likely issued before cryptographic "
                                    + "metadata collection was enabled. Reissue the certificate to populate algorithm "
                                    + "details.")
                            + hndlAdvice);
            case DISALLOWED_NOW -> new Plan(
                    action(ActionKind.REPLACE_NOW, Priority.CRITICAL, null, result.reference(), keyExchange),
                    disallowedNowAdvice(result.finding()) + hndlAdvice);
            case DEPRECATED_2030, DISALLOWED_2035 -> transition(result, hndl);
        };
    }

    /**
     * The HNDL sentence. Its fix is a hybrid ML-KEM key exchange on the server, which needs no new certificate;
     * ML-DSA certificates protect authentication, not recorded traffic.
     */
    static String hndlAdvice(Assessment hndl) {
        return switch (hndl.reason()) {
            case RSA_KEY_TRANSPORT -> " Over TLS 1.2, " + hndl.host() + " uses RSA key transport, which "
                    + "encrypts session keys to an RSA certificate for this name, so recorded traffic can be decrypted "
                    + "once that key is broken (Harvest Now Decrypt Later). Turn off the TLS_RSA cipher suites and "
                    + "enable hybrid ML-KEM key exchange (X25519MLKEM768, FIPS 203); treat as high priority.";
            case NO_TLS_13 -> " " + hndl.host() + " does not offer TLS 1.3, so its key exchange is classical and "
                    + "traffic recorded today can be decrypted by a future quantum computer (Harvest Now Decrypt "
                    + "Later). Enable TLS 1.3 with hybrid ML-KEM key exchange (X25519MLKEM768, FIPS 203) on the "
                    + "server; it needs no new certificate. Treat as high priority.";
            case CLASSICAL_KEY_EXCHANGE -> " " + hndl.host() + " negotiates only a classical key exchange, so "
                    + "traffic recorded today can be decrypted by a future quantum computer (Harvest Now Decrypt "
                    + "Later). Enable hybrid ML-KEM key exchange (X25519MLKEM768, FIPS 203) on the server; it needs "
                    + "no new certificate. Treat as high priority.";
            case NOT_TESTED -> " Whether " + hndl.host() + " accepts a hybrid ML-KEM key exchange was not tested, "
                    + "so its Harvest Now Decrypt Later risk is unknown. Run Check now on the Endpoints tab; if it "
                    + "stays not tested, update the agent.";
            case HYBRID_KEY_EXCHANGE -> "";
            case NOT_CHECKED -> " Its Harvest Now Decrypt Later risk is unknown: no endpoint check has completed "
                    + "for its hosts. Add the host on the Endpoints tab to check whether it uses hybrid ML-KEM key "
                    + "exchange.";
            case DEVICE -> " The device's TLS stack chooses its key exchange, which endpoint checks do not cover; "
                    + "have devices that carry long-lived secrets negotiate hybrid ML-KEM (X25519MLKEM768) where they "
                    + "can.";
        };
    }

    /** A quantum-vulnerable certificate on the IR 8547 timeline: a key-exchange fix or a signature fix. */
    private Plan transition(Classification result, Assessment hndl) {
        // A host not checked may well be classical: plan it as exposed rather than as signature-only. A device
        // certificate is planned for its signature: replacing it cannot change the device's key exchange.
        boolean exposureUnknown = hndl.risk() == HndlRisk.UNKNOWN && hndl.reason() != Reason.DEVICE;
        boolean keyExchange = hndl.risk() == HndlRisk.HIGH || exposureUnknown;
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
                            + "algorithm, " + timeline + ". Reissue it from a CA that signs with ML-DSA."
                            + hndlAdvice(hndl));
        }
        String sizeNote = result.finding() == Finding.KEY_SIZE_UNKNOWN
                ? " Its key size is not recorded: if it is below 2048 bits (RSA) or 224 bits (EC) it is already "
                        + "disallowed."
                : "";
        if (keyExchange) {
            return new Plan(action(ActionKind.MIGRATE_KEY_EXCHANGE, Priority.HIGH, deadline, deadlineReference, true),
                    "Key-exchange fix." + hndlAdvice(hndl)
                            + (exposureUnknown ? " Until you know, plan it as exposed: offer the hybrid "
                                    + "X25519MLKEM768 group in TLS 1.3 on its servers." : "")
                            + " The certificate's algorithm is " + timeline + "; US federal systems need post-quantum "
                            + "key establishment for high-value assets by 31 December 2030 (OMB M-26-15)." + sizeNote);
        }
        return new Plan(action(ActionKind.MIGRATE_SIGNATURE, deprecated ? Priority.MEDIUM : Priority.LOW, deadline,
                deadlineReference, false),
                "Certificate signature fix. Algorithm is " + timeline + ", whatever its key size. "
                        + (hndl.reason() == Reason.DEVICE ? "Replacing the certificate cannot change the device's "
                                + "key exchange" : "Its hosts negotiate a hybrid ML-KEM key exchange, so traffic "
                                + "recorded today stays safe")
                        + ": reissue it with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), or a composite ML-DSA "
                        + "certificate while clients still need the classical algorithm, before " + deadline.getYear()
                        + " ends. US federal systems need post-quantum signatures in 2031 (OMB M-26-15, Phase 4)."
                        + sizeNote + hndlAdvice(hndl));
    }

    private static String disallowedNowAdvice(Finding finding) {
        return switch (finding) {
            case WEAK_HASH -> "The issuer signed this certificate with MD5 or SHA-1, which NIST already disallows "
                    + "for signatures (SP 800-131A). Reissue it now.";
            case DSA -> "DSA is no longer approved for signing (FIPS 186-5). Reissue the certificate now with "
                    + "ML-DSA, or ECDSA P-256 or RSA-3072 until you can.";
            case WEAK_SIGNATURE_KEY -> "The issuer signed this certificate with an RSA key under 2048 bits, which "
                    + "NIST already disallows (SP 800-131A). Reissue it now from a CA whose key is at least 2048 bits; "
                    + "a new key of your own does not fix it.";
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
