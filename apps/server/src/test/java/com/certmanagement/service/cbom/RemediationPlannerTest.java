// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.dto.pqc.PqcReadinessReport.Action;
import com.certmanagement.dto.pqc.PqcReadinessReport.ActionKind;
import com.certmanagement.dto.pqc.PqcReadinessReport.HndlRisk;
import com.certmanagement.dto.pqc.PqcReadinessReport.Priority;
import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.service.cbom.RemediationPlanner.Plan;
import com.certmanagement.service.cbom.pqc.AlgorithmInfo;
import com.certmanagement.service.cbom.pqc.Classification;
import com.certmanagement.service.cbom.pqc.Classification.Finding;
import com.certmanagement.service.cbom.pqc.HndlAssessor;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Assessment;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Reason;
import com.certmanagement.service.cbom.pqc.TransitionSchedule;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The fix, priority and deadlines per status and HNDL assessment, under final NIST IR 8547 and OMB M-26-15. Empty cells
 * are nulls.
 */
class RemediationPlannerTest {

    private final RemediationPlanner planner = new RemediationPlanner(TransitionSchedule.NIST_IR_8547);
    /** A schedule without a deprecation step, the one that produces DISALLOWED_2035. */
    private final RemediationPlanner noDeprecation =
            new RemediationPlanner(new TransitionSchedule(null, 2035, 112, "Policy"));

    @ParameterizedTest(name = "{0} {1} {2} → {3} {4} {5} {6}")
    @CsvSource({
        // status,          finding,             hndl,    kind,                 priority, deadline,   federal
        "DEPRECATED_2030,  NONE,                HIGH,    MIGRATE_KEY_EXCHANGE, HIGH,     2030-12-31, 2030-12-31",
        "DEPRECATED_2030,  NONE,                LOW,     MIGRATE_SIGNATURE,    MEDIUM,   2030-12-31, 2031-12-31",
        "DEPRECATED_2030,  NONE,                UNKNOWN, MIGRATE_KEY_EXCHANGE, HIGH,     2030-12-31, 2030-12-31",
        "DEPRECATED_2030,  KEY_SIZE_UNKNOWN,    HIGH,    MIGRATE_KEY_EXCHANGE, HIGH,     2030-12-31, 2030-12-31",
        "DEPRECATED_2030,  CLASSICAL_SIGNATURE, HIGH,    MIGRATE_SIGNATURE,    MEDIUM,   2030-12-31, 2031-12-31",
        "DISALLOWED_NOW,   WEAK_KEY,            LOW,     REPLACE_NOW,          CRITICAL, ,           2031-12-31",
        "DISALLOWED_NOW,   WEAK_HASH,           HIGH,    REPLACE_NOW,          CRITICAL, ,           2030-12-31",
        "DISALLOWED_NOW,   WEAK_SIGNATURE_KEY,  LOW,     REPLACE_NOW,          CRITICAL, ,           2031-12-31",
        "PQC_COMPLIANT,    NONE,                HIGH,    NONE,                 NONE,     ,           ",
        "HYBRID_COMPOSITE, NONE,                LOW,     PLAN_PURE_PQC,        LOW,      ,           ",
        "PQC_DRAFT,        NONE,                LOW,     MIGRATE_SIGNATURE,    LOW,      ,           ",
        "UNKNOWN,          NONE,                UNKNOWN, COLLECT_METADATA,     MEDIUM,   ,           ",
        "UNKNOWN,          UNKNOWN_SIGNATURE,   UNKNOWN, COLLECT_METADATA,     MEDIUM,   ,           ",
    })
    void planFollowsTheStatusAndWhatTheKeyIsUsedFor(QuantumStatus status, Finding finding, HndlRisk hndl,
                                                    ActionKind kind, Priority priority, String deadline,
                                                    String federal) {
        Action action = planner.plan(classification(status, finding), assessed(hndl)).action();

        assertThat(action.kind()).isEqualTo(kind);
        assertThat(action.priority()).isEqualTo(priority);
        assertThat(action.deadline()).isEqualTo(deadline);
        assertThat(action.federalDeadline()).isEqualTo(federal);
    }

    @Test
    void aCertificateWhoseHostsWereNeverCheckedIsPlannedAsExposedAndSaysSo() {
        String advice = planner.plan(classification(QuantumStatus.DEPRECATED_2030, Finding.NONE),
                assessed(HndlRisk.UNKNOWN)).advice();

        assertThat(advice).startsWith("Key-exchange fix.").contains("no endpoint check has completed")
                .contains("Add the host on the Endpoints tab").contains("plan it as exposed")
                .doesNotContain("stays safe");
    }

    @Test
    void aPostQuantumKeyUnderAnUnknownSignatureIsNotToldItsDataIsMissing() {
        String advice = planner.plan(classification(QuantumStatus.UNKNOWN, Finding.UNKNOWN_SIGNATURE),
                assessed(HndlRisk.LOW)).advice();

        assertThat(advice).startsWith("The key is post-quantum").contains("Check what the CA signs with")
                .doesNotContain("Algorithm data not available");
    }

    @Test
    void aSmallIssuerKeyIsBlamedOnTheIssuerNotOnTheCertificatesOwnKey() {
        String advice = planner.plan(classification(QuantumStatus.DISALLOWED_NOW, Finding.WEAK_SIGNATURE_KEY),
                assessed(HndlRisk.LOW)).advice();

        assertThat(advice).startsWith("The issuer signed this certificate with an RSA key under 2048 bits")
                .contains("SP 800-131A").doesNotContain("The key is below");
    }

    @Test
    void aDeviceCertificateGetsTheSignatureFix() {
        Plan plan = planner.plan(classification(QuantumStatus.DEPRECATED_2030, Finding.NONE), HndlAssessor.DEVICE);

        assertThat(plan.action().kind()).isEqualTo(ActionKind.MIGRATE_SIGNATURE);
        assertThat(plan.advice()).startsWith("Certificate signature fix.").contains("device's TLS stack")
                .doesNotContain("Endpoints tab");
    }

    @Test
    void aPostQuantumCertificateOnAClassicalHostStillGetsTheMlKemAdvice() {
        Plan plan = planner.plan(classification(QuantumStatus.PQC_COMPLIANT, Finding.NONE), assessed(HndlRisk.HIGH));

        assertThat(plan.action().kind()).isEqualTo(ActionKind.NONE);
        assertThat(plan.advice()).contains("needs no change")
                .contains("shop.example.com negotiates only a classical key exchange")
                .contains("hybrid ML-KEM key exchange (X25519MLKEM768, FIPS 203)");
    }

    @Test
    void theSignatureFixAndTheKeyExchangeFixGiveDifferentAdvice() {
        Plan keyExchange = planner.plan(classification(QuantumStatus.DEPRECATED_2030, Finding.NONE),
                assessed(HndlRisk.HIGH));
        Plan signature = planner.plan(classification(QuantumStatus.DEPRECATED_2030, Finding.NONE),
                assessed(HndlRisk.LOW));

        assertThat(keyExchange.advice()).startsWith("Key-exchange fix.").contains("ML-KEM")
                .contains("31 December 2030 (OMB M-26-15)");
        assertThat(signature.advice()).startsWith("Certificate signature fix.").contains("ML-DSA")
                .contains("in 2031 (OMB M-26-15, Phase 4)").doesNotContain("Harvest Now Decrypt Later");
        assertThat(keyExchange.action().deadlineReference()).isEqualTo("NIST IR 8547 (final, Oct 2026): "
                + "deprecated after 2030");
    }

    @Test
    void aScheduleWithoutDeprecationDatesTheFixAtTheDisallowance() {
        Action signature = noDeprecation.plan(classification(QuantumStatus.DISALLOWED_2035, Finding.NONE),
                assessed(HndlRisk.LOW)).action();
        Action keyExchange = noDeprecation.plan(classification(QuantumStatus.DISALLOWED_2035, Finding.NONE),
                assessed(HndlRisk.HIGH)).action();

        assertThat(signature.deadline()).isEqualTo("2035-12-31");
        assertThat(signature.priority()).isEqualTo(Priority.LOW);
        assertThat(keyExchange.deadline()).isEqualTo("2035-12-31");
        assertThat(keyExchange.priority()).as("key exchange is exposed now, whatever the deadline")
                .isEqualTo(Priority.HIGH);
        assertThat(keyExchange.federalDeadline()).isEqualTo("2030-12-31");
    }

    /** HIGH: a classical host; LOW: a hybrid one; UNKNOWN: no host checked. */
    private static Assessment assessed(HndlRisk risk) {
        return switch (risk) {
            case HIGH -> new Assessment(risk, Reason.CLASSICAL_KEY_EXCHANGE, "shop.example.com");
            case LOW -> new Assessment(risk, Reason.HYBRID_KEY_EXCHANGE, "shop.example.com");
            case UNKNOWN -> HndlAssessor.NOT_CHECKED;
        };
    }

    private static Classification classification(QuantumStatus status, Finding finding) {
        return new Classification(status, finding, null, null, "ref", AlgorithmInfo.UNKNOWN, status, status);
    }
}
