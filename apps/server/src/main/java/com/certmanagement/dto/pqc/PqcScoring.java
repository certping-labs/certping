// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.dto.pqc;

import com.fasterxml.jackson.annotation.JsonValue;
import io.swagger.v3.oas.annotations.media.Schema;

/** The vocabulary of pqc-score-v1: its checks, their statuses, the grades and the caps that lower them. */
public final class PqcScoring {

    private PqcScoring() {
    }

    @Schema(type = "string", allowableValues = {"A+", "A", "B", "C", "D", "F"})
    public enum Grade {
        A_PLUS("A+"), A("A"), B("B"), C("C"), D("D"), F("F");

        private final String label;

        Grade(String label) {
            this.label = label;
        }

        @JsonValue
        public String label() {
            return label;
        }
    }

    /** Why a grade is lower than its score's band, and the best grade each allows. */
    public enum GradeCap {
        UNTRUSTED_CHAIN(Grade.F), NAME_MISMATCH(Grade.F), CA_KEY_DISTRUSTED(Grade.F), LEGACY_ALGORITHMS(Grade.D),
        NO_PQ_KEY_EXCHANGE(Grade.C), CHAIN_TRUNCATED(Grade.A);

        private final Grade ceiling;

        GradeCap(Grade ceiling) {
            this.ceiling = ceiling;
        }

        public Grade ceiling() {
            return ceiling;
        }
    }

    public enum CheckId {
        PQ_KEY_EXCHANGE, PQ_GROUPS, TLS13, CIPHER, TLS12_FALLBACK, TLS12_FORWARD_SECRECY, NO_LEGACY_TLS, CERT_NAME,
        CERT_CHAIN, CERT_SIGNATURE, CERT_KEY_STRENGTH, CA_KEY, CERT_LIFETIME, LEGACY_ALGORITHMS
    }

    public enum CheckStatus { PASS, WARN, FAIL, INFO, NOT_TESTED }

    /**
     * @param points    what the host earned, 0 to maxPoints
     * @param maxPoints the check's weight; 0 for a check that only reports, or only caps the grade
     * @param detail    one plain sentence about this host
     * @param value     the fact observed, such as {@code X25519MLKEM768}; {@code null} when not tested
     */
    public record Check(
            CheckId id,
            CheckStatus status,
            int points,
            int maxPoints,
            @Schema(example = "The server accepted X25519MLKEM768, a hybrid post-quantum key exchange.") String detail,
            @Schema(example = "X25519MLKEM768", nullable = true) String value) {
    }
}
