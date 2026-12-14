// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom.pqc;

/**
 * The dates and thresholds the classifier applies, kept as data so an organisation policy can replace
 * them without touching the rules.
 *
 * @param deprecatedAfterYear  quantum-vulnerable public-key algorithms are deprecated after the end of this
 *                             year; null when the schedule has no deprecation step
 * @param disallowedAfterYear  and disallowed after the end of this year
 * @param minimumClassicalBits below this classical strength a classical algorithm is disallowed now
 * @param reference            the document the schedule comes from, shown with each classification
 */
public record TransitionSchedule(Integer deprecatedAfterYear, int disallowedAfterYear, int minimumClassicalBits,
                                 String reference) {

    /**
     * NIST IR 8547 final (October 2026), Table 2 (signatures) and Table 4 (key establishment): ECDSA and
     * RSA at 112 bits or more, EdDSA at 128 bits or more, finite-field and elliptic-curve DH and MQV, and
     * RSA key transport are all deprecated after 2030 and disallowed after 2035, whatever their strength.
     * Below 112 bits they are already disallowed (SP 800-131A Rev. 2).
     */
    public static final TransitionSchedule NIST_IR_8547 =
            new TransitionSchedule(2030, 2035, 112, "NIST IR 8547 (final, Oct 2026)");
}
