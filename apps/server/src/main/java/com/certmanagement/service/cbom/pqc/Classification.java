// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom.pqc;

import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;

/**
 * The classifier's answer for one certificate.
 *
 * @param status           the quantum status: the worse of the public key's and the signature's; UNKNOWN when either is
 *                         unknown, unless a known part is already disallowed or a known key is classical
 * @param finding          why the status is what it is, for the remediation text
 * @param deprecationYear  the year after which the algorithm is deprecated, from the schedule; null if none
 * @param disallowedYear   the year after which it is disallowed, from the schedule; null if none or already
 * @param reference        the standard behind the status; null for approved post-quantum and unknown
 * @param publicKey        what the catalog knows about the public key
 * @param keyStatus        the public key's own status
 * @param signatureStatus  the issuer signature's own status; UNKNOWN when it is not recorded or not recognised
 */
public record Classification(QuantumStatus status, Finding finding, Integer deprecationYear,
                             Integer disallowedYear, String reference, AlgorithmInfo publicKey,
                             QuantumStatus keyStatus, QuantumStatus signatureStatus) {

    /** The reason behind a status, beyond the status itself. */
    public enum Finding {
        NONE,
        /** A classical key whose size or curve is not stored, so it may already be disallowed. */
        KEY_SIZE_UNKNOWN,
        /** A classical key below 112 bits of security, such as RSA-1024 or P-192. */
        WEAK_KEY,
        /** DSA, which FIPS 186-5 no longer approves for signing. */
        DSA,
        /** The issuer signed with MD5 or SHA-1. */
        WEAK_HASH,
        /** The issuer signed with an RSA or RSASSA-PSS key below 112 bits of security, such as RSA-1024. */
        WEAK_SIGNATURE_KEY,
        /** The key is post-quantum but the issuer signed with a quantum-vulnerable algorithm. */
        CLASSICAL_SIGNATURE,
        /** The key is post-quantum but the issuer's signature is not recorded or not recognised. */
        UNKNOWN_SIGNATURE
    }
}
