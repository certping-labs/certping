// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.policy;

import java.util.List;

import static com.certmanagement.service.policy.CryptoPolicyRuleKind.CERT_ALLOWED_KEY_ALGORITHMS;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.CERT_ALLOWED_SIGNATURE_ALGORITHMS;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.CERT_ALLOWED_SIGNATURE_HASHES;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.ENDPOINT_ALLOWED_CIPHER_SUITES;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.ENDPOINT_MIN_TLS_VERSION;
import static com.certmanagement.service.policy.CryptoPolicyRuleKind.ENDPOINT_PQ_KEY_EXCHANGE;

/** Built-in sets of rules an organization adds in one step. */
public enum CryptoPolicyPreset {

    /**
     * NSA's CNSA 2.0 suite: ML-KEM-1024 for key establishment, ML-DSA-87 for signatures, SHA-384 or SHA-512 and
     * AES-256. Few public CAs issue ML-DSA certificates and few servers offer ML-KEM-1024 yet, so most assets
     * fail it today; it shows the distance to the target, not a defect.
     */
    CNSA_2_0("CNSA 2.0", List.of(
            new Rule(CERT_ALLOWED_KEY_ALGORITHMS, CryptoPolicyParams.anyOf("ML-DSA-87", "ML-KEM-1024")),
            new Rule(CERT_ALLOWED_SIGNATURE_ALGORITHMS, CryptoPolicyParams.anyOf("ML-DSA-87")),
            new Rule(CERT_ALLOWED_SIGNATURE_HASHES, CryptoPolicyParams.anyOf("SHA-384", "SHA-512")),
            new Rule(ENDPOINT_PQ_KEY_EXCHANGE, CryptoPolicyParams.minimum(CryptoPolicyParams.ML_KEM_1024)),
            new Rule(ENDPOINT_MIN_TLS_VERSION, CryptoPolicyParams.minimum("TLS 1.3")),
            new Rule(ENDPOINT_ALLOWED_CIPHER_SUITES, CryptoPolicyParams.anyOf("TLS_AES_256_GCM_SHA384"))));

    public record Rule(CryptoPolicyRuleKind kind, CryptoPolicyParams params) {
    }

    private final String label;
    private final List<Rule> rules;

    CryptoPolicyPreset(String label, List<Rule> rules) {
        this.label = label;
        this.rules = rules;
    }

    public String label() {
        return label;
    }

    public List<Rule> rules() {
        return rules;
    }
}
