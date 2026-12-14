// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.policy;

import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.dto.pqc.PqcScoring.Grade;
import com.certmanagement.exception.BadRequestException;
import com.certmanagement.service.cbom.pqc.AlgorithmCatalog;
import com.certmanagement.service.cbom.pqc.AlgorithmFamily;
import com.certmanagement.service.cbom.pqc.AlgorithmInfo;
import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * A rule's settings; which ones a kind reads is in {@link CryptoPolicyRuleKind}. {@link #normalize} validates
 * them for the kind and keeps only those, in canonical spelling, so evaluation never sees an unknown value.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CryptoPolicyParams(String family, Integer minBits, String minimum, List<String> values) {

    public static final String RSA = "RSA";
    public static final String EC = "EC";
    public static final String HYBRID = "HYBRID";
    public static final String ML_KEM_1024 = "ML_KEM_1024";
    public static final List<String> TLS_VERSIONS = List.of("TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3");
    static final List<String> HASHES = List.of("SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384",
            "SHA3-512", "SHAKE128", "SHAKE256");
    static final int MAX_VALUES = 20;

    private static final Pattern CIPHER_SUITE = Pattern.compile("^TLS_[A-Z0-9_]{1,80}$");
    private static final Map<String, String> HASH_BY_KEY = HASHES.stream()
            .collect(Collectors.toUnmodifiableMap(CryptoPolicyParams::hashKey, Function.identity()));

    public static CryptoPolicyParams minKeySize(String family, int minBits) {
        return new CryptoPolicyParams(family, minBits, null, null);
    }

    public static CryptoPolicyParams minimum(String minimum) {
        return new CryptoPolicyParams(null, null, minimum, null);
    }

    public static CryptoPolicyParams anyOf(String... values) {
        return new CryptoPolicyParams(null, null, null, List.of(values));
    }

    /** The settings {@code kind} reads, validated and in canonical spelling. */
    public static CryptoPolicyParams normalize(CryptoPolicyRuleKind kind, CryptoPolicyParams params) {
        if (kind == null) {
            throw new BadRequestException("Choose what the rule checks.");
        }
        CryptoPolicyParams p = params == null ? new CryptoPolicyParams(null, null, null, null) : params;
        return switch (kind) {
            case CERT_MIN_KEY_SIZE -> {
                String family = p.family() == null ? RSA : p.family().trim().toUpperCase(Locale.ROOT);
                if (!RSA.equals(family) && !EC.equals(family)) {
                    throw new BadRequestException("The key family is RSA or EC.");
                }
                int low = RSA.equals(family) ? 1024 : 160;
                int high = RSA.equals(family) ? 16384 : 521;
                if (p.minBits() == null || p.minBits() < low || p.minBits() > high) {
                    throw new BadRequestException("The minimum " + family + " key size is between " + low + " and "
                            + high + " bits.");
                }
                yield minKeySize(family, p.minBits());
            }
            case CERT_FORBIDDEN_QUANTUM_STATUS -> list(p.values(), value -> {
                try {
                    return QuantumStatus.valueOf(value.toUpperCase(Locale.ROOT)).name();
                } catch (IllegalArgumentException e) {
                    throw new BadRequestException("Unknown quantum status: " + value);
                }
            });
            case CERT_ALLOWED_KEY_ALGORITHMS, CERT_ALLOWED_SIGNATURE_ALGORITHMS ->
                    list(p.values(), CryptoPolicyParams::algorithm);
            case CERT_ALLOWED_SIGNATURE_HASHES -> list(p.values(), value -> {
                String hash = HASH_BY_KEY.get(hashKey(value));
                if (hash == null) {
                    throw new BadRequestException("Unknown signature hash: " + value + ". Use one of " + HASHES + ".");
                }
                return hash;
            });
            case ENDPOINT_PQ_KEY_EXCHANGE -> {
                String minimum = p.minimum() == null ? HYBRID : p.minimum().trim().toUpperCase(Locale.ROOT);
                if (!HYBRID.equals(minimum) && !ML_KEM_1024.equals(minimum)) {
                    throw new BadRequestException("The key exchange requirement is HYBRID or ML_KEM_1024.");
                }
                yield minimum(minimum);
            }
            case ENDPOINT_MIN_TLS_VERSION -> {
                String minimum = p.minimum() == null ? null : p.minimum().trim().toUpperCase(Locale.ROOT)
                        .replace("TLSV", "TLS ").replaceAll("\\s+", " ");
                if (!"TLS 1.2".equals(minimum) && !"TLS 1.3".equals(minimum)) {
                    throw new BadRequestException("The minimum TLS version is TLS 1.2 or TLS 1.3.");
                }
                yield minimum(minimum);
            }
            case ENDPOINT_MIN_GRADE -> {
                String minimum = p.minimum() == null ? "" : p.minimum().trim().toUpperCase(Locale.ROOT);
                if (Arrays.stream(Grade.values()).noneMatch(g -> g.label().equals(minimum)) || "F".equals(minimum)) {
                    throw new BadRequestException("The minimum grade is one of A+, A, B, C or D.");
                }
                yield minimum(minimum);
            }
            case ENDPOINT_ALLOWED_CIPHER_SUITES -> list(p.values(), value -> {
                String suite = value.trim().toUpperCase(Locale.ROOT);
                if (!CIPHER_SUITE.matcher(suite).matches()) {
                    throw new BadRequestException("Not a TLS cipher suite name: " + value);
                }
                return suite;
            });
        };
    }

    /** A family (ML_DSA, RSA), a parameter set (ML-DSA-87) or a curve (P-384), in the catalog's spelling. */
    static String algorithm(String value) {
        String trimmed = value.trim();
        try {
            AlgorithmFamily family = AlgorithmFamily.valueOf(trimmed.toUpperCase(Locale.ROOT).replace('-', '_'));
            if (family != AlgorithmFamily.UNKNOWN) return family.name();
        } catch (IllegalArgumentException ignored) {
            // Not a family name; try a parameter set or a curve.
        }
        AlgorithmCatalog.Curve curve = AlgorithmCatalog.curve(trimmed);
        if (curve != null) return curve.name();
        AlgorithmInfo info = AlgorithmCatalog.byName(trimmed);
        if (!info.known()) {
            throw new BadRequestException("Unknown algorithm: " + value);
        }
        return info.parameterSet() != null ? info.parameterSet() : info.family().name();
    }

    /** SHA-256, SHA256 and sha-256 alike. */
    static String hashKey(String hash) {
        return hash == null ? "" : hash.trim().toUpperCase(Locale.ROOT).replace("-", "").replace("_", "");
    }

    private static CryptoPolicyParams list(List<String> values, Function<String, String> canonical) {
        if (values == null || values.isEmpty()) {
            throw new BadRequestException("List at least one value.");
        }
        if (values.size() > MAX_VALUES) {
            throw new BadRequestException("List at most " + MAX_VALUES + " values.");
        }
        Set<String> result = new LinkedHashSet<>();
        for (String value : values) {
            if (value == null || value.isBlank()) {
                throw new BadRequestException("A listed value is empty.");
            }
            result.add(canonical.apply(value));
        }
        return new CryptoPolicyParams(null, null, null, new ArrayList<>(result));
    }
}
