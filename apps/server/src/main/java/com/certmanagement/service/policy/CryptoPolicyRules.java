// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.policy;

import com.certmanagement.dto.pqc.PqcScoring.Grade;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Handshake;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Result;
import com.certmanagement.service.cbom.pqc.AlgorithmCatalog;
import com.certmanagement.service.cbom.pqc.AlgorithmFamily;
import com.certmanagement.service.cbom.pqc.AlgorithmInfo;
import com.certmanagement.service.cbom.pqc.CertificateAlgorithms;
import com.certmanagement.service.cbom.pqc.Classification;
import com.certmanagement.service.pqc.PqcScore;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import static com.certmanagement.service.policy.CryptoPolicyParams.RSA;
import static com.certmanagement.service.policy.CryptoPolicyParams.TLS_VERSIONS;

/**
 * What each rule kind says and how it judges one asset. A check returns why the asset breaks the rule, or empty
 * when it complies. A fact the rule needs but the inventory does not hold is a violation: compliance that
 * cannot be shown is not assumed.
 */
public final class CryptoPolicyRules {

    /** Signature schemes whose hash is fixed inside the algorithm, so no separate hash is recorded for them. */
    private static final Set<AlgorithmFamily> HASH_INSIDE =
            EnumSet.of(AlgorithmFamily.ML_DSA, AlgorithmFamily.SLH_DSA, AlgorithmFamily.EDDSA);

    private CryptoPolicyRules() {
    }

    /** The rule as one line, for the rule list and the alert. */
    public static String describe(CryptoPolicyRuleKind kind, CryptoPolicyParams p) {
        return switch (kind) {
            case CERT_MIN_KEY_SIZE -> p.family() + " keys of at least " + p.minBits() + " bits";
            case CERT_FORBIDDEN_QUANTUM_STATUS -> "No certificate with quantum status " + String.join(" or ", p.values());
            case CERT_ALLOWED_KEY_ALGORITHMS -> "Certificate keys are " + names(p.values());
            case CERT_ALLOWED_SIGNATURE_ALGORITHMS -> "Certificates are signed with " + names(p.values());
            case CERT_ALLOWED_SIGNATURE_HASHES -> "Certificate signatures use " + String.join(", ", p.values());
            case ENDPOINT_PQ_KEY_EXCHANGE -> "Endpoints accept a post-quantum hybrid key exchange";
            case ENDPOINT_MIN_TLS_VERSION -> "Endpoints use " + p.minimum() + " or later, and nothing older";
            case ENDPOINT_MIN_GRADE -> "Endpoints grade " + p.minimum() + " or better";
            case ENDPOINT_ALLOWED_CIPHER_SUITES -> "Endpoints negotiate " + String.join(", ", p.values());
        };
    }

    /** Why the certificate breaks the rule, or empty. Endpoint rules never apply. */
    public static Optional<String> certificate(CryptoPolicyRuleKind kind, CryptoPolicyParams p,
                                               CertificateAlgorithms cert, Classification classification) {
        AlgorithmInfo key = classification.publicKey();
        return switch (kind) {
            case CERT_MIN_KEY_SIZE -> keySize(p, cert, key);
            case CERT_FORBIDDEN_QUANTUM_STATUS -> p.values().contains(classification.status().name())
                    ? Optional.of("Quantum status " + classification.status()
                            + (classification.reference() == null ? "" : " (" + classification.reference() + ")"))
                    : Optional.empty();
            case CERT_ALLOWED_KEY_ALGORITHMS -> !key.known() ? Optional.of("Key algorithm not recorded")
                    : allowed(key, p.values()) ? Optional.empty() : Optional.of(label(key) + " key");
            case CERT_ALLOWED_SIGNATURE_ALGORITHMS -> {
                AlgorithmInfo signature = signature(cert);
                yield !signature.known() ? Optional.of("Signature algorithm not recorded")
                        : allowed(signature, p.values()) ? Optional.empty()
                        : Optional.of("Signed with " + (cert.signatureAlgorithm() != null
                                ? cert.signatureAlgorithm() : label(signature)));
            }
            case CERT_ALLOWED_SIGNATURE_HASHES -> {
                AlgorithmInfo signature = signature(cert);
                String hash = cert.signatureHash() != null ? cert.signatureHash() : signature.hash();
                if (hash == null) {
                    yield HASH_INSIDE.contains(signature.family()) ? Optional.empty()
                            : Optional.of("Signature hash not recorded");
                }
                String wanted = CryptoPolicyParams.hashKey(hash);
                yield p.values().stream().anyMatch(v -> CryptoPolicyParams.hashKey(v).equals(wanted))
                        ? Optional.empty() : Optional.of("Signed with " + hash);
            }
            default -> Optional.empty();
        };
    }

    /**
     * Why the endpoint's last completed check breaks the rule, or empty. {@code grade} is the stored
     * pqc-score-v1 grade. Certificate rules never apply.
     */
    public static Optional<String> endpoint(CryptoPolicyRuleKind kind, CryptoPolicyParams p, Result result,
                                            String grade) {
        return switch (kind) {
            case ENDPOINT_PQ_KEY_EXCHANGE -> keyExchange(result);
            case ENDPOINT_MIN_TLS_VERSION -> tlsVersion(p.minimum(), result);
            case ENDPOINT_MIN_GRADE -> {
                int have = gradeRank(grade);
                if (have < 0) yield Optional.of("No grade recorded");
                yield have > gradeRank(p.minimum()) ? Optional.of("Grade " + grade) : Optional.empty();
            }
            case ENDPOINT_ALLOWED_CIPHER_SUITES -> {
                String suite = result.getCipherSuite();
                if (suite == null) yield Optional.of("Cipher suite not recorded");
                yield p.values().contains(suite.toUpperCase(Locale.ROOT)) ? Optional.empty()
                        : Optional.of("Negotiated " + suite);
            }
            default -> Optional.empty();
        };
    }

    private static Optional<String> keySize(CryptoPolicyParams p, CertificateAlgorithms cert, AlgorithmInfo key) {
        if (!key.known()) return Optional.of("Key algorithm not recorded");
        boolean rsa = RSA.equals(p.family());
        if (rsa ? key.family() != AlgorithmFamily.RSA && key.family() != AlgorithmFamily.RSA_PSS
                : key.family() != AlgorithmFamily.ECDSA) {
            return Optional.empty();
        }
        Integer bits = rsa ? cert.keySize() : curveBits(key.parameterSet(), cert.keySize());
        if (bits == null) return Optional.of(p.family() + " key size not recorded");
        if (bits >= p.minBits()) return Optional.empty();
        return Optional.of(rsa ? "RSA " + bits + "-bit key"
                : key.parameterSet() != null ? "EC key on " + key.parameterSet() : "EC " + bits + "-bit key");
    }

    private static Integer curveBits(String curve, Integer keySize) {
        if (curve == null) return keySize;
        return switch (curve) {
            case "P-192" -> 192;
            case "P-224" -> 224;
            case "P-256" -> 256;
            case "P-384" -> 384;
            case "P-521" -> 521;
            default -> keySize;
        };
    }

    /**
     * Passes when pqc-score-v1's PQ_KEY_EXCHANGE check would: a TLS 1.3 handshake accepted X25519MLKEM768 or one of
     * the SecP hybrids. Both probes refused is a violation; a probe that did not run cannot show compliance.
     */
    private static Optional<String> keyExchange(Result r) {
        if (PqcScore.postQuantum(r)) return Optional.empty();
        if (!PqcScore.TLS_13.equals(r.getTlsVersion())) {
            return Optional.of("Negotiated " + (r.getTlsVersion() == null ? "no TLS version" : r.getTlsVersion())
                    + ", which has no post-quantum key exchange");
        }
        boolean x25519Refused = PqcScore.REFUSED.equals(r.getPqKeyExchange());
        boolean othersRefused = PqcScore.REFUSED.equals(r.getOtherPqGroups());
        if (x25519Refused && othersRefused) return Optional.of("Accepts no post-quantum hybrid key exchange");
        if (x25519Refused) return Optional.of("Refuses X25519MLKEM768; the other hybrids were not tested");
        return Optional.of("Post-quantum key exchange not tested");
    }

    private static Optional<String> tlsVersion(String minimum, Result r) {
        int floor = TLS_VERSIONS.indexOf(minimum);
        int negotiated = TLS_VERSIONS.indexOf(r.getTlsVersion());
        if (negotiated < 0) return Optional.of("TLS version not recorded");
        if (negotiated < floor) return Optional.of("Negotiated " + r.getTlsVersion());
        if (floor > TLS_VERSIONS.indexOf("TLS 1.2")) {
            Optional<String> tls12 = older(r.getTls12(), "TLS 1.2");
            if (tls12.isPresent()) return tls12;
        }
        if (floor >= TLS_VERSIONS.indexOf("TLS 1.2")) {
            return older(r.getLegacyTls(), "TLS 1.0 or 1.1");
        }
        return Optional.empty();
    }

    /** An older version the floor excludes: refused passes; accepted or untested fails. */
    private static Optional<String> older(Handshake handshake, String version) {
        String acceptance = handshake == null ? null : handshake.getAcceptance();
        if (PqcScore.REFUSED.equals(acceptance)) return Optional.empty();
        return Optional.of(PqcScore.ACCEPTED.equals(acceptance) ? "Also accepts " + version
                : version + " support not tested");
    }

    /** 0 for A+, higher is worse; -1 for none. */
    private static int gradeRank(String grade) {
        List<String> labels = Arrays.stream(Grade.values()).map(Grade::label).toList();
        return grade == null ? -1 : labels.indexOf(grade);
    }

    private static AlgorithmInfo signature(CertificateAlgorithms cert) {
        AlgorithmInfo info = AlgorithmCatalog.byOid(cert.signatureAlgorithmOid());
        return info.known() ? info : AlgorithmCatalog.byName(cert.signatureAlgorithm());
    }

    private static boolean allowed(AlgorithmInfo info, List<String> values) {
        return values.stream().anyMatch(v -> v.equals(info.family().name())
                || v.equalsIgnoreCase(info.parameterSet()));
    }

    private static String label(AlgorithmInfo info) {
        String family = info.family().name().replace('_', '-');
        if (info.parameterSet() == null) return family;
        return info.family() == AlgorithmFamily.ECDSA ? "ECDSA " + info.parameterSet() : info.parameterSet();
    }

    private static String names(List<String> values) {
        return String.join(", ", values.stream().map(v -> v.replace('_', '-')).toList());
    }
}
