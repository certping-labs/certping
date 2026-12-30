// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom.pqc;

import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.service.cbom.pqc.Classification.Finding;

import java.util.Locale;
import java.util.Set;

/**
 * Classifies a certificate's public key and issuer signature against a {@link TransitionSchedule}.
 *
 * <ul>
 *   <li>Classical keys below the schedule's minimum strength (RSA under 2048 bits, P-192) and DSA are
 *       {@code DISALLOWED_NOW} (SP 800-131A Rev. 2, FIPS 186-5), as is an issuer signature with MD5 or SHA-1,
 *       or one made with an RSA or RSASSA-PSS key below that minimum (the issuer's key size, read from the
 *       signature's length). An RSA signature whose size is not recorded, and every ECDSA signature, are judged
 *       by family only.</li>
 *   <li>Every other quantum-vulnerable key (RSA, ECDSA, EdDSA, X25519, X448, DH) is {@code DEPRECATED_2030}
 *       under final NIST IR 8547, whatever its strength; {@code DISALLOWED_2035} only when a schedule has no
 *       deprecation step.</li>
 *   <li>ML-DSA, SLH-DSA, ML-KEM, LMS/HSS and XMSS (by OID) are {@code PQC_COMPLIANT}; composite ML-DSA is
 *       {@code HYBRID_COMPOSITE}; FN-DSA (Falcon) is {@code PQC_DRAFT} until FIPS 206 is final.</li>
 *   <li>The certificate gets the worse of its key's and its signature's status, so a post-quantum key under
 *       an RSA signature is not counted as post-quantum. A post-quantum key whose signature is not recognised
 *       or not recorded is {@code UNKNOWN}, never compliant; an unknown key is {@code UNKNOWN} unless its
 *       signature is already disallowed.</li>
 * </ul>
 */
public final class QuantumClassifier {

    private static final String SP_800_131A = "NIST SP 800-131A Rev. 2";
    private static final String FIPS_186_5 = "FIPS 186-5";
    private static final String FIPS_206_DRAFT = "FIPS 206 (draft)";
    private static final Set<String> WEAK_HASHES = Set.of("MD2", "MD5", "SHA-1", "SHA1");

    private final TransitionSchedule schedule;

    public QuantumClassifier(TransitionSchedule schedule) {
        this.schedule = schedule;
    }

    public TransitionSchedule schedule() {
        return schedule;
    }

    public Classification classify(CertificateAlgorithms cert) {
        AlgorithmInfo key = publicKey(cert);
        Verdict keyVerdict = keyVerdict(key);
        Verdict signature = signatureVerdict(cert);

        Verdict result;
        if (keyVerdict.status() == QuantumStatus.UNKNOWN) {
            result = signature != null && signature.status() == QuantumStatus.DISALLOWED_NOW ? signature : keyVerdict;
        } else if (signature == null && !key.quantumVulnerable()) {
            result = new Verdict(QuantumStatus.UNKNOWN, Finding.UNKNOWN_SIGNATURE, null);
        } else if (signature == null || severity(signature.status()) <= severity(keyVerdict.status())) {
            result = keyVerdict;
        } else if (!key.quantumVulnerable() && signature.status() == deprecatedStatus()) {
            result = new Verdict(signature.status(), Finding.CLASSICAL_SIGNATURE, schedule.reference());
        } else {
            result = signature;
        }
        return new Classification(result.status(), result.finding(), deprecationYear(result.status()),
                disallowedYear(result.status()), result.reference(), key, keyVerdict.status(),
                signature == null ? QuantumStatus.UNKNOWN : signature.status());
    }

    /**
     * The public key from its OID, else its name, refined by the reported parameter set and curve; the CBOM
     * describes keys with this, so its algorithm components say what the report classified.
     */
    public AlgorithmInfo publicKey(CertificateAlgorithms cert) {
        AlgorithmInfo info = AlgorithmCatalog.byOid(cert.publicKeyAlgorithmOid());
        if (!info.known()) info = byName(stripSize(cert.publicKeyAlgorithm()));
        if (info.known() && info.parameterSet() == null && cert.publicKeyParameterSet() != null) {
            AlgorithmInfo named = AlgorithmCatalog.byName(cert.publicKeyParameterSet());
            if (named.family() == info.family()) info = named;
        }
        return switch (info.family()) {
            case RSA, RSA_PSS, DSA, DH -> info.withClassicalBits(finiteFieldBits(keySize(cert)));
            case ECDSA -> ecdsa(info, cert);
            default -> info;
        };
    }

    /** The issuer's signature algorithm from its OID, else its name; Java names one it does not know by its OID. */
    public static AlgorithmInfo signature(CertificateAlgorithms cert) {
        AlgorithmInfo info = AlgorithmCatalog.byOid(cert.signatureAlgorithmOid());
        if (!info.known()) info = byName(cert.signatureAlgorithm());
        return info.known() ? info : AlgorithmCatalog.byOid(cert.signatureAlgorithm());
    }

    /** By name, except XMSS: SP 800-208 approves only some of its parameter sets, and the name does not say which. */
    private static AlgorithmInfo byName(String name) {
        AlgorithmInfo info = AlgorithmCatalog.byName(name);
        return info.family() == AlgorithmFamily.XMSS ? AlgorithmInfo.UNKNOWN : info;
    }

    /** The signature's stored OID, or its name when that is an OID the catalog knows. */
    public static String signatureOid(CertificateAlgorithms cert) {
        if (cert.signatureAlgorithmOid() != null) return cert.signatureAlgorithmOid();
        return AlgorithmCatalog.byOid(cert.signatureAlgorithm()).known() ? cert.signatureAlgorithm() : null;
    }

    private Verdict keyVerdict(AlgorithmInfo key) {
        return switch (key.family()) {
            case UNKNOWN -> new Verdict(QuantumStatus.UNKNOWN, Finding.NONE, null);
            case DSA -> new Verdict(QuantumStatus.DISALLOWED_NOW, Finding.DSA, FIPS_186_5);
            case ML_DSA, SLH_DSA, ML_KEM, LMS, XMSS -> new Verdict(QuantumStatus.PQC_COMPLIANT, Finding.NONE, null);
            case COMPOSITE_ML_DSA -> new Verdict(QuantumStatus.HYBRID_COMPOSITE, Finding.NONE, schedule.reference());
            case FN_DSA -> new Verdict(QuantumStatus.PQC_DRAFT, Finding.NONE, FIPS_206_DRAFT);
            case RSA, RSA_PSS, ECDSA, EDDSA, XDH, DH -> key.classicalBits() == null
                    ? new Verdict(deprecatedStatus(), Finding.KEY_SIZE_UNKNOWN, schedule.reference())
                    : classicalVerdict(key.classicalBits(), Finding.WEAK_KEY);
        };
    }

    /** A classical key's verdict from its strength: {@code weak} below the schedule's minimum, else deprecated. */
    private Verdict classicalVerdict(int classicalBits, Finding weak) {
        if (classicalBits < schedule.minimumClassicalBits()) {
            return new Verdict(QuantumStatus.DISALLOWED_NOW, weak, SP_800_131A);
        }
        return new Verdict(deprecatedStatus(), Finding.NONE, schedule.reference());
    }

    /** The issuer signature's verdict, or null when nothing is known about it. */
    private Verdict signatureVerdict(CertificateAlgorithms cert) {
        AlgorithmInfo signature = signature(cert);
        String hash = cert.signatureHash() != null ? cert.signatureHash() : signature.hash();
        if (hash != null && WEAK_HASHES.contains(hash.toUpperCase(Locale.ROOT))) {
            return new Verdict(QuantumStatus.DISALLOWED_NOW, Finding.WEAK_HASH, SP_800_131A);
        }
        return switch (signature.family()) {
            case UNKNOWN, ML_KEM -> null;
            case DSA -> new Verdict(QuantumStatus.DISALLOWED_NOW, Finding.DSA, FIPS_186_5);
            case ML_DSA, SLH_DSA, LMS, XMSS -> new Verdict(QuantumStatus.PQC_COMPLIANT, Finding.NONE, null);
            case COMPOSITE_ML_DSA -> new Verdict(QuantumStatus.HYBRID_COMPOSITE, Finding.NONE, schedule.reference());
            case FN_DSA -> new Verdict(QuantumStatus.PQC_DRAFT, Finding.NONE, FIPS_206_DRAFT);
            case RSA, RSA_PSS -> {
                Integer issuerBits = finiteFieldBits(cert.signatureKeySize());
                yield issuerBits == null ? new Verdict(deprecatedStatus(), Finding.NONE, schedule.reference())
                        : classicalVerdict(issuerBits, Finding.WEAK_SIGNATURE_KEY);
            }
            case ECDSA, EDDSA, XDH, DH -> new Verdict(deprecatedStatus(), Finding.NONE, schedule.reference());
        };
    }

    private AlgorithmInfo ecdsa(AlgorithmInfo info, CertificateAlgorithms cert) {
        AlgorithmCatalog.Curve curve = AlgorithmCatalog.curve(cert.curve());
        if (curve == null) curve = AlgorithmCatalog.curve(cert.publicKeyParameterSet());
        if (curve == null) curve = AlgorithmCatalog.curve(sizeSuffix(cert.publicKeyAlgorithm()));
        if (curve != null) return info.withParameterSet(curve.name()).withClassicalBits(curve.classicalBits());
        Integer size = keySize(cert);
        return info.withClassicalBits(size == null ? null : size / 2);
    }

    private QuantumStatus deprecatedStatus() {
        return schedule.deprecatedAfterYear() != null ? QuantumStatus.DEPRECATED_2030 : QuantumStatus.DISALLOWED_2035;
    }

    private Integer deprecationYear(QuantumStatus status) {
        return status == QuantumStatus.DEPRECATED_2030 ? schedule.deprecatedAfterYear() : null;
    }

    private Integer disallowedYear(QuantumStatus status) {
        return status == QuantumStatus.DEPRECATED_2030 || status == QuantumStatus.DISALLOWED_2035
                ? schedule.disallowedAfterYear() : null;
    }

    /** Worse statuses rank higher; UNKNOWN is handled before ranking. */
    private static int severity(QuantumStatus status) {
        return switch (status) {
            case DISALLOWED_NOW -> 6;
            case DEPRECATED_2030 -> 5;
            case DISALLOWED_2035 -> 4;
            case PQC_DRAFT -> 3;
            case HYBRID_COMPOSITE -> 2;
            case PQC_COMPLIANT -> 1;
            case UNKNOWN -> 0;
        };
    }

    /** SP 800-57 Part 1 Table 2: the classical strength of an RSA, DSA or DH modulus. */
    static Integer finiteFieldBits(Integer modulusBits) {
        if (modulusBits == null) return null;
        if (modulusBits >= 15360) return 256;
        if (modulusBits >= 7680) return 192;
        if (modulusBits >= 3072) return 128;
        if (modulusBits >= 2048) return 112;
        return 80;
    }

    /** The size the key reports, or the one in a provider name such as RSA_2048 or RSA-4096. */
    private static Integer keySize(CertificateAlgorithms cert) {
        if (cert.keySize() != null) return cert.keySize();
        String suffix = sizeSuffix(cert.publicKeyAlgorithm());
        return suffix != null && suffix.chars().allMatch(Character::isDigit) ? Integer.valueOf(suffix) : null;
    }

    /** "RSA" for "RSA_2048", "EC" for "EC_prime256v1"; names without a suffix are returned unchanged. */
    private static String stripSize(String name) {
        if (name == null) return null;
        String suffix = sizeSuffix(name);
        if (suffix == null) return name;
        String head = name.substring(0, name.length() - suffix.length() - 1);
        return AlgorithmCatalog.byName(head).known() ? head : name;
    }

    private static String sizeSuffix(String name) {
        if (name == null) return null;
        String trimmed = name.trim();
        int cut = Math.max(Math.max(trimmed.lastIndexOf('_'), trimmed.lastIndexOf('-')), trimmed.lastIndexOf(' '));
        if (cut <= 0 || cut == trimmed.length() - 1) return null;
        String head = trimmed.substring(0, cut).toUpperCase(Locale.ROOT);
        return switch (head) {
            case "RSA", "EC", "ECDSA", "DSA", "DH" -> trimmed.substring(cut + 1);
            default -> null;
        };
    }

    private record Verdict(QuantumStatus status, Finding finding, String reference) {}
}
