// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom.pqc;

import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.COMPOSITE_ML_DSA;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.DH;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.DSA;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.ECDSA;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.EDDSA;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.FN_DSA;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.LMS;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.ML_DSA;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.ML_KEM;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.RSA;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.RSA_PSS;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.SLH_DSA;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.XDH;
import static com.certmanagement.service.cbom.pqc.AlgorithmFamily.XMSS;

/**
 * Public key and signature algorithms by OID, with a fallback on the names the JDK, BouncyCastle and the
 * cloud providers use, for rows stored before CertPing kept OIDs.
 *
 * <p>Sources: FIPS 204 and 205 and the NIST CSOR registry (ML-DSA, SLH-DSA, ML-KEM and their categories,
 * which NIST IR 8547 Tables 3 and 5 repeat), RFC 8017 and RFC 4055 (RSA), RFC 5480 and RFC 5758 (ECDSA),
 * RFC 8410 (Ed25519, Ed448, X25519, X448), RFC 8708 (HSS/LMS), SEC 2 and SP 800-186 (curves), and the
 * BouncyCastle 1.87 identifiers for XMSS, and for composite ML-DSA and Falcon, whose IETF and NIST OIDs are not
 * final.
 */
public final class AlgorithmCatalog {

    private static final String NIST_SIG = "2.16.840.1.101.3.4.3.";
    private static final String NIST_KEM = "2.16.840.1.101.3.4.4.";
    /** BouncyCastle's composite ML-DSA arcs (Entrust, from the LAMPS composite drafts). */
    private static final List<String> COMPOSITE_ARCS =
            List.of("2.16.840.1.114027.80.8.1.", "2.16.840.1.114027.80.9.1.", "1.3.9999.7.");
    /** BouncyCastle and Open Quantum Safe Falcon arcs; Falcon hybrids there are still FN-DSA drafts. */
    private static final String FALCON_ARC = "1.3.9999.3.";
    private static final String BC_FALCON = "1.3.6.1.4.1.22554.2.7";

    private static final Map<String, AlgorithmInfo> BY_OID = new HashMap<>();
    private static final Map<String, Curve> CURVES = new HashMap<>();
    private static final Map<String, String> COMPOSITE_LEVELS = new HashMap<>();

    /** A named elliptic curve: its NIST name when it has one, and its classical strength. */
    public record Curve(String name, int classicalBits) {}

    static {
        publicKey("1.2.840.113549.1.1.1", AlgorithmInfo.classical(RSA, null, null));
        publicKey("1.2.840.113549.1.1.10", AlgorithmInfo.classical(RSA_PSS, null, null));
        publicKey("1.2.840.113549.1.1.7", AlgorithmInfo.classical(RSA, null, null));
        publicKey("1.2.840.10040.4.1", AlgorithmInfo.classical(DSA, null, null));
        publicKey("1.2.840.10045.2.1", AlgorithmInfo.classical(ECDSA, null, null));
        publicKey("1.3.132.1.12", AlgorithmInfo.classical(ECDSA, null, null));
        publicKey("1.3.132.1.13", AlgorithmInfo.classical(ECDSA, null, null));
        publicKey("1.3.101.110", AlgorithmInfo.classical(XDH, "X25519", 128));
        publicKey("1.3.101.111", AlgorithmInfo.classical(XDH, "X448", 224));
        publicKey("1.3.101.112", AlgorithmInfo.classical(EDDSA, "Ed25519", 128));
        publicKey("1.3.101.113", AlgorithmInfo.classical(EDDSA, "Ed448", 224));
        publicKey("1.2.840.10046.2.1", AlgorithmInfo.classical(DH, null, null));
        publicKey("1.2.840.113549.1.3.1", AlgorithmInfo.classical(DH, null, null));

        // FIPS 204: ML-DSA, and HashML-DSA with SHA-512.
        postQuantum(NIST_SIG + "17", ML_DSA, "ML-DSA-44", 2, 128);
        postQuantum(NIST_SIG + "18", ML_DSA, "ML-DSA-65", 3, 192);
        postQuantum(NIST_SIG + "19", ML_DSA, "ML-DSA-87", 5, 256);
        postQuantum(NIST_SIG + "32", ML_DSA, "HashML-DSA-44", 2, 128);
        postQuantum(NIST_SIG + "33", ML_DSA, "HashML-DSA-65", 3, 192);
        postQuantum(NIST_SIG + "34", ML_DSA, "HashML-DSA-87", 5, 256);
        // FIPS 205: SLH-DSA (arcs 20 to 31) and HashSLH-DSA (35 to 46), in the same order of sets.
        String[] slh = {"SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"};
        for (int i = 0; i < slh.length; i++) {
            int bits = Integer.parseInt(slh[i].substring(slh[i].indexOf('-') + 1, slh[i].length() - 1));
            int category = bits == 128 ? 1 : bits == 192 ? 3 : 5;
            postQuantum(NIST_SIG + (20 + i), SLH_DSA, "SLH-DSA-" + slh[i], category, bits);
            postQuantum(NIST_SIG + (35 + i), SLH_DSA, "HashSLH-DSA-" + slh[i], category, bits);
        }
        // FIPS 203: ML-KEM.
        postQuantum(NIST_KEM + "1", ML_KEM, "ML-KEM-512", 1, 128);
        postQuantum(NIST_KEM + "2", ML_KEM, "ML-KEM-768", 3, 192);
        postQuantum(NIST_KEM + "3", ML_KEM, "ML-KEM-1024", 5, 256);
        // SP 800-208 stateful hash-based signatures: HSS/LMS (RFC 8708), XMSS and XMSS^MT.
        publicKey("1.2.840.113549.1.9.16.3.17", AlgorithmInfo.postQuantum(LMS, "HSS/LMS", null, null));
        publicKey("1.3.6.1.5.5.7.6.34", AlgorithmInfo.postQuantum(XMSS, "XMSS", null, null));
        publicKey("1.3.6.1.5.5.7.6.35", AlgorithmInfo.postQuantum(XMSS, "XMSS^MT", null, null));
        // Of BouncyCastle's own XMSS OIDs, SP 800-208 section 5 approves only plain SHA-256: it rules out SHA-512
        // and SHAKE128, and .8 (SHAKE256) and the pre-hash OIDs do not say whether the key's set is approved.
        publicKey("1.3.6.1.4.1.22554.2.2.5", AlgorithmInfo.postQuantum(XMSS, null, null, null));
        publicKey("1.3.6.1.4.1.22554.2.3.5", AlgorithmInfo.postQuantum(XMSS, null, null, null));
        // FN-DSA (Falcon): FIPS 206 not final; BouncyCastle 1.87 identifiers.
        publicKey("1.3.9999.3.6", AlgorithmInfo.postQuantum(FN_DSA, "Falcon-512", 1, 128));
        publicKey("1.3.9999.3.9", AlgorithmInfo.postQuantum(FN_DSA, "Falcon-1024", 5, 256));
        publicKey("1.3.9999.3.11", AlgorithmInfo.postQuantum(FN_DSA, "Falcon-512", 1, 128));
        publicKey("1.3.9999.3.14", AlgorithmInfo.postQuantum(FN_DSA, "Falcon-1024", 5, 256));
        publicKey("1.3.9999.3.16", AlgorithmInfo.postQuantum(FN_DSA, "Falcon-padded-512", 1, 128));
        publicKey("1.3.9999.3.19", AlgorithmInfo.postQuantum(FN_DSA, "Falcon-padded-1024", 5, 256));

        // Signature algorithms: the family and the digest.
        signature("1.2.840.113549.1.1.2", RSA, "MD2");
        signature("1.2.840.113549.1.1.4", RSA, "MD5");
        signature("1.2.840.113549.1.1.5", RSA, "SHA-1");
        signature("1.2.840.113549.1.1.14", RSA, "SHA-224");
        signature("1.2.840.113549.1.1.11", RSA, "SHA-256");
        signature("1.2.840.113549.1.1.12", RSA, "SHA-384");
        signature("1.2.840.113549.1.1.13", RSA, "SHA-512");
        signature("1.2.840.113549.1.1.15", RSA, "SHA-512/224");
        signature("1.2.840.113549.1.1.16", RSA, "SHA-512/256");
        signature("1.2.840.10040.4.3", DSA, "SHA-1");
        signature(NIST_SIG + "1", DSA, "SHA-224");
        signature(NIST_SIG + "2", DSA, "SHA-256");
        signature("1.2.840.10045.4.1", ECDSA, "SHA-1");
        signature("1.2.840.10045.4.3.1", ECDSA, "SHA-224");
        signature("1.2.840.10045.4.3.2", ECDSA, "SHA-256");
        signature("1.2.840.10045.4.3.3", ECDSA, "SHA-384");
        signature("1.2.840.10045.4.3.4", ECDSA, "SHA-512");
        signature(NIST_SIG + "9", ECDSA, "SHA3-224");
        signature(NIST_SIG + "10", ECDSA, "SHA3-256");
        signature(NIST_SIG + "11", ECDSA, "SHA3-384");
        signature(NIST_SIG + "12", ECDSA, "SHA3-512");
        signature(NIST_SIG + "13", RSA, "SHA3-224");
        signature(NIST_SIG + "14", RSA, "SHA3-256");
        signature(NIST_SIG + "15", RSA, "SHA3-384");
        signature(NIST_SIG + "16", RSA, "SHA3-512");

        compositeLevels("2.16.840.1.114027.80.9.1.", "44", 0, 3);
        compositeLevels("2.16.840.1.114027.80.9.1.", "65", 4, 11);
        compositeLevels("2.16.840.1.114027.80.9.1.", "87", 12, 17);
        compositeLevels("2.16.840.1.114027.80.8.1.", "44", 1, 5);
        compositeLevels("2.16.840.1.114027.80.8.1.", "65", 6, 10);
        compositeLevels("2.16.840.1.114027.80.8.1.", "87", 11, 13);
        compositeLevels("2.16.840.1.114027.80.8.1.", "65", 26, 29);
        compositeLevels("2.16.840.1.114027.80.8.1.", "87", 31, 33);
        compositeLevels("2.16.840.1.114027.80.8.1.", "65", 34, 35);
        compositeLevels("2.16.840.1.114027.80.8.1.", "44", 40, 43);
        compositeLevels("2.16.840.1.114027.80.8.1.", "65", 44, 50);
        compositeLevels("2.16.840.1.114027.80.8.1.", "87", 51, 53);
        compositeLevels("1.3.9999.7.", "44", 5, 6);
        compositeLevels("1.3.9999.7.", "65", 7, 7);
        compositeLevels("1.3.9999.7.", "87", 8, 8);

        curve("P-192", 96, "1.2.840.10045.3.1.1", "secp192r1", "prime192v1");
        curve("P-224", 112, "1.3.132.0.33", "secp224r1");
        curve("P-256", 128, "1.2.840.10045.3.1.7", "secp256r1", "prime256v1");
        curve("P-384", 192, "1.3.132.0.34", "secp384r1");
        curve("P-521", 256, "1.3.132.0.35", "secp521r1");
        curve("secp256k1", 128, "1.3.132.0.10");
        curve("brainpoolP256r1", 128, "1.3.36.3.3.2.8.1.1.7");
        curve("brainpoolP384r1", 192, "1.3.36.3.3.2.8.1.1.11");
        curve("brainpoolP512r1", 256, "1.3.36.3.3.2.8.1.1.13");
    }

    /** ML-DSA-65, MLDSA65, ML_DSA_65 and the JDK's bare ML-DSA. */
    private static final Pattern ML_DSA_NAME = Pattern.compile("^(HASH)?ML-?DSA(?:-?(44|65|87))?$");
    private static final Pattern ML_KEM_NAME = Pattern.compile("^ML-?KEM(?:-?(512|768|1024))?$");
    private static final Pattern SLH_DSA_NAME =
            Pattern.compile("^(?:HASH)?SLH-?DSA(?:-(SHA2|SHAKE)-?(128|192|256)([SF]))?$");
    /** A composite name: ML-DSA with a classical partner, as BouncyCastle and the LAMPS drafts spell it. */
    private static final Pattern COMPOSITE_NAME =
            Pattern.compile("^(?:ID-)?(?:HASH)?ML-?DSA-?(44|65|87)[-_](RSA|ECDSA|ED25519|ED448|P256|P384|P521|BP|PSS).*");
    private static final Pattern FALCON_NAME = Pattern.compile("^(?:FALCON|FN-?DSA)(?:-?(?:PADDED-?)?(512|1024))?$");
    private static final Pattern SIG_HASH = Pattern.compile(
            "^(MD2|MD5|SHA1|SHA-1|SHA224|SHA-224|SHA256|SHA-256|SHA384|SHA-384|SHA512|SHA-512|SHA3-224|SHA3-256|"
                    + "SHA3-384|SHA3-512)WITH(RSA|ECDSA|DSA|RSAANDMGF1|RSA/PSS|RSASSA-PSS)$");

    private AlgorithmCatalog() {
    }

    private static void publicKey(String oid, AlgorithmInfo info) {
        BY_OID.put(oid, info);
    }

    private static void postQuantum(String oid, AlgorithmFamily family, String set, int category, int bits) {
        BY_OID.put(oid, AlgorithmInfo.postQuantum(family, set, category, bits));
    }

    private static void signature(String oid, AlgorithmFamily family, String hash) {
        BY_OID.put(oid, AlgorithmInfo.signature(family, hash));
    }

    private static void compositeLevels(String arc, String level, int first, int last) {
        for (int i = first; i <= last; i++) {
            COMPOSITE_LEVELS.put(arc + i, level);
        }
    }

    private static void curve(String name, int bits, String oid, String... aliases) {
        Curve curve = new Curve(name, bits);
        CURVES.put(oid, curve);
        CURVES.put(name.toUpperCase(Locale.ROOT), curve);
        for (String alias : aliases) {
            CURVES.put(alias.toUpperCase(Locale.ROOT), curve);
        }
    }

    /** The algorithm with this OID, or {@link AlgorithmInfo#UNKNOWN}. */
    public static AlgorithmInfo byOid(String oid) {
        if (oid == null || oid.isBlank()) return AlgorithmInfo.UNKNOWN;
        String id = oid.trim();
        AlgorithmInfo known = BY_OID.get(id);
        if (known != null) return known;
        for (String arc : COMPOSITE_ARCS) {
            if (id.startsWith(arc)) return compositeFor(id);
        }
        if (id.startsWith(FALCON_ARC) || id.startsWith(BC_FALCON)) {
            return AlgorithmInfo.postQuantum(FN_DSA, null, null, null);
        }
        return AlgorithmInfo.UNKNOWN;
    }

    /**
     * The algorithm a provider or JDK name stands for (RSA, EC, Ed25519, ML-DSA-65, RSASSA-PSS, X25519,
     * SHA256withRSA, MLDSA65-ECDSA-P256-SHA512), or {@link AlgorithmInfo#UNKNOWN}. Names are matched whole,
     * never by substring, so "HELMS" is not LMS.
     */
    public static AlgorithmInfo byName(String name) {
        if (name == null || name.isBlank()) return AlgorithmInfo.UNKNOWN;
        String n = name.trim().toUpperCase(Locale.ROOT).replace('_', '-').replace(' ', '-');

        Matcher composite = COMPOSITE_NAME.matcher(n);
        if (composite.matches()) return compositeNamed(composite.group(1));
        Matcher mlDsa = ML_DSA_NAME.matcher(n);
        if (mlDsa.matches()) return mlDsa.group(2) == null
                ? AlgorithmInfo.postQuantum(ML_DSA, null, null, null)
                : byOid(NIST_SIG + (mlDsa.group(1) == null
                        ? switch (mlDsa.group(2)) { case "44" -> "17"; case "65" -> "18"; default -> "19"; }
                        : switch (mlDsa.group(2)) { case "44" -> "32"; case "65" -> "33"; default -> "34"; }));
        Matcher mlKem = ML_KEM_NAME.matcher(n);
        if (mlKem.matches()) return mlKem.group(1) == null
                ? AlgorithmInfo.postQuantum(ML_KEM, null, null, null)
                : byOid(NIST_KEM + switch (mlKem.group(1)) { case "512" -> "1"; case "768" -> "2"; default -> "3"; });
        Matcher slhDsa = SLH_DSA_NAME.matcher(n);
        if (slhDsa.matches()) return slhDsaNamed(slhDsa);
        Matcher falcon = FALCON_NAME.matcher(n);
        if (falcon.matches()) return falconNamed(falcon.group(1));
        Matcher signature = SIG_HASH.matcher(n);
        if (signature.matches()) return signatureNamed(signature.group(1), signature.group(2));

        return switch (n) {
            case "RSA", "RSA-HSM", "RSAENCRYPTION" -> AlgorithmInfo.classical(RSA, null, null);
            case "RSASSA-PSS", "RSA-PSS", "RSAPSS" -> AlgorithmInfo.classical(RSA_PSS, null, null);
            case "DSA" -> AlgorithmInfo.classical(DSA, null, null);
            case "EC", "ECDSA", "EC-HSM", "ECDH" -> AlgorithmInfo.classical(ECDSA, null, null);
            case "ED25519" -> byOid("1.3.101.112");
            case "ED448" -> byOid("1.3.101.113");
            // Ed25519 is the weaker EdDSA curve, at 128 bits; either way EdDSA is above the 112-bit minimum.
            case "EDDSA" -> AlgorithmInfo.classical(EDDSA, null, 128);
            case "X25519" -> byOid("1.3.101.110");
            case "X448" -> byOid("1.3.101.111");
            case "XDH" -> AlgorithmInfo.classical(XDH, null, null);
            case "DH", "DIFFIEHELLMAN" -> AlgorithmInfo.classical(DH, null, null);
            case "LMS", "HSS", "HSS/LMS", "HSS-LMS", "LMS-HSS" -> byOid("1.2.840.113549.1.9.16.3.17");
            case "XMSS" -> byOid("1.3.6.1.5.5.7.6.34");
            case "XMSSMT", "XMSS^MT", "XMSS-MT" -> byOid("1.3.6.1.5.5.7.6.35");
            default -> AlgorithmInfo.UNKNOWN;
        };
    }

    /** The named curve for an OID or a name (secp256r1, prime256v1, P-256), or null. */
    public static Curve curve(String oidOrName) {
        if (oidOrName == null || oidOrName.isBlank()) return null;
        String key = oidOrName.trim();
        Curve byOid = CURVES.get(key);
        return byOid != null ? byOid : CURVES.get(key.toUpperCase(Locale.ROOT));
    }

    /** NIST category of the ML-DSA part of a composite, which is what makes it post-quantum. */
    private static AlgorithmInfo compositeNamed(String mlDsaLevel) {
        AlgorithmInfo mlDsa = byName("ML-DSA-" + mlDsaLevel);
        return new AlgorithmInfo(COMPOSITE_ML_DSA, "Composite ML-DSA-" + mlDsaLevel, mlDsa.nistCategory(),
                mlDsa.classicalBits(), null);
    }

    /** The ML-DSA level of a composite OID in BouncyCastle 1.87's arcs, so it gets the right category. */
    private static AlgorithmInfo compositeFor(String oid) {
        String level = COMPOSITE_LEVELS.get(oid);
        return level != null ? compositeNamed(level)
                : new AlgorithmInfo(COMPOSITE_ML_DSA, "Composite ML-DSA", null, null, null);
    }

    private static AlgorithmInfo slhDsaNamed(Matcher m) {
        if (m.group(1) == null) return AlgorithmInfo.postQuantum(SLH_DSA, null, null, null);
        String set = m.group(1) + "-" + m.group(2) + m.group(3).toLowerCase(Locale.ROOT);
        String prefix = m.group(0).startsWith("HASH") ? "HashSLH-DSA-" : "SLH-DSA-";
        return BY_OID.values().stream()
                .filter(info -> (prefix + set).equals(info.parameterSet()))
                .findFirst()
                .orElse(AlgorithmInfo.postQuantum(SLH_DSA, null, null, null));
    }

    private static AlgorithmInfo falconNamed(String size) {
        if (size == null) return AlgorithmInfo.postQuantum(FN_DSA, null, null, null);
        return "512".equals(size) ? byOid("1.3.9999.3.11") : byOid("1.3.9999.3.14");
    }

    private static AlgorithmInfo signatureNamed(String digest, String family) {
        String hash = switch (digest) {
            case "SHA1" -> "SHA-1";
            case "SHA224" -> "SHA-224";
            case "SHA256" -> "SHA-256";
            case "SHA384" -> "SHA-384";
            case "SHA512" -> "SHA-512";
            default -> digest;
        };
        AlgorithmFamily f = switch (family) {
            case "ECDSA" -> ECDSA;
            case "DSA" -> DSA;
            case "RSA" -> RSA;
            default -> RSA_PSS;
        };
        return AlgorithmInfo.signature(f, hash);
    }
}
