// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.iot.certificate.IotDeviceCertificateRepository.PqcIotAlgorithmColumns;
import com.certmanagement.repository.CertificateRepository.PqcAlgorithmColumns;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredAlgorithmColumns;
import com.certmanagement.service.cbom.pqc.AlgorithmCatalog;
import com.certmanagement.service.cbom.pqc.AlgorithmInfo;
import com.certmanagement.service.cbom.pqc.CertificateAlgorithms;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the algorithm facts of a managed, discovered or IoT certificate row the same way for the PQC readiness
 * report and the CBOM, so both classify, and count, the same certificates the same way.
 */
public final class InventoryAlgorithms {

    /** Discovery reports keys as EC-256 (Kubernetes), RSA_2048 or EC_prime256v1 (ACM), RSA-HSM (Key Vault). */
    private static final Pattern DISCOVERED_KEY =
            Pattern.compile("^(RSA|EC|ECDSA)(?:[-_ ](.+))?$", Pattern.CASE_INSENSITIVE);

    /** The key algorithm, size and curve shown for a certificate. */
    public record KeyParts(String algorithm, Integer keySize, String curve) {}

    /** A certificate's algorithm facts as the classifier reads them, and the key and curve shown for it. */
    public record Assessed(CertificateAlgorithms algorithms, KeyParts display) {}

    private InventoryAlgorithms() {
    }

    /** A managed row: the classifier gets every column; the curve shown is the name when the agent sent one. */
    public static Assessed managed(PqcAlgorithmColumns row) {
        String curve = row.getCurveName() != null ? row.getCurveName() : row.getCurve();
        CertificateAlgorithms algorithms = new CertificateAlgorithms(row.getPublicKeyAlgorithmOid(),
                row.getPublicKeyAlgorithm(), row.getPublicKeyParameterSet(), row.getKeySize(), curve,
                row.getSignatureAlgorithmOid(), row.getSignatureAlgorithm(), row.getSignatureHash(),
                row.getSignatureKeySize());
        return new Assessed(algorithms, new KeyParts(displayAlgorithm(row.getPublicKeyAlgorithm(),
                row.getPublicKeyAlgorithmOid(), row.getPublicKeyParameterSet()), row.getKeySize(), curve));
    }

    /**
     * A discovered row. Rows from agents of message version 2 or later carry the OID, size and curve; older
     * rows only the provider's raw key algorithm, which is parsed.
     */
    public static Assessed discovered(PqcDiscoveredAlgorithmColumns row) {
        KeyParts raw = parseDiscoveredKey(row.getKeyAlgorithm());
        Integer keySize = row.getKeySize() != null ? row.getKeySize() : raw.keySize();
        String curve = row.getCurveName() != null ? row.getCurveName() : raw.curve();
        String algorithm = row.getPublicKeyAlgorithmOid() != null
                ? displayAlgorithm(raw.algorithm(), row.getPublicKeyAlgorithmOid(), row.getPublicKeyParameterSet())
                : raw.algorithm();
        CertificateAlgorithms algorithms = new CertificateAlgorithms(row.getPublicKeyAlgorithmOid(), raw.algorithm(),
                row.getPublicKeyParameterSet(), keySize, curve, null, row.getSignatureAlgorithm(),
                row.getSignatureHash(), row.getSignatureKeySize());
        return new Assessed(algorithms, new KeyParts(algorithm, keySize, curve));
    }

    /** An IoT device certificate: its key name, size and curve, and its signature algorithm with its OID. */
    public static Assessed iot(PqcIotAlgorithmColumns row) {
        CertificateAlgorithms algorithms = new CertificateAlgorithms(null, row.getPublicKeyAlgorithm(), null,
                row.getKeySize(), row.getPublicKeyCurve(), row.getSignatureAlgorithmOid(),
                row.getSignatureAlgorithm(), null, row.getSignatureKeySize());
        return new Assessed(algorithms,
                new KeyParts(row.getPublicKeyAlgorithm(), row.getKeySize(), row.getPublicKeyCurve()));
    }

    /**
     * The algorithm name shown in the report: the post-quantum parameter set (ML-DSA-65) where there is one,
     * otherwise the stored name, or the catalog's family for a key known only by its OID.
     */
    static String displayAlgorithm(String name, String oid, String parameterSet) {
        AlgorithmInfo info = AlgorithmCatalog.byOid(oid);
        if (!info.known() || info.quantumVulnerable()) {
            return name != null ? name : info.known() ? info.family().name() : null;
        }
        if (info.parameterSet() != null) return info.parameterSet();
        return parameterSet != null ? parameterSet : name != null ? name : info.family().name();
    }

    public static KeyParts parseDiscoveredKey(String raw) {
        if (raw == null || raw.isBlank()) return new KeyParts(null, null, null);
        Matcher matcher = DISCOVERED_KEY.matcher(raw.trim());
        if (!matcher.matches()) return new KeyParts(raw.trim(), null, null);
        String algorithm = matcher.group(1).toUpperCase(Locale.ROOT);
        String rest = matcher.group(2);
        if (rest == null || rest.equalsIgnoreCase("HSM")) return new KeyParts(algorithm, null, null);
        if (rest.chars().allMatch(Character::isDigit)) return new KeyParts(algorithm, Integer.valueOf(rest), null);
        return new KeyParts(algorithm, null, rest);
    }
}
