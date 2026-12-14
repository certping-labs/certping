// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.dto.pqc.PqcReadinessReport;
import com.certmanagement.dto.pqc.PqcReadinessReport.AlgorithmGroup;
import com.certmanagement.dto.pqc.PqcReadinessReport.CertDetail;
import com.certmanagement.dto.pqc.PqcReadinessReport.HndlRisk;
import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.dto.pqc.PqcReadinessReport.Summary;
import com.certmanagement.repository.CertificateRepository;
import com.certmanagement.repository.CertificateRepository.PqcAlgorithmColumns;
import com.certmanagement.repository.CertificateRepository.PqcAlgorithmCount;
import com.certmanagement.repository.CertificateRepository.PqcCertificateRow;
import com.certmanagement.repository.DiscoveredCertRepository;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredAlgorithmColumns;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredAlgorithmCount;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredRow;
import com.certmanagement.service.cbom.pqc.AlgorithmCatalog;
import com.certmanagement.service.cbom.pqc.AlgorithmInfo;
import com.certmanagement.service.cbom.pqc.CertificateAlgorithms;
import com.certmanagement.service.cbom.pqc.Classification;
import com.certmanagement.service.cbom.pqc.Classification.Finding;
import com.certmanagement.service.cbom.pqc.QuantumClassifier;
import com.certmanagement.service.cbom.pqc.TransitionSchedule;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.event.TransactionalEventListener;

import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.certmanagement.config.CacheConfig.PQC_SUMMARY;

/**
 * Generates a PQC readiness report for an organisation's certificate inventory.
 *
 * <p>Each certificate is classified by {@link QuantumClassifier} from its public key OID (names for rows
 * stored before OIDs were kept), its key size or curve, and its issuer signature algorithm and hash, against
 * the final NIST IR 8547 schedule (October 2026): every quantum-vulnerable algorithm is deprecated after 2030
 * and disallowed after 2035; RSA under 2048 bits, DSA and SHA-1 signatures are disallowed already.
 *
 * <p>HNDL (Harvest Now Decrypt Later) risk is derived from the keyUsage extension per
 * CISA Quantum Readiness guidance and OMB M-23-02 inventory requirements.
 *
 * References:
 *   NIST IR 8547: https://csrc.nist.gov/pubs/ir/8547/final
 *   CISA Quantum Readiness: https://www.cisa.gov/sites/default/files/2023-08/Quantum%20Readiness_Final_CLEAR_508c%20(3).pdf
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PqcReadinessService {

    static final String SOURCE_MANAGED = "MANAGED";
    static final String SOURCE_DISCOVERED = "DISCOVERED";
    private static final Sort DISCOVERED_ORDER = Sort.by(Sort.Direction.DESC, "createdAt").and(Sort.by("id"));
    /** Discovery reports keys as EC-256 (Kubernetes), RSA_2048 or EC_prime256v1 (ACM), RSA-HSM (Key Vault). */
    private static final Pattern DISCOVERED_KEY =
            Pattern.compile("^(RSA|EC|ECDSA)(?:[-_ ](.+))?$", Pattern.CASE_INSENSITIVE);

    private final CertificateRepository certificateRepository;
    private final DiscoveredCertRepository discoveredCertRepository;
    /** The default schedule; an organisation policy can supply another one later. */
    private final QuantumClassifier classifier = new QuantumClassifier(TransitionSchedule.NIST_IR_8547);

    public record KeyParts(String algorithm, Integer keySize, String curve) {}

    /** A certificate's algorithm facts as the classifier reads them, and the key and curve shown for it. */
    private record Assessed(CertificateAlgorithms algorithms, KeyParts display) {}

    /**
     * Counters and per-algorithm groups over the org's current managed certificates and the discovered ones
     * CertPing does not manage; cached per organization and cleared whenever either inventory changes.
     */
    @Cacheable(cacheNames = PQC_SUMMARY, key = "#organizationId")
    public PqcReadinessReport summary(Long organizationId) {
        Map<QuantumStatus, Long> counters = new EnumMap<>(QuantumStatus.class);
        long[] totals = new long[2];
        Map<String, AlgorithmGroup> groups = new LinkedHashMap<>();

        for (PqcAlgorithmCount row : certificateRepository.countPqcAlgorithmsByOrganizationId(organizationId)) {
            tally(managed(row), row.getKeyUsage(), row.getCount(), counters, totals, groups);
        }
        for (PqcDiscoveredAlgorithmCount row
                : discoveredCertRepository.countPqcAlgorithmsByOrganizationId(organizationId)) {
            tally(discovered(row), row.getKeyUsage(), row.getCount(), counters, totals, groups);
        }

        Summary summary = new Summary((int) totals[0], count(counters, QuantumStatus.PQC_COMPLIANT),
                count(counters, QuantumStatus.DEPRECATED_2030), count(counters, QuantumStatus.DISALLOWED_2035),
                count(counters, QuantumStatus.UNKNOWN), (int) totals[1],
                count(counters, QuantumStatus.DISALLOWED_NOW), count(counters, QuantumStatus.HYBRID_COMPOSITE),
                count(counters, QuantumStatus.PQC_DRAFT));
        return new PqcReadinessReport(summary, List.copyOf(groups.values()));
    }

    private static int count(Map<QuantumStatus, Long> counters, QuantumStatus status) {
        return counters.getOrDefault(status, 0L).intValue();
    }

    private void tally(Assessed cert, String keyUsage, long count, Map<QuantumStatus, Long> counters, long[] totals,
                       Map<String, AlgorithmGroup> groups) {
        Classification result = classifier.classify(cert.algorithms());
        QuantumStatus status = result.status();
        totals[0] += count;
        counters.merge(status, count, Long::sum);
        if (resolveHndlRisk(keyUsage) == HndlRisk.HIGH) totals[1] += count;

        KeyParts key = cert.display();
        groups.merge(
                displayKey(key) + "|" + status,
                new AlgorithmGroup(key.algorithm(), key.keySize(), key.curve(),
                        status, result.deprecationYear(), result.disallowedYear(), count),
                (a, b) -> a.plus(b.certificates()));
    }

    /** Managed certificates first, then discovered ones, as one paged list. */
    public Page<CertDetail> certificates(Long organizationId, QuantumStatus status, Pageable pageable) {
        List<String> algorithmKeys = null;
        List<String> discoveredKeys = null;
        if (status != null) {
            algorithmKeys = certificateRepository.countPqcAlgorithmsByOrganizationId(organizationId).stream()
                    .filter(row -> classifier.classify(managed(row).algorithms()).status() == status)
                    .map(PqcReadinessService::algorithmKey)
                    .distinct()
                    .toList();
            discoveredKeys = discoveredCertRepository.countPqcAlgorithmsByOrganizationId(organizationId).stream()
                    .filter(row -> classifier.classify(discovered(row).algorithms()).status() == status)
                    .map(PqcReadinessService::discoveredKey)
                    .distinct()
                    .toList();
            if (algorithmKeys.isEmpty() && discoveredKeys.isEmpty()) return Page.empty(pageable);
        }

        Page<CertDetail> managed = algorithmKeys != null && algorithmKeys.isEmpty()
                ? Page.empty(pageable)
                : certificateRepository.findPqcRowsByOrganizationId(organizationId, algorithmKeys, pageable)
                        .map(this::toDetail);
        long discoveredTotal = discoveredKeys != null && discoveredKeys.isEmpty()
                ? 0 : discoveredCertRepository.countPqcRowsByOrganizationId(organizationId, discoveredKeys);

        List<CertDetail> content = new ArrayList<>(managed.getContent());
        int missing = pageable.getPageSize() - content.size();
        if (missing > 0 && discoveredTotal > 0) {
            long start = Math.max(0, pageable.getOffset() - managed.getTotalElements());
            content.addAll(discoveredDetails(organizationId, discoveredKeys, start, missing));
        }
        return new PageImpl<>(content, pageable, managed.getTotalElements() + discoveredTotal);
    }

    /** {@code count} discovered rows from offset {@code start}, in at most two page-aligned reads. */
    private List<CertDetail> discoveredDetails(Long organizationId, Collection<String> keys, long start, int count) {
        List<CertDetail> details = new ArrayList<>(count);
        int pageIndex = (int) (start / count);
        long skip = start % count;
        while (details.size() < count) {
            List<PqcDiscoveredRow> rows = discoveredCertRepository.findPqcRowsByOrganizationId(
                    organizationId, keys, PageRequest.of(pageIndex++, count, DISCOVERED_ORDER));
            rows.stream().skip(skip).limit(count - details.size()).map(this::toDetail).forEach(details::add);
            if (rows.size() < count) break;
            skip = 0;
        }
        return details;
    }

    @CacheEvict(cacheNames = PQC_SUMMARY, allEntries = true)
    @TransactionalEventListener(fallbackExecution = true)
    public void onCertificateInventoryChanged(CertificateInventoryChangedEvent event) {
        log.debug("Cleared PQC summary cache after certificate inventory change");
    }

    private CertDetail toDetail(PqcCertificateRow row) {
        return detail(row.getCertificateXref(), resolveDisplayName(row), row.getSignatureAlgorithm(),
                managed(row), row.getKeyUsage(), SOURCE_MANAGED);
    }

    private CertDetail toDetail(PqcDiscoveredRow row) {
        String name = row.getDomain() != null ? row.getDomain() : commonNameOf(row.getSubjectDn());
        return detail(row.getResourceId(), name != null ? name : row.getResourceId(), row.getSignatureAlgorithm(),
                discovered(row), row.getKeyUsage(), SOURCE_DISCOVERED);
    }

    private CertDetail detail(String reference, String name, String signatureAlgorithm, Assessed cert,
                              String keyUsage, String source) {
        Classification result = classifier.classify(cert.algorithms());
        HndlRisk hndlRisk = resolveHndlRisk(keyUsage);
        KeyParts key = cert.display();
        return new CertDetail(
                reference,
                name,
                signatureAlgorithm,
                key.algorithm(),
                key.keySize(),
                key.curve(),
                result.status(),
                hndlRisk,
                result.deprecationYear(),
                result.disallowedYear(),
                result.reference(),
                remediationAdvice(result, hndlRisk),
                source);
    }

    /** A managed row: the classifier gets every column; the curve shown is the name when the agent sent one. */
    private static Assessed managed(PqcAlgorithmColumns row) {
        CertificateAlgorithms algorithms = new CertificateAlgorithms(row.getPublicKeyAlgorithmOid(),
                row.getPublicKeyAlgorithm(), row.getPublicKeyParameterSet(), row.getKeySize(),
                row.getCurveName() != null ? row.getCurveName() : row.getCurve(),
                row.getSignatureAlgorithmOid(), row.getSignatureAlgorithm(), row.getSignatureHash());
        String curve = row.getCurveName() != null ? row.getCurveName() : row.getCurve();
        return new Assessed(algorithms, new KeyParts(displayAlgorithm(row.getPublicKeyAlgorithm(),
                row.getPublicKeyAlgorithmOid(), row.getPublicKeyParameterSet()), row.getKeySize(), curve));
    }

    /**
     * A discovered row. Rows from agents of message version 2 or later carry the OID, size and curve; older
     * rows only the provider's raw key algorithm, which is parsed as before.
     */
    private static Assessed discovered(PqcDiscoveredAlgorithmColumns row) {
        KeyParts raw = parseDiscoveredKey(row.getKeyAlgorithm());
        Integer keySize = row.getKeySize() != null ? row.getKeySize() : raw.keySize();
        String curve = row.getCurveName() != null ? row.getCurveName() : raw.curve();
        String algorithm = row.getPublicKeyAlgorithmOid() != null
                ? displayAlgorithm(raw.algorithm(), row.getPublicKeyAlgorithmOid(), row.getPublicKeyParameterSet())
                : raw.algorithm();
        CertificateAlgorithms algorithms = new CertificateAlgorithms(row.getPublicKeyAlgorithmOid(), raw.algorithm(),
                row.getPublicKeyParameterSet(), keySize, curve, null, row.getSignatureAlgorithm(),
                row.getSignatureHash());
        return new Assessed(algorithms, new KeyParts(algorithm, keySize, curve));
    }

    /**
     * The algorithm name shown in the report: the post-quantum parameter set (ML-DSA-65) where there is one,
     * otherwise the stored name, or the catalog's family for a key known only by its OID.
     */
    private static String displayAlgorithm(String name, String oid, String parameterSet) {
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

    private static String commonNameOf(String subjectDn) {
        if (subjectDn == null) return null;
        for (String part : subjectDn.split(",")) {
            String trimmed = part.trim();
            if (trimmed.regionMatches(true, 0, "CN=", 0, 3)) return trimmed.substring(3);
        }
        return null;
    }

    private static String displayKey(KeyParts key) {
        return Objects.toString(key.algorithm(), "") + "|"
                + (key.keySize() == null ? "" : key.keySize()) + "|"
                + Objects.toString(key.curve(), "");
    }

    /** Mirrors {@link CertificateRepository#PQC_ALGORITHM_KEY}. */
    private static String algorithmKey(PqcAlgorithmColumns row) {
        return String.join("|", Objects.toString(row.getPublicKeyAlgorithm(), ""),
                row.getKeySize() == null ? "" : row.getKeySize().toString(),
                Objects.toString(row.getCurve(), ""), Objects.toString(row.getPublicKeyAlgorithmOid(), ""),
                Objects.toString(row.getPublicKeyParameterSet(), ""), Objects.toString(row.getCurveName(), ""),
                Objects.toString(row.getSignatureAlgorithm(), ""), Objects.toString(row.getSignatureAlgorithmOid(), ""),
                Objects.toString(row.getSignatureHash(), ""));
    }

    /** Mirrors {@link DiscoveredCertRepository#PQC_DISCOVERED_KEY}. */
    private static String discoveredKey(PqcDiscoveredAlgorithmColumns row) {
        return String.join("|", Objects.toString(row.getKeyAlgorithm(), ""),
                Objects.toString(row.getPublicKeyAlgorithmOid(), ""),
                Objects.toString(row.getPublicKeyParameterSet(), ""), Objects.toString(row.getCurveName(), ""),
                row.getKeySize() == null ? "" : row.getKeySize().toString(),
                Objects.toString(row.getSignatureAlgorithm(), ""), Objects.toString(row.getSignatureHash(), ""));
    }

    /**
     * Classifies a public key alone (no signature) into a quantum status; used for an endpoint's leaf key.
     * Certificates are classified with their signature through {@link QuantumClassifier}.
     */
    public QuantumStatus classify(String publicKeyAlgorithm, Integer keySize, String curve) {
        return classifier.classify(CertificateAlgorithms.keyOnly(publicKeyAlgorithm, keySize, curve)).status();
    }

    /**
     * Determines HNDL risk from the keyUsage extension.
     *
     * Per CISA / OMB M-23-02: cryptographic systems must report their service type:
     * (a) creation and exchange of encryption keys, (b) encrypted connections,
     * or (c) creation and validation of digital signatures.
     *
     * Key-exchange certs (keyEncipherment, keyAgreement) are vulnerable to
     * Harvest Now Decrypt Later attacks today, regardless of deprecation timeline.
     */
    public HndlRisk resolveHndlRisk(String keyUsage) {
        if (keyUsage == null || keyUsage.isBlank()) return HndlRisk.UNKNOWN;
        String ku = keyUsage.toUpperCase();
        if (ku.contains("KEYENCIPHERMENT") || ku.contains("KEY_ENCIPHERMENT")
                || ku.contains("KEYAGREEMENT") || ku.contains("KEY_AGREEMENT")) {
            return HndlRisk.HIGH;
        }
        return HndlRisk.LOW;
    }

    private String remediationAdvice(Classification result, HndlRisk hndlRisk) {
        String hndlNote = hndlRisk == HndlRisk.HIGH
                ? " This certificate is used for key exchange and is vulnerable to Harvest Now Decrypt Later (HNDL) attacks today — treat as high priority."
                : "";
        TransitionSchedule schedule = classifier.schedule();

        return switch (result.status()) {
            case PQC_COMPLIANT ->
                    "No action required. Certificate uses a NIST-approved post-quantum algorithm (FIPS 203/204/205 or SP 800-208).";
            case HYBRID_COMPOSITE ->
                    "Certificate uses a composite of ML-DSA and a classical algorithm. It stays secure while either part "
                    + "holds; plan a pure ML-DSA certificate once your clients support it.";
            case PQC_DRAFT ->
                    "Certificate uses FN-DSA (Falcon), whose standard FIPS 206 is not final, so it is not NIST-approved yet. "
                    + "Use ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for certificates that must be compliant.";
            case DISALLOWED_NOW -> switch (result.finding()) {
                case WEAK_HASH -> "The issuer signed this certificate with MD5 or SHA-1, which NIST already disallows "
                        + "for signatures (SP 800-131A). Reissue it now." + hndlNote;
                case DSA -> "DSA is no longer approved for signing (FIPS 186-5). Reissue the certificate now with "
                        + "ML-DSA, or ECDSA P-256 or RSA-3072 until you can." + hndlNote;
                default -> "The key is below 112 bits of security (for example RSA under 2048 bits), which NIST already "
                        + "disallows (SP 800-131A). Reissue the certificate now." + hndlNote;
            };
            case DEPRECATED_2030 -> deprecatedAdvice(result.finding(), schedule) + hndlNote;
            case DISALLOWED_2035 ->
                    "Algorithm is disallowed by NIST after " + schedule.disallowedAfterYear() + " (" + schedule.reference()
                    + "). Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)." + hndlNote;
            case UNKNOWN ->
                    "Algorithm data not available — certificate was likely issued before cryptographic metadata collection was enabled. "
                    + "Reissue the certificate to populate algorithm details.";
        };
    }

    private static String deprecatedAdvice(Finding finding, TransitionSchedule schedule) {
        String timeline = "deprecated by NIST after " + schedule.deprecatedAfterYear() + " and disallowed after "
                + schedule.disallowedAfterYear() + " (" + schedule.reference() + ")";
        return switch (finding) {
            case CLASSICAL_SIGNATURE -> "The key is post-quantum, but the issuer signed the certificate with a "
                    + "quantum-vulnerable algorithm, " + timeline + ". Reissue it from a CA that signs with ML-DSA.";
            case KEY_SIZE_UNKNOWN -> "Algorithm is " + timeline + ". Its key size is not recorded: if it is below "
                    + "2048 bits (RSA) or 224 bits (EC) it is already disallowed. Plan migration to ML-DSA (FIPS 204) "
                    + "or SLH-DSA (FIPS 205) before " + schedule.deprecatedAfterYear() + ".";
            default -> "Algorithm is " + timeline + ", whatever its key size. Plan migration to ML-DSA (FIPS 204) "
                    + "or SLH-DSA (FIPS 205) before " + schedule.deprecatedAfterYear() + ".";
        };
    }

    private String resolveDisplayName(PqcCertificateRow row) {
        if (row.getCommonName() != null) return row.getCommonName();
        return row.getDomain() != null ? row.getDomain() : row.getCertificateXref();
    }
}
