// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.audit.AuditCsv;
import com.certmanagement.dto.pqc.PqcReadinessReport;
import com.certmanagement.dto.pqc.PqcReadinessReport.Action;
import com.certmanagement.dto.pqc.PqcReadinessReport.AlgorithmGroup;
import com.certmanagement.dto.pqc.PqcReadinessReport.CertDetail;
import com.certmanagement.dto.pqc.PqcReadinessReport.HndlRisk;
import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.dto.pqc.PqcReadinessReport.Summary;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository.PqcIotAlgorithmColumns;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository.PqcIotAlgorithmCount;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository.PqcIotRow;
import com.certmanagement.repository.CertificateRepository;
import com.certmanagement.repository.CertificateRepository.PqcAlgorithmColumns;
import com.certmanagement.repository.CertificateRepository.PqcAlgorithmCount;
import com.certmanagement.repository.CertificateRepository.PqcCertificateRow;
import com.certmanagement.repository.CertificateRepository.PqcHndlRow;
import com.certmanagement.repository.DiscoveredCertRepository;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredAlgorithmColumns;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredAlgorithmCount;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredHndlRow;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredRow;
import com.certmanagement.service.cbom.InventoryAlgorithms.Assessed;
import com.certmanagement.service.cbom.InventoryAlgorithms.KeyParts;
import com.certmanagement.service.cbom.pqc.AlgorithmFamily;
import com.certmanagement.service.cbom.pqc.CertificateAlgorithms;
import com.certmanagement.service.cbom.pqc.Classification;
import com.certmanagement.service.cbom.pqc.HndlAssessor;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Assessment;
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
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.event.TransactionalEventListener;

import java.io.IOException;
import java.io.Writer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.LongConsumer;
import java.util.stream.Stream;

import static com.certmanagement.config.CacheConfig.PQC_SUMMARY;

/**
 * Generates a PQC readiness report for an organisation's certificate inventory.
 *
 * <p>Each certificate is classified by {@link QuantumClassifier} from its public key OID (names for rows
 * stored before OIDs were kept), its key size or curve, and its issuer signature algorithm and hash, against
 * the final NIST IR 8547 schedule (October 2026): every quantum-vulnerable algorithm is deprecated after 2030
 * and disallowed after 2035; RSA under 2048 bits (the key, or the issuer's key behind an RSA signature), DSA and
 * SHA-1 signatures are disallowed already.
 *
 * <p>HNDL (Harvest Now Decrypt Later) risk comes from the endpoint TLS checks of the hosts that serve each
 * certificate's names ({@link HndlAssessor}): traffic is exposed unless its key exchange is a post-quantum hybrid.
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
    static final String SOURCE_IOT = "IOT";
    private static final Sort DISCOVERED_ORDER = Sort.by(Sort.Direction.DESC, "createdAt").and(Sort.by("id"));
    private static final Sort IOT_ORDER = Sort.by("id");
    /** Rows read per query while the CSV export walks the list. */
    static final int CSV_PAGE_SIZE = 500;
    /** The managed rows' order in the CSV, the list's default order. */
    private static final Sort CSV_ORDER =
            Sort.by(Sort.Direction.DESC, "createdAt").and(Sort.by(Sort.Direction.DESC, "id"));

    /**
     * The CSV export's columns. Columns are only ever appended, so a spreadsheet built on an older export keeps
     * working.
     */
    public static final List<String> CSV_HEADER = List.of(
            "source", "reference", "name", "quantumStatus", "action", "priority", "deadline", "deadlineReference",
            "federalDeadline", "federalReference", "hndlRisk", "publicKeyAlgorithm", "keySize", "curve",
            "signatureAlgorithm", "deprecationYear", "disallowedYear", "complianceRef", "remediationAdvice",
            "keyStatus", "signatureStatus");

    private final CertificateRepository certificateRepository;
    private final DiscoveredCertRepository discoveredCertRepository;
    private final IotDeviceCertificateRepository iotCertificateRepository;
    private final HndlEndpoints hndlEndpoints;
    /** The default schedule; an organisation policy can supply another one later. */
    private final QuantumClassifier classifier = new QuantumClassifier(TransitionSchedule.NIST_IR_8547);
    private final RemediationPlanner planner = new RemediationPlanner(classifier.schedule());

    /**
     * Counters and per-algorithm groups over the org's current managed certificates, the discovered ones
     * CertPing does not manage and its IoT device certificates; cached per organization and cleared whenever an
     * inventory changes. The CBOM ({@link CbomProjectionService}) describes exactly these certificates.
     */
    @Cacheable(cacheNames = PQC_SUMMARY, key = "#organizationId")
    @Transactional(readOnly = true)
    public PqcReadinessReport summary(Long organizationId) {
        Map<QuantumStatus, Long> counters = new EnumMap<>(QuantumStatus.class);
        long[] totals = new long[2];
        Map<String, AlgorithmGroup> groups = new LinkedHashMap<>();

        for (PqcAlgorithmCount row : certificateRepository.countPqcAlgorithmsByOrganizationId(organizationId)) {
            tally(managed(row), row.getCount(), counters, totals, groups);
        }
        for (PqcDiscoveredAlgorithmCount row
                : discoveredCertRepository.countPqcAlgorithmsByOrganizationId(organizationId)) {
            tally(discovered(row), row.getCount(), counters, totals, groups);
        }
        for (PqcIotAlgorithmCount row : iotCertificateRepository.countPqcAlgorithmsByOrganizationId(organizationId)) {
            tally(iot(row), row.getCount(), counters, totals, groups);
        }
        totals[1] = highHndlRisk(organizationId);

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

    private void tally(Assessed cert, long count, Map<QuantumStatus, Long> counters, long[] totals,
                       Map<String, AlgorithmGroup> groups) {
        Classification result = classifier.classify(cert.algorithms());
        QuantumStatus status = result.status();
        totals[0] += count;
        counters.merge(status, count, Long::sum);

        KeyParts key = cert.display();
        groups.merge(
                displayKey(key) + "|" + status,
                new AlgorithmGroup(key.algorithm(), key.keySize(), key.curve(),
                        status, result.deprecationYear(), result.disallowedYear(), count),
                (a, b) -> a.plus(b.certificates()));
    }

    /**
     * Current managed and discovered certificates that an endpoint serving one of their names puts at HIGH. IoT
     * device certificates are not served by endpoint hosts, so they are never HIGH.
     */
    private long highHndlRisk(Long organizationId) {
        HndlAssessor endpoints = hndlEndpoints.forOrganization(organizationId);
        if (endpoints.isEmpty()) return 0;
        long high = 0;
        try (Stream<PqcHndlRow> rows = certificateRepository.streamPqcHndlRowsByOrganizationId(organizationId)) {
            high += rows.map(row -> hndl(endpoints, row.getDomain(), row.getSanDomains(), null,
                            row.getPublicKeyAlgorithmOid(), row.getPublicKeyAlgorithm(), row.getKeyUsage()))
                    .filter(hndl -> hndl.risk() == HndlRisk.HIGH).count();
        }
        try (Stream<PqcDiscoveredHndlRow> rows =
                     discoveredCertRepository.streamPqcHndlRowsByOrganizationId(organizationId)) {
            high += rows.map(row -> hndl(endpoints, row.getDomain(), row.getSanDomains(), row.getFingerprintSha256(),
                            row.getPublicKeyAlgorithmOid(),
                            InventoryAlgorithms.parseDiscoveredKey(row.getKeyAlgorithm()).algorithm(),
                            row.getKeyUsage()))
                    .filter(hndl -> hndl.risk() == HndlRisk.HIGH).count();
        }
        return high;
    }

    private Assessment hndl(HndlAssessor endpoints, String domain, String[] sanDomains, String fingerprint,
                            String keyOid, String keyAlgorithm, String keyUsage) {
        List<String> names = new ArrayList<>();
        names.add(domain);
        if (sanDomains != null) names.addAll(Arrays.asList(sanDomains));
        CertificateAlgorithms key = new CertificateAlgorithms(keyOid, keyAlgorithm, null, null, null, null, null, null,
                null);
        boolean rsa = classifier.publicKey(key).family() == AlgorithmFamily.RSA;
        return endpoints.assess(names, fingerprint, rsa, keyUsage);
    }

    private Assessment hndl(HndlAssessor endpoints, String domain, String[] sanDomains, String fingerprint,
                            CertificateAlgorithms algorithms, String keyUsage) {
        return hndl(endpoints, domain, sanDomains, fingerprint, algorithms.publicKeyAlgorithmOid(),
                algorithms.publicKeyAlgorithm(), keyUsage);
    }

    /** Managed certificates first, then discovered ones, then IoT device certificates, as one paged list. */
    public Page<CertDetail> certificates(Long organizationId, QuantumStatus status, Pageable pageable) {
        List<String> algorithmKeys = null;
        List<String> discoveredKeys = null;
        List<String> iotKeys = null;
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
            iotKeys = iotCertificateRepository.countPqcAlgorithmsByOrganizationId(organizationId).stream()
                    .filter(row -> classifier.classify(iot(row).algorithms()).status() == status)
                    .map(PqcReadinessService::iotKey)
                    .distinct()
                    .toList();
            if (algorithmKeys.isEmpty() && discoveredKeys.isEmpty() && iotKeys.isEmpty()) {
                return Page.empty(pageable);
            }
        }

        HndlAssessor endpoints = hndlEndpoints.forOrganization(organizationId);
        Page<CertDetail> managed = algorithmKeys != null && algorithmKeys.isEmpty()
                ? Page.empty(pageable)
                : certificateRepository.findPqcRowsByOrganizationId(organizationId, algorithmKeys, pageable)
                        .map(row -> toDetail(row, endpoints));
        List<String> discoveredFilter = discoveredKeys;
        long discoveredTotal = discoveredKeys != null && discoveredKeys.isEmpty()
                ? 0 : discoveredCertRepository.countPqcRowsByOrganizationId(organizationId, discoveredKeys);
        List<String> iotFilter = iotKeys;
        long iotTotal = iotKeys != null && iotKeys.isEmpty()
                ? 0 : iotCertificateRepository.countPqcRowsByOrganizationId(organizationId, iotKeys);

        List<CertDetail> content = new ArrayList<>(managed.getContent());
        long before = managed.getTotalElements();
        int missing = pageable.getPageSize() - content.size();
        if (missing > 0 && discoveredTotal > 0 && pageable.getOffset() + content.size() < before + discoveredTotal) {
            long start = Math.max(0, pageable.getOffset() - before);
            content.addAll(tail(start, missing, page -> discoveredCertRepository.findPqcRowsByOrganizationId(
                    organizationId, discoveredFilter, page.withSort(DISCOVERED_ORDER)),
                    row -> toDetail(row, endpoints)));
        }
        before += discoveredTotal;
        missing = pageable.getPageSize() - content.size();
        if (missing > 0 && iotTotal > 0) {
            long start = Math.max(0, pageable.getOffset() + content.size() - before);
            content.addAll(tail(start, missing, page -> iotCertificateRepository.findPqcRowsByOrganizationId(
                    organizationId, iotFilter, page.withSort(IOT_ORDER)), this::toDetail));
        }
        return new PageImpl<>(content, pageable, before + iotTotal);
    }

    /** {@code count} rows of one source from offset {@code start}, in at most two page-aligned reads. */
    private static <R> List<CertDetail> tail(long start, int count, Function<PageRequest, List<R>> read,
                                             Function<R, CertDetail> toDetail) {
        List<CertDetail> details = new ArrayList<>(count);
        int pageIndex = (int) (start / count);
        long skip = start % count;
        while (details.size() < count) {
            List<R> rows = read.apply(PageRequest.of(pageIndex++, count));
            rows.stream().skip(skip).limit(count - details.size()).map(toDetail).forEach(details::add);
            if (rows.size() < count) break;
            skip = 0;
        }
        return details;
    }

    /**
     * Writes every certificate of the list, with its action, deadline and priority, as CSV (RFC 4180, the audit
     * export's cell guard against spreadsheet formulas). One read-only snapshot, so the pages read are consistent.
     * {@code onTotal} gets the number of rows the file will have before anything is written (the controller sends
     * it as a header, so a client can tell a file that ended short).
     */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public long writeCsv(Long organizationId, Writer out, LongConsumer onTotal) throws IOException {
        Page<CertDetail> rows = certificates(organizationId, null, PageRequest.of(0, CSV_PAGE_SIZE, CSV_ORDER));
        onTotal.accept(rows.getTotalElements());
        AuditCsv.write(out, CSV_HEADER);
        long written = 0;
        for (int page = 0; ; page++) {
            if (page > 0) {
                rows = certificates(organizationId, null, PageRequest.of(page, CSV_PAGE_SIZE, CSV_ORDER));
            }
            for (CertDetail row : rows.getContent()) {
                AuditCsv.write(out, csvRow(row));
                written++;
            }
            out.flush();
            if (!rows.hasNext()) return written;
        }
    }

    static List<String> csvRow(CertDetail d) {
        Action a = d.action();
        return List.of(AuditCsv.cell(d.source()), AuditCsv.cell(d.certificateXref()), AuditCsv.cell(d.commonName()),
                name(d.quantumStatus()), name(a.kind()), name(a.priority()), AuditCsv.cell(a.deadline()),
                AuditCsv.cell(a.deadlineReference()), AuditCsv.cell(a.federalDeadline()),
                AuditCsv.cell(a.federalReference()), name(d.hndlRisk()), AuditCsv.cell(d.publicKeyAlgorithm()),
                d.keySize() == null ? "" : d.keySize().toString(), AuditCsv.cell(d.curve()),
                AuditCsv.cell(d.signatureAlgorithm()),
                d.deprecationYear() == null ? "" : d.deprecationYear().toString(),
                d.disallowedYear() == null ? "" : d.disallowedYear().toString(), AuditCsv.cell(d.complianceRef()),
                AuditCsv.cell(d.remediationAdvice()), name(d.keyStatus()), name(d.signatureStatus()));
    }

    private static String name(Enum<?> value) {
        return value == null ? "" : value.name();
    }

    @CacheEvict(cacheNames = PQC_SUMMARY, allEntries = true)
    @TransactionalEventListener(fallbackExecution = true)
    public void onCertificateInventoryChanged(CertificateInventoryChangedEvent event) {
        log.debug("Cleared PQC summary cache after certificate inventory change");
    }

    private CertDetail toDetail(PqcCertificateRow row, HndlAssessor endpoints) {
        Assessed cert = managed(row);
        return detail(row.getCertificateXref(), resolveDisplayName(row), row.getSignatureAlgorithm(), cert,
                hndl(endpoints, row.getDomain(), row.getSanDomains(), null, cert.algorithms(), row.getKeyUsage()),
                SOURCE_MANAGED);
    }

    private CertDetail toDetail(PqcDiscoveredRow row, HndlAssessor endpoints) {
        String name = row.getDomain() != null ? row.getDomain() : commonNameOf(row.getSubjectDn());
        Assessed cert = discovered(row);
        return detail(row.getResourceId(), name != null ? name : row.getResourceId(), row.getSignatureAlgorithm(),
                cert, hndl(endpoints, row.getDomain(), row.getSanDomains(), row.getFingerprintSha256(), cert.algorithms(),
                        row.getKeyUsage()),
                SOURCE_DISCOVERED);
    }

    /** A device certificate is not served by an endpoint host, so no endpoint check rates it. */
    private CertDetail toDetail(PqcIotRow row) {
        String name = row.getCommonName() != null ? row.getCommonName() : commonNameOf(row.getSubjectDn());
        return detail(row.getCertificateXref(), name != null ? name : row.getCertificateXref(),
                row.getSignatureAlgorithm(), iot(row), HndlAssessor.DEVICE, SOURCE_IOT);
    }

    private CertDetail detail(String reference, String name, String signatureAlgorithm, Assessed cert,
                              Assessment hndl, String source) {
        Classification result = classifier.classify(cert.algorithms());
        HndlRisk hndlRisk = hndl.risk();
        RemediationPlanner.Plan plan = planner.plan(result, hndl);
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
                plan.advice(),
                source,
                plan.action(),
                result.keyStatus(),
                result.signatureStatus());
    }

    private static Assessed managed(PqcAlgorithmColumns row) {
        return InventoryAlgorithms.managed(row);
    }

    private static Assessed discovered(PqcDiscoveredAlgorithmColumns row) {
        return InventoryAlgorithms.discovered(row);
    }

    private static Assessed iot(PqcIotAlgorithmColumns row) {
        return InventoryAlgorithms.iot(row);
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
    public static String algorithmKey(PqcAlgorithmColumns row) {
        return String.join("|", Objects.toString(row.getPublicKeyAlgorithm(), ""),
                row.getKeySize() == null ? "" : row.getKeySize().toString(),
                Objects.toString(row.getCurve(), ""), Objects.toString(row.getPublicKeyAlgorithmOid(), ""),
                Objects.toString(row.getPublicKeyParameterSet(), ""), Objects.toString(row.getCurveName(), ""),
                Objects.toString(row.getSignatureAlgorithm(), ""), Objects.toString(row.getSignatureAlgorithmOid(), ""),
                Objects.toString(row.getSignatureHash(), ""), Objects.toString(row.getSignatureKeySize(), ""));
    }

    /** Mirrors {@link DiscoveredCertRepository#PQC_DISCOVERED_KEY}. */
    public static String discoveredKey(PqcDiscoveredAlgorithmColumns row) {
        return String.join("|", Objects.toString(row.getKeyAlgorithm(), ""),
                Objects.toString(row.getPublicKeyAlgorithmOid(), ""),
                Objects.toString(row.getPublicKeyParameterSet(), ""), Objects.toString(row.getCurveName(), ""),
                row.getKeySize() == null ? "" : row.getKeySize().toString(),
                Objects.toString(row.getSignatureAlgorithm(), ""), Objects.toString(row.getSignatureHash(), ""),
                Objects.toString(row.getSignatureKeySize(), ""));
    }

    /** Mirrors {@link IotDeviceCertificateRepository#PQC_IOT_KEY}. */
    public static String iotKey(PqcIotAlgorithmColumns row) {
        return String.join("|", Objects.toString(row.getPublicKeyAlgorithm(), ""),
                row.getKeySize() == null ? "" : row.getKeySize().toString(),
                Objects.toString(row.getPublicKeyCurve(), ""), Objects.toString(row.getSignatureAlgorithm(), ""),
                Objects.toString(row.getSignatureAlgorithmOid(), ""), Objects.toString(row.getSignatureKeySize(), ""));
    }

    /** The classification of one certificate's algorithms, as the report makes it; the CBOM uses it too. */
    public Classification classify(CertificateAlgorithms algorithms) {
        return classifier.classify(algorithms);
    }

    /** The classifier's reading of a certificate's public key (family, parameter set, strength). */
    public com.certmanagement.service.cbom.pqc.AlgorithmInfo publicKey(CertificateAlgorithms algorithms) {
        return classifier.publicKey(algorithms);
    }

    /**
     * Classifies a public key alone (no signature) into a quantum status; used for an endpoint's leaf key.
     * Certificates are classified with their signature through {@link QuantumClassifier}.
     */
    public QuantumStatus classify(String publicKeyAlgorithm, Integer keySize, String curve) {
        return classifier.classify(CertificateAlgorithms.keyOnly(publicKeyAlgorithm, keySize, curve)).keyStatus();
    }

    private String resolveDisplayName(PqcCertificateRow row) {
        if (row.getCommonName() != null) return row.getCommonName();
        return row.getDomain() != null ? row.getDomain() : row.getCertificateXref();
    }
}
