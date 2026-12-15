// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.policy;

import com.certmanagement.dto.pqc.CryptoPolicy.EvaluationResult;
import com.certmanagement.entity.AlertEntity;
import com.certmanagement.entity.CryptoPolicyRuleEntity;
import com.certmanagement.entity.EndpointTlsCheckEntity;
import com.certmanagement.entity.EndpointTlsTargetEntity;
import com.certmanagement.enums.AlertStatus;
import com.certmanagement.enums.AlertTypeEnum;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository.PqcIotAlgorithmColumns;
import com.certmanagement.iot.certificate.IotDeviceCertificateRepository.PqcIotRow;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Result;
import com.certmanagement.repository.CertificateRepository;
import com.certmanagement.repository.CertificateRepository.PqcAlgorithmColumns;
import com.certmanagement.repository.CertificateRepository.PqcCertificateRow;
import com.certmanagement.repository.CryptoPolicyRuleRepository;
import com.certmanagement.repository.DiscoveredCertRepository;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredAlgorithmColumns;
import com.certmanagement.repository.DiscoveredCertRepository.PqcDiscoveredRow;
import com.certmanagement.repository.EndpointTlsCheckRepository;
import com.certmanagement.repository.EndpointTlsTargetRepository;
import com.certmanagement.service.AlertService;
import com.certmanagement.service.cbom.InventoryAlgorithms;
import com.certmanagement.service.cbom.PqcReadinessService;
import com.certmanagement.service.cbom.pqc.CertificateAlgorithms;
import com.certmanagement.service.cbom.pqc.QuantumClassifier;
import com.certmanagement.service.cbom.pqc.TransitionSchedule;
import com.certmanagement.service.policy.CryptoPolicyStore.Found;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Evaluates an organization's enabled rules over the same inventory PQC readiness reports (current managed
 * certificates, unmanaged discovered ones, IoT device certificates) and the last check of each TLS endpoint, and
 * raises one in-app alert per rule that has new violations.
 *
 * <p>Certificate rules read only algorithm facts, so each rule is judged once per distinct set of them and the
 * certificates sharing a failing set are then read page by page; memory stays bounded by the page size. An
 * endpoint whose last check did not complete keeps the violations it had, so an unreachable host neither
 * clears nor re-raises them.
 */
@Slf4j
@Service
public class CryptoPolicyEvaluator {

    static final int PAGE = 500;
    /** Asset names listed in one alert. */
    static final int ALERT_NAMES = 3;
    static final int ALERT_NAME_MAX = 255;
    private static final String COMPLETED = "HANDSHAKE_COMPLETED";

    private final CryptoPolicyRuleRepository rules;
    private final CertificateRepository certificates;
    private final DiscoveredCertRepository discoveredCerts;
    private final IotDeviceCertificateRepository iotCerts;
    private final EndpointTlsTargetRepository targets;
    private final EndpointTlsCheckRepository checks;
    private final CryptoPolicyStore store;
    private final AlertService alerts;
    private final ObjectMapper objectMapper;
    private final QuantumClassifier classifier = new QuantumClassifier(TransitionSchedule.NIST_IR_8547);

    public CryptoPolicyEvaluator(CryptoPolicyRuleRepository rules, CertificateRepository certificates,
                                 DiscoveredCertRepository discovered, IotDeviceCertificateRepository iotCerts,
                                 EndpointTlsTargetRepository targets,
                                 EndpointTlsCheckRepository checks, CryptoPolicyStore store, AlertService alerts,
                                 ObjectMapper objectMapper) {
        this.rules = rules;
        this.certificates = certificates;
        this.discoveredCerts = discovered;
        this.iotCerts = iotCerts;
        this.targets = targets;
        this.checks = checks;
        this.store = store;
        this.alerts = alerts;
        this.objectMapper = objectMapper;
    }

    /**
     * One snapshot: certificates are read in OFFSET pages, and a certificate deleted or renewed between two
     * pages must not shift a still-violating one out of the read, or deleteStale would drop it and the next run
     * alert it again. Rule changes take the same lock, so the rules cannot change under a run.
     */
    @Transactional(isolation = Isolation.REPEATABLE_READ)
    public EvaluationResult evaluate(long organizationId) {
        if (!store.tryLock(organizationId)) {
            return new EvaluationResult(false, 0, 0);
        }
        List<CryptoPolicyRuleEntity> enabled = rules.findAllByOrganizationIdAndEnabledTrueOrderByIdAsc(organizationId);
        Map<CryptoPolicyRuleEntity, List<String>> fresh = new LinkedHashMap<>();
        List<CryptoPolicyRuleEntity> certificateRules = enabled.stream()
                .filter(r -> r.getKind().scope() == CryptoPolicyRuleKind.Scope.CERTIFICATE).toList();
        List<CryptoPolicyRuleEntity> endpointRules = enabled.stream()
                .filter(r -> r.getKind().scope() == CryptoPolicyRuleKind.Scope.ENDPOINT).toList();

        for (CryptoPolicyRuleEntity rule : certificateRules) {
            CryptoPolicyParams params = params(rule);
            List<String> found = new ArrayList<>(managed(organizationId, rule, params));
            found.addAll(discovered(organizationId, rule, params));
            found.addAll(iot(organizationId, rule, params));
            fresh.put(rule, found);
        }
        if (!endpointRules.isEmpty()) {
            endpoints(organizationId, endpointRules).forEach((rule, names) -> fresh.put(rule, names));
        }
        store.deleteStale(organizationId);

        int newViolations = 0;
        for (Map.Entry<CryptoPolicyRuleEntity, List<String>> entry : fresh.entrySet()) {
            if (!entry.getValue().isEmpty()) {
                newViolations += entry.getValue().size();
                alert(entry.getKey(), entry.getValue());
            }
        }
        long open = store.countByRule(organizationId).values().stream().mapToLong(Long::longValue).sum();
        log.info("[CryptoPolicy] organizationId={} rules={} new={} open={}", organizationId, enabled.size(),
                newViolations, open);
        return new EvaluationResult(true, newViolations, open);
    }

    private CryptoPolicyParams params(CryptoPolicyRuleEntity rule) {
        return objectMapper.treeToValue(rule.getParams(), CryptoPolicyParams.class);
    }

    private List<String> managed(long organizationId, CryptoPolicyRuleEntity rule, CryptoPolicyParams params) {
        return this.<PqcAlgorithmColumns, PqcCertificateRow>certificates(organizationId, rule, params,
                CryptoPolicyStore.CERTIFICATE,
                certificates.countPqcAlgorithmsByOrganizationId(organizationId),
                row -> InventoryAlgorithms.managed(row).algorithms(), PqcReadinessService::algorithmKey,
                (keys, page) -> certificates.findPqcRowsByOrganizationId(organizationId, keys, page).getContent(),
                row -> new Found(row.getCertificateXref(),
                        row.getCommonName() != null ? row.getCommonName() : row.getDomain(), null));
    }

    private List<String> discovered(long organizationId, CryptoPolicyRuleEntity rule, CryptoPolicyParams params) {
        return this.<PqcDiscoveredAlgorithmColumns, PqcDiscoveredRow>certificates(organizationId, rule, params,
                CryptoPolicyStore.DISCOVERED,
                discoveredCerts.countPqcAlgorithmsByOrganizationId(organizationId),
                row -> InventoryAlgorithms.discovered(row).algorithms(), PqcReadinessService::discoveredKey,
                (keys, page) -> discoveredCerts.findPqcRowsByOrganizationId(organizationId, keys, page),
                row -> new Found(row.getResourceId(),
                        row.getDomain() != null ? row.getDomain() : row.getSubjectDn(), null));
    }

    private List<String> iot(long organizationId, CryptoPolicyRuleEntity rule, CryptoPolicyParams params) {
        return this.<PqcIotAlgorithmColumns, PqcIotRow>certificates(organizationId, rule, params,
                CryptoPolicyStore.IOT,
                iotCerts.countPqcAlgorithmsByOrganizationId(organizationId),
                row -> InventoryAlgorithms.iot(row).algorithms(), PqcReadinessService::iotKey,
                (keys, page) -> iotCerts.findPqcRowsByOrganizationId(organizationId, keys, page),
                row -> new Found(row.getCertificateXref(),
                        row.getCommonName() != null ? row.getCommonName() : row.getSubjectDn(), null));
    }

    /**
     * Judges the rule once per algorithm group, then reads the certificates of the failing groups page by page.
     */
    private <G, R extends G> List<String> certificates(long organizationId, CryptoPolicyRuleEntity rule,
                                                      CryptoPolicyParams params, String assetType,
                                                      List<? extends G> groups,
                                                      Function<G, CertificateAlgorithms> algorithms,
                                                      Function<G, String> key,
                                                      BiFunction<List<String>, PageRequest, List<R>> read,
                                                      Function<R, Found> asset) {
        Map<String, String> failing = new HashMap<>();
        groups.forEach(group -> check(rule, params, algorithms.apply(group))
                .ifPresent(detail -> failing.put(key.apply(group), detail)));
        List<String> keys = List.copyOf(failing.keySet());
        List<String> fresh = new ArrayList<>();
        for (int page = 0; !keys.isEmpty(); page++) {
            List<R> rows = read.apply(keys, PageRequest.of(page, PAGE, Sort.by("id")));
            fresh.addAll(store.upsert(organizationId, rule.getId(), assetType, unique(rows.stream().map(row -> {
                Found found = asset.apply(row);
                return new Found(found.assetRef(), found.assetName(), failing.get(key.apply(row)));
            }).toList())));
            if (rows.size() < PAGE) break;
        }
        return fresh;
    }

    private Optional<String> check(CryptoPolicyRuleEntity rule, CryptoPolicyParams params,
                                   CertificateAlgorithms algorithms) {
        return CryptoPolicyRules.certificate(rule.getKind(), params, algorithms, classifier.classify(algorithms));
    }

    /** Bounded by the organization's endpoint targets. */
    private Map<CryptoPolicyRuleEntity, List<String>> endpoints(long organizationId,
                                                                List<CryptoPolicyRuleEntity> endpointRules) {
        Map<Long, EndpointTlsTargetEntity> byId = targets.findAllByOrganizationIdOrderByHostAscPortAsc(organizationId)
                .stream().collect(Collectors.toMap(EndpointTlsTargetEntity::getId, Function.identity()));
        List<String> inconclusive = new ArrayList<>();
        Map<CryptoPolicyRuleEntity, List<Found>> found = new LinkedHashMap<>();
        Map<CryptoPolicyRuleEntity, CryptoPolicyParams> params = new HashMap<>();
        endpointRules.forEach(rule -> {
            found.put(rule, new ArrayList<>());
            params.put(rule, params(rule));
        });
        for (EndpointTlsCheckEntity check : checks.findLatestPerTarget(organizationId)) {
            EndpointTlsTargetEntity target = byId.get(check.getTargetId());
            if (target == null) {
                continue;
            }
            if (!COMPLETED.equals(check.getOutcome())) {
                inconclusive.add(target.getEndpointXref());
                continue;
            }
            Result result = objectMapper.treeToValue(check.getResultJson(), Result.class);
            for (CryptoPolicyRuleEntity rule : endpointRules) {
                CryptoPolicyRules.endpoint(rule.getKind(), params.get(rule), result, check.getGrade())
                        .ifPresent(detail -> found.get(rule).add(new Found(target.getEndpointXref(), target.label(),
                                detail)));
            }
        }
        store.keep(organizationId, endpointRules.stream().map(CryptoPolicyRuleEntity::getId).toList(),
                CryptoPolicyStore.ENDPOINT, inconclusive);
        Map<CryptoPolicyRuleEntity, List<String>> fresh = new LinkedHashMap<>();
        found.forEach((rule, list) -> {
            List<String> names = new ArrayList<>();
            for (int from = 0; from < list.size(); from += PAGE) {
                names.addAll(store.upsert(organizationId, rule.getId(), CryptoPolicyStore.ENDPOINT,
                        list.subList(from, Math.min(list.size(), from + PAGE))));
            }
            fresh.put(rule, names);
        });
        return fresh;
    }

    private void alert(CryptoPolicyRuleEntity rule, List<String> names) {
        String description = CryptoPolicyRules.describe(rule.getKind(), params(rule));
        String listed = names.stream().limit(ALERT_NAMES).map(CryptoPolicyEvaluator::clip)
                .collect(Collectors.joining(", "));
        String more = names.size() > ALERT_NAMES ? " and " + (names.size() - ALERT_NAMES) + " more" : "";
        alerts.saveAlert(AlertEntity.builder()
                .organizationId(rule.getOrganizationId())
                .alertType(AlertTypeEnum.CRYPTO_POLICY_VIOLATION)
                .status(AlertStatus.NEW)
                .severity(rule.getSeverity())
                .domain(names.size() == 1 ? clip(names.get(0)) : null)
                .message("Crypto policy \"" + description + "\": " + names.size()
                        + (names.size() == 1 ? " new violation: " : " new violations: ") + listed + more + ".")
                .unread(true)
                .build());
    }

    /** Fits {@code alert.domain}, varchar(255): a discovered certificate's name can be a long subject DN. */
    static String clip(String name) {
        if (name == null || name.codePointCount(0, name.length()) <= ALERT_NAME_MAX) return name;
        return name.substring(0, name.offsetByCodePoints(0, ALERT_NAME_MAX - 1)) + "\u2026";
    }

    private static List<Found> unique(List<Found> found) {
        Map<String, Found> byRef = new LinkedHashMap<>();
        found.forEach(f -> byRef.putIfAbsent(f.assetRef(), f));
        return List.copyOf(byRef.values());
    }
}
