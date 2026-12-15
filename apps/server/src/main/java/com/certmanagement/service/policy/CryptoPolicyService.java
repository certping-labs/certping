// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.policy;

import com.certmanagement.audit.AuditChange;
import com.certmanagement.dto.pqc.CryptoPolicy.CreateRequest;
import com.certmanagement.dto.pqc.CryptoPolicy.PresetResult;
import com.certmanagement.dto.pqc.CryptoPolicy.Rule;
import com.certmanagement.dto.pqc.CryptoPolicy.RuleList;
import com.certmanagement.dto.pqc.CryptoPolicy.UpdateRequest;
import com.certmanagement.dto.pqc.CryptoPolicy.Violation;
import com.certmanagement.entity.CryptoPolicyRuleEntity;
import com.certmanagement.enums.AlertSeverity;
import com.certmanagement.exception.BadRequestException;
import com.certmanagement.exception.ResourceNotFoundException;
import com.certmanagement.repository.CryptoPolicyRuleRepository;
import com.certmanagement.service.audit.CryptoPolicyAuditRecorder;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.stream.Collectors;

/** An organization's crypto policy rules and their open violations. Evaluation is {@link CryptoPolicyEvaluator}. */
@Service
public class CryptoPolicyService {

    static final int MAX_RULES = 50;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final CryptoPolicyRuleRepository rules;
    private final CryptoPolicyStore store;
    private final CryptoPolicyAuditRecorder audit;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public CryptoPolicyService(CryptoPolicyRuleRepository rules, CryptoPolicyStore store,
                               CryptoPolicyAuditRecorder audit, ObjectMapper objectMapper, Clock clock) {
        this.rules = rules;
        this.store = store;
        this.audit = audit;
        this.objectMapper = objectMapper;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public RuleList list(Long organizationId) {
        Map<Long, Long> counts = store.countByRule(organizationId);
        return new RuleList(rules.findAllByOrganizationIdOrderByIdAsc(organizationId).stream()
                .map(rule -> view(rule, counts.getOrDefault(rule.getId(), 0L))).toList());
    }

    @Transactional
    public Rule add(Long organizationId, CreateRequest request, Integer userId) {
        if (request == null) {
            throw new BadRequestException("Choose what the rule checks.");
        }
        CryptoPolicyParams params = CryptoPolicyParams.normalize(request.kind(), request.params());
        store.lock(organizationId);
        List<CryptoPolicyRuleEntity> existing = rules.findAllByOrganizationIdOrderByIdAsc(organizationId);
        if (existing.stream().anyMatch(rule -> same(rule, request.kind(), params))) {
            throw new BadRequestException("This rule exists already.");
        }
        if (existing.size() >= MAX_RULES) {
            throw new BadRequestException("This organization has " + MAX_RULES
                    + " crypto policy rules, the most allowed. Remove one to add another.");
        }
        return view(insert(organizationId, request.kind(), params, request.severity(), null, userId), 0);
    }

    /** Adds the preset's rules the organization does not have yet; turns its existing ones back on. */
    @Transactional
    public PresetResult applyPreset(Long organizationId, CryptoPolicyPreset preset, Integer userId) {
        store.lock(organizationId);
        List<CryptoPolicyRuleEntity> existing = rules.findAllByOrganizationIdOrderByIdAsc(organizationId);
        List<CryptoPolicyPreset.Rule> missing = preset.rules().stream()
                .filter(r -> existing.stream().noneMatch(rule -> same(rule, r.kind(), r.params()))).toList();
        if (existing.size() + missing.size() > MAX_RULES) {
            throw new BadRequestException("Adding " + preset.label() + " would take this organization past "
                    + MAX_RULES + " crypto policy rules. Remove some first.");
        }
        List<Rule> result = new ArrayList<>();
        for (CryptoPolicyPreset.Rule r : preset.rules()) {
            CryptoPolicyRuleEntity rule = existing.stream().filter(e -> same(e, r.kind(), r.params())).findFirst()
                    .orElse(null);
            if (rule == null) {
                rule = insert(organizationId, r.kind(), r.params(), AlertSeverity.WARNING, preset.name(), userId);
            } else if (!rule.isEnabled()) {
                rule = update(rule, true, null);
            }
            result.add(view(rule, 0));
        }
        return new PresetResult(missing.size(), result);
    }

    @Transactional
    public Rule update(Long organizationId, String ruleXref, UpdateRequest request) {
        if (request == null) {
            throw new BadRequestException("Nothing to change.");
        }
        store.lock(organizationId);
        CryptoPolicyRuleEntity rule = update(find(organizationId, ruleXref), request.enabled(), request.severity());
        return view(rule, store.countByRule(organizationId).getOrDefault(rule.getId(), 0L));
    }

    @Transactional
    public void delete(Long organizationId, String ruleXref) {
        store.lock(organizationId);
        CryptoPolicyRuleEntity rule = find(organizationId, ruleXref);
        rules.delete(rule);
        audit.ruleDeleted(rule, description(rule));
    }

    /**
     * One page of open violations by asset name; {@code ruleXref} and {@code assetRef} (nullable) narrow it. One
     * snapshot, so a rule added and evaluated between the rule read and the page read cannot leave a row without
     * its rule.
     */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Page<Violation> violations(Long organizationId, String ruleXref, String assetRef, Pageable pageable) {
        Map<Long, CryptoPolicyRuleEntity> byId = rules.findAllByOrganizationIdOrderByIdAsc(organizationId).stream()
                .collect(Collectors.toMap(CryptoPolicyRuleEntity::getId, Function.identity()));
        Long ruleId = ruleXref == null ? null : find(organizationId, ruleXref).getId();
        String ref = assetRef == null || assetRef.isBlank() ? null : assetRef;
        long total = store.count(organizationId, ruleId, ref);
        List<Violation> content = total == 0 ? List.of()
                : store.page(organizationId, ruleId, ref, pageable.getPageSize(), pageable.getOffset()).stream()
                        .map(row -> {
                            CryptoPolicyRuleEntity rule = byId.get(row.ruleId());
                            return new Violation(rule.getRuleXref(), description(rule), rule.getSeverity(),
                                    row.assetType(), row.assetRef(), row.assetName(), row.detail(),
                                    row.firstSeenAt().toInstant().toString());
                        }).toList();
        return new PageImpl<>(content, pageable, total);
    }

    private CryptoPolicyRuleEntity insert(Long organizationId, CryptoPolicyRuleKind kind, CryptoPolicyParams params,
                                          AlertSeverity severity, String preset, Integer userId) {
        OffsetDateTime now = OffsetDateTime.now(clock);
        CryptoPolicyRuleEntity rule = rules.save(CryptoPolicyRuleEntity.builder()
                .ruleXref(newXref())
                .organizationId(organizationId)
                .kind(kind)
                .params(objectMapper.valueToTree(params))
                .severity(severity == null ? AlertSeverity.WARNING : severity)
                .enabled(true)
                .preset(preset)
                .createdAt(now)
                .createdBy(userId)
                .updatedAt(now)
                .build());
        audit.ruleAdded(rule, description(rule));
        return rule;
    }

    private CryptoPolicyRuleEntity update(CryptoPolicyRuleEntity rule, Boolean enabled, AlertSeverity severity) {
        List<AuditChange> changes = new ArrayList<>();
        if (enabled != null && enabled != rule.isEnabled()) {
            changes.add(new AuditChange("enabled", Boolean.toString(rule.isEnabled()), enabled.toString()));
            rule.setEnabled(enabled);
        }
        if (severity != null && severity != rule.getSeverity()) {
            changes.add(new AuditChange("severity", rule.getSeverity().name(), severity.name()));
            rule.setSeverity(severity);
        }
        if (changes.isEmpty()) {
            return rule;
        }
        rule.setUpdatedAt(OffsetDateTime.now(clock));
        CryptoPolicyRuleEntity saved = rules.save(rule);
        audit.ruleChanged(saved, description(saved), changes);
        return saved;
    }

    private CryptoPolicyRuleEntity find(Long organizationId, String ruleXref) {
        return rules.findByOrganizationIdAndRuleXref(organizationId, ruleXref)
                .orElseThrow(() -> new ResourceNotFoundException("No such crypto policy rule."));
    }

    private boolean same(CryptoPolicyRuleEntity rule, CryptoPolicyRuleKind kind, CryptoPolicyParams params) {
        return rule.getKind() == kind && Objects.equals(params(rule), params);
    }

    private Rule view(CryptoPolicyRuleEntity rule, long violations) {
        CryptoPolicyParams params = params(rule);
        return new Rule(rule.getRuleXref(), rule.getKind(), rule.getKind().scope(), params,
                CryptoPolicyRules.describe(rule.getKind(), params), rule.getSeverity(), rule.isEnabled(),
                rule.getPreset(), violations);
    }

    private String description(CryptoPolicyRuleEntity rule) {
        return CryptoPolicyRules.describe(rule.getKind(), params(rule));
    }

    private CryptoPolicyParams params(CryptoPolicyRuleEntity rule) {
        return objectMapper.treeToValue(rule.getParams(), CryptoPolicyParams.class);
    }

    static String newXref() {
        byte[] bytes = new byte[12];
        RANDOM.nextBytes(bytes);
        return "cpr_" + HexFormat.of().formatHex(bytes);
    }
}
