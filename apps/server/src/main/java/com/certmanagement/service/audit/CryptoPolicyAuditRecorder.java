// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.audit;

import com.certmanagement.audit.AuditChange;
import com.certmanagement.audit.AuditEventType;
import com.certmanagement.audit.AuditEvents;
import com.certmanagement.audit.AuditRecorder;
import com.certmanagement.audit.AuditSubject;
import com.certmanagement.entity.CryptoPolicyRuleEntity;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Writes a member's crypto policy rule changes in the change's own transaction. Evaluations are not recorded. */
@Component
public class CryptoPolicyAuditRecorder {

    private final AuditRecorder recorder;

    public CryptoPolicyAuditRecorder(AuditRecorder recorder) {
        this.recorder = recorder;
    }

    public void ruleAdded(CryptoPolicyRuleEntity rule, String description) {
        Map<String, String> attributes = new HashMap<>();
        attributes.put("kind", rule.getKind().name());
        attributes.put("preset", rule.getPreset());
        recorder.record(AuditEvents.success(AuditEventType.CRYPTO_POLICY_RULE_ADDED,
                rule(rule, description).attributes(attributes).build()));
    }

    public void ruleChanged(CryptoPolicyRuleEntity rule, String description, List<AuditChange> changes) {
        recorder.record(AuditEvents.success(AuditEventType.CRYPTO_POLICY_RULE_CHANGED,
                rule(rule, description).changes(changes).build()));
    }

    public void ruleDeleted(CryptoPolicyRuleEntity rule, String description) {
        recorder.record(AuditEvents.success(AuditEventType.CRYPTO_POLICY_RULE_DELETED,
                rule(rule, description).attributes(Map.of("kind", rule.getKind().name())).build()));
    }

    private static AuditSubject.AuditSubjectBuilder rule(CryptoPolicyRuleEntity rule, String description) {
        return AuditSubject.builder()
                .organizationId(rule.getOrganizationId())
                .resourceId(rule.getId())
                .resourceRef(rule.getRuleXref())
                .name(description);
    }
}
