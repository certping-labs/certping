// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.audit;

import com.certmanagement.audit.AuditChange;
import com.certmanagement.audit.AuditEventType;
import com.certmanagement.audit.AuditEvents;
import com.certmanagement.audit.AuditRecorder;
import com.certmanagement.audit.AuditSubject;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * Writes the audit rows of agent groups: which agents and which credentials (by name) a group has, and had. Each is
 * written in the change's own transaction ({@link AuditRecorder#record}, which requires one).
 */
@Component
public class AgentGroupAuditRecorder {

    private final AuditRecorder recorder;

    public AgentGroupAuditRecorder(AuditRecorder recorder) {
        this.recorder = recorder;
    }

    public void created(long organizationId, long id, String name, List<String> agents, List<String> credentials) {
        record(AuditEventType.AGENT_GROUP_CREATED, organizationId, id, name,
                changes(null, null, List.of(), agents, List.of(), credentials));
    }

    public void updated(long organizationId, long id, String nameBefore, String name, List<String> agentsBefore,
                        List<String> agents, List<String> credentialsBefore, List<String> credentials) {
        record(AuditEventType.AGENT_GROUP_UPDATED, organizationId, id, name,
                changes(nameBefore, name, agentsBefore, agents, credentialsBefore, credentials));
    }

    public void deleted(long organizationId, long id, String name) {
        record(AuditEventType.AGENT_GROUP_DELETED, organizationId, id, name, List.of());
    }

    private void record(AuditEventType type, long organizationId, long id, String name, List<AuditChange> changes) {
        recorder.record(AuditEvents.success(type, AuditSubject.builder()
                .organizationId(organizationId)
                .resourceId(id)
                .resourceRef(Long.toString(id))
                .name(name)
                .changes(changes)
                .build()));
    }

    private static List<AuditChange> changes(String nameBefore, String name, List<String> agentsBefore,
                                             List<String> agents, List<String> credentialsBefore,
                                             List<String> credentials) {
        List<AuditChange> changes = new ArrayList<>();
        add(changes, "name", nameBefore, name);
        add(changes, "agents", list(agentsBefore), list(agents));
        add(changes, "credentials", list(credentialsBefore), list(credentials));
        return changes;
    }

    private static void add(List<AuditChange> changes, String field, String before, String after) {
        if (!java.util.Objects.equals(before, after)) {
            changes.add(new AuditChange(field, before, after));
        }
    }

    private static String list(List<String> names) {
        return names.isEmpty() ? null : String.join(", ", names);
    }
}
