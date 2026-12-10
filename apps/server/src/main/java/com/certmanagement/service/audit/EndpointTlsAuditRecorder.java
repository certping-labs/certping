// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.audit;

import com.certmanagement.audit.AuditEventType;
import com.certmanagement.audit.AuditEvents;
import com.certmanagement.audit.AuditRecorder;
import com.certmanagement.audit.AuditSubject;
import com.certmanagement.entity.EndpointTlsTargetEntity;
import org.springframework.stereotype.Component;

/**
 * Writes the member's endpoint TLS readiness events in the change's own transaction ({@link AuditRecorder#record}):
 * a host added or removed, and a check started. The daily recheck and the managed hosts it syncs are not recorded.
 */
@Component
public class EndpointTlsAuditRecorder {

    private final AuditRecorder recorder;

    public EndpointTlsAuditRecorder(AuditRecorder recorder) {
        this.recorder = recorder;
    }

    public void targetAdded(EndpointTlsTargetEntity target) {
        recorder.record(AuditEvents.success(AuditEventType.ENDPOINT_TLS_TARGET_ADDED, target(target)));
    }

    public void targetDeleted(EndpointTlsTargetEntity target) {
        recorder.record(AuditEvents.success(AuditEventType.ENDPOINT_TLS_TARGET_DELETED, target(target)));
    }

    /** {@code queued} probes were queued under the first job's request id. */
    public void checkStarted(Long organizationId, String requestId, int queued) {
        recorder.record(AuditEvents.success(AuditEventType.ENDPOINT_TLS_CHECK_STARTED, AuditSubject.builder()
                .organizationId(organizationId)
                .resourceRef(requestId)
                .count(queued)
                .build()));
    }

    private static AuditSubject target(EndpointTlsTargetEntity target) {
        return AuditSubject.builder()
                .organizationId(target.getOrganizationId())
                .resourceId(target.getId())
                .resourceRef(target.getEndpointXref())
                .name(target.label())
                .build();
    }
}
