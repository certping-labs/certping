// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.entity;

import com.certmanagement.service.cbom.CertificateInventoryEntityListener;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.OffsetDateTime;

/** A host and port the organization's agent probes for TLS readiness. */
@Entity
@EntityListeners(CertificateInventoryEntityListener.class)
@Table(name = "endpoint_tls_target")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class EndpointTlsTargetEntity {

    public static final String SOURCE_MANAGED = "MANAGED";
    public static final String SOURCE_MANUAL = "MANUAL";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "endpoint_xref", nullable = false, unique = true, length = 28)
    private String endpointXref;

    @Column(name = "organization_id", nullable = false)
    private Long organizationId;

    @Column(name = "host", nullable = false, length = 253)
    private String host;

    @Column(name = "port", nullable = false)
    private int port;

    @Column(name = "source", nullable = false, length = 10)
    private String source;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "created_by")
    private Integer createdBy;

    @Column(name = "queued_at")
    private OffsetDateTime queuedAt;

    @Column(name = "pending_until")
    private OffsetDateTime pendingUntil;

    @Column(name = "agent_error_code", insertable = false, updatable = false)
    private String agentErrorCode;

    public boolean isPending(OffsetDateTime now) {
        return pendingUntil != null && pendingUntil.isAfter(now);
    }

    public String label() {
        return host + ":" + port;
    }
}
