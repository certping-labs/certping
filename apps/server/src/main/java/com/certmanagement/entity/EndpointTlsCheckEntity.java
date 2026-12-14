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
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import tools.jackson.databind.JsonNode;

import java.time.OffsetDateTime;

/** One probe of a target as the agent reported it, scored once when it arrived. */
@Entity
@EntityListeners(CertificateInventoryEntityListener.class)
@Table(name = "endpoint_tls_check")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class EndpointTlsCheckEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "target_id", nullable = false)
    private Long targetId;

    @Column(name = "organization_id", nullable = false)
    private Long organizationId;

    @Column(name = "request_id", nullable = false, length = 40)
    private String requestId;

    @Column(name = "checked_at", nullable = false)
    private OffsetDateTime checkedAt;

    @Column(name = "outcome", nullable = false, length = 30)
    private String outcome;

    @Column(name = "tls_version", length = 20)
    private String tlsVersion;

    @Column(name = "post_quantum_key_exchange")
    private Boolean postQuantumKeyExchange;

    @Column(name = "score")
    private Integer score;

    @Column(name = "grade", length = 2)
    private String grade;

    @Column(name = "grade_cap", length = 30)
    private String gradeCap;

    @Column(name = "method", length = 30)
    private String method;

    /** The agent's result exactly as it arrived. */
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "result_json", nullable = false, columnDefinition = "jsonb")
    private JsonNode resultJson;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "checks_json", columnDefinition = "jsonb")
    private JsonNode checksJson;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
