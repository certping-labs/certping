// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.repository;

import com.certmanagement.entity.EndpointTlsCheckEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface EndpointTlsCheckRepository extends JpaRepository<EndpointTlsCheckEntity, Long> {

    boolean existsByTargetIdAndRequestId(Long targetId, String requestId);

    /** The newest check of each of the organization's targets. */
    @Query(value = """
            SELECT DISTINCT ON (c.target_id) c.*
              FROM endpoint_tls_check c
             WHERE c.organization_id = :organizationId
             ORDER BY c.target_id, c.checked_at DESC, c.id DESC
            """, nativeQuery = true)
    List<EndpointTlsCheckEntity> findLatestPerTarget(@Param("organizationId") Long organizationId);

    Optional<EndpointTlsCheckEntity> findFirstByTargetIdOrderByCheckedAtDescIdDesc(Long targetId);

    /** Bounded by the history trim: at most {@code EndpointTlsService.HISTORY} rows per target. */
    List<EndpointTlsCheckEntity> findAllByTargetIdOrderByCheckedAtDescIdDesc(Long targetId);
}
