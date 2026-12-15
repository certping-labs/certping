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

    /** What the HNDL risk reads from a target's newest completed check; the TLS 1.2 suite as PqcScore reads it. */
    interface HndlEvidence {
        String getHost();
        String getTlsVersion();
        Boolean getPostQuantumKeyExchange();
        String getTls12CipherSuite();
    }

    /** The newest completed check of each of the organization's targets; a later failed probe does not hide it. */
    @Query(value = """
            SELECT DISTINCT ON (c.target_id) t.host AS "host", c.tls_version AS "tlsVersion",
                   c.post_quantum_key_exchange AS "postQuantumKeyExchange",
                   CASE WHEN c.result_json->'tls12'->>'acceptance' = 'ACCEPTED'
                        THEN c.result_json->'tls12'->>'cipherSuite'
                        WHEN c.tls_version = 'TLS 1.2' THEN c.result_json->>'cipherSuite'
                   END AS "tls12CipherSuite"
              FROM endpoint_tls_check c
              JOIN endpoint_tls_target t ON t.id = c.target_id AND t.organization_id = c.organization_id
             WHERE c.organization_id = :organizationId
               AND c.outcome = 'HANDSHAKE_COMPLETED'
             ORDER BY c.target_id, c.checked_at DESC, c.id DESC
            """, nativeQuery = true)
    List<HndlEvidence> findHndlEvidence(@Param("organizationId") Long organizationId);

    Optional<EndpointTlsCheckEntity> findFirstByTargetIdOrderByCheckedAtDescIdDesc(Long targetId);

    /** Bounded by the history trim: at most {@code EndpointTlsService.HISTORY} rows per target. */
    List<EndpointTlsCheckEntity> findAllByTargetIdOrderByCheckedAtDescIdDesc(Long targetId);
}
