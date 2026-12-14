// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.repository;

import com.certmanagement.entity.CryptoPolicyRuleEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.List;
import java.util.Optional;

/** Bounded by {@code CryptoPolicyService.MAX_RULES} per organization. */
public interface CryptoPolicyRuleRepository extends JpaRepository<CryptoPolicyRuleEntity, Long> {

    List<CryptoPolicyRuleEntity> findAllByOrganizationIdOrderByIdAsc(Long organizationId);

    List<CryptoPolicyRuleEntity> findAllByOrganizationIdAndEnabledTrueOrderByIdAsc(Long organizationId);

    Optional<CryptoPolicyRuleEntity> findByOrganizationIdAndRuleXref(Long organizationId, String ruleXref);

    long countByOrganizationId(Long organizationId);

    @Query(value = """
            SELECT r.organization_id FROM crypto_policy_rule r
              JOIN organizations o ON o.id = r.organization_id AND o.is_deleted = false
             WHERE r.enabled
             GROUP BY r.organization_id
             ORDER BY r.organization_id
            """, nativeQuery = true)
    List<Long> findOrganizationsWithEnabledRules();
}
