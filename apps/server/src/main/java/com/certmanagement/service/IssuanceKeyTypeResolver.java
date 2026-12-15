// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service;

import com.certmanagement.entity.CredentialReferenceEntity;
import com.certmanagement.entity.DomainCredentialConfigEntity;
import com.certmanagement.entity.Organization;
import com.certmanagement.enums.IssuanceKeyType;
import com.certmanagement.repository.CredentialReferenceRepository;
import com.certmanagement.repository.DomainCredentialConfigRepository;
import com.certmanagement.repository.OrganizationRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.List;

/** The key type an organization's issuance and renewal commands carry. Not cached: a change applies to the next order. */
@Service
@RequiredArgsConstructor
public class IssuanceKeyTypeResolver {

    /** Azure Front Door rejects elliptic curve certificates. */
    static final String RSA_ONLY_TARGET = "AZURE_AFD";

    private final OrganizationRepository organizationRepository;
    private final DomainCredentialConfigRepository domainCredentialConfigRepository;
    private final CredentialReferenceRepository credentialReferenceRepository;

    public IssuanceKeyType resolve(Long organizationId, Long userDomainCertId) {
        IssuanceKeyType chosen = organizationId == null ? IssuanceKeyType.DEFAULT
                : organizationRepository.findById(organizationId)
                        .map(Organization::getIssuanceKeyType)
                        .orElse(IssuanceKeyType.DEFAULT);
        if (chosen != IssuanceKeyType.RSA_3072 && deploysToRsaOnlyTarget(userDomainCertId)) {
            return IssuanceKeyType.RSA_3072;
        }
        return chosen;
    }

    private boolean deploysToRsaOnlyTarget(Long userDomainCertId) {
        if (userDomainCertId == null) {
            return false;
        }
        List<String> targets = domainCredentialConfigRepository.findByUserDomainCertId(userDomainCertId)
                .filter(c -> !Boolean.TRUE.equals(c.getIsDeleted()))
                .map(DomainCredentialConfigEntity::getDeploymentTargets)
                .orElse(List.of());
        if (targets == null || targets.isEmpty()) {
            return false;
        }
        return credentialReferenceRepository.findByCredentialXrefIn(targets).stream()
                .map(CredentialReferenceEntity::getProvider)
                .anyMatch(RSA_ONLY_TARGET::equals);
    }
}
