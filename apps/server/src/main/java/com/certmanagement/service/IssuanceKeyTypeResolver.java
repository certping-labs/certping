// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service;

import com.certmanagement.entity.Organization;
import com.certmanagement.enums.IssuanceKeyType;
import com.certmanagement.repository.OrganizationRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/** The key type an organization's issuance and renewal commands carry. Not cached: a change applies to the next order. */
@Service
@RequiredArgsConstructor
public class IssuanceKeyTypeResolver {

    private final OrganizationRepository organizationRepository;

    public IssuanceKeyType resolve(Long organizationId) {
        if (organizationId == null) {
            return IssuanceKeyType.DEFAULT;
        }
        return organizationRepository.findById(organizationId)
                .map(Organization::getIssuanceKeyType)
                .orElse(IssuanceKeyType.DEFAULT);
    }
}
