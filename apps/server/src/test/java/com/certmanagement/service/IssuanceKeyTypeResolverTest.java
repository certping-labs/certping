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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IssuanceKeyTypeResolverTest {

    private static final Long ORG_ID = 7L;
    private static final Long UDC_ID = 11L;

    @Mock private OrganizationRepository organizationRepository;
    @Mock private DomainCredentialConfigRepository domainCredentialConfigRepository;
    @Mock private CredentialReferenceRepository credentialReferenceRepository;
    @InjectMocks private IssuanceKeyTypeResolver resolver;

    private void orgChose(IssuanceKeyType keyType) {
        when(organizationRepository.findById(ORG_ID))
                .thenReturn(Optional.of(Organization.builder().id(ORG_ID).issuanceKeyType(keyType).build()));
    }

    private void deploysTo(String... providers) {
        List<String> xrefs = new ArrayList<>();
        List<CredentialReferenceEntity> creds = new ArrayList<>();
        for (String provider : providers) {
            xrefs.add("cred-" + provider);
            creds.add(CredentialReferenceEntity.builder().credentialXref("cred-" + provider).provider(provider).build());
        }
        when(domainCredentialConfigRepository.findByUserDomainCertId(UDC_ID)).thenReturn(Optional.of(
                DomainCredentialConfigEntity.builder().userDomainCertId(UDC_ID).deploymentTargets(xrefs).build()));
        when(credentialReferenceRepository.findByCredentialXrefIn(xrefs)).thenReturn(creds);
    }

    @Test
    void keepsTheOrganizationsChoiceWithoutAnRsaOnlyTarget() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("AWS_ALB", "AZURE_KV");
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.ECDSA_P256);
    }

    @Test
    void azureFrontDoorTargetForcesRsa() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("AWS_ALB", "AZURE_AFD");
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_3072);
    }

    @Test
    void rsaChoiceStaysRsaWithoutLookingAtTargets() {
        orgChose(IssuanceKeyType.RSA_3072);
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_3072);
    }

    @Test
    void deletedConfigIsIgnored() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        when(domainCredentialConfigRepository.findByUserDomainCertId(UDC_ID)).thenReturn(Optional.of(
                DomainCredentialConfigEntity.builder().userDomainCertId(UDC_ID)
                        .deploymentTargets(List.of("cred-AZURE_AFD")).isDeleted(true).build()));
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.ECDSA_P256);
    }

    @Test
    void unknownOrganizationAndCertificateUseTheDefault() {
        assertThat(resolver.resolve(null, null)).isEqualTo(IssuanceKeyType.DEFAULT);
    }
}
