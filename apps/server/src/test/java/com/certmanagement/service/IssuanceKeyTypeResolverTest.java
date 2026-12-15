// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service;

import com.certmanagement.entity.CertDeploymentConfigEntity;
import com.certmanagement.entity.CredentialReferenceEntity;
import com.certmanagement.entity.DomainCredentialConfigEntity;
import com.certmanagement.entity.Organization;
import com.certmanagement.enums.IssuanceKeyType;
import com.certmanagement.exception.KeyTypeConflictException;
import com.certmanagement.repository.CertDeploymentConfigRepository;
import com.certmanagement.repository.CertificateRepository;
import com.certmanagement.repository.CertificateRepository.CertificateKeyRow;
import com.certmanagement.repository.CredentialReferenceRepository;
import com.certmanagement.repository.DomainCredentialConfigRepository;
import com.certmanagement.repository.OrganizationRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IssuanceKeyTypeResolverTest {

    private static final Long ORG_ID = 7L;
    private static final Long UDC_ID = 11L;

    @Mock private OrganizationRepository organizationRepository;
    @Mock private DomainCredentialConfigRepository domainCredentialConfigRepository;
    @Mock private CredentialReferenceRepository credentialReferenceRepository;
    @Mock private CertificateRepository certificateRepository;
    @Mock private CertDeploymentConfigRepository certDeploymentConfigRepository;
    private IssuanceKeyTypeResolver resolver;

    @BeforeEach
    void setUp() {
        resolver = new IssuanceKeyTypeResolver(organizationRepository, domainCredentialConfigRepository,
                credentialReferenceRepository, certificateRepository, certDeploymentConfigRepository,
                JsonMapper.builderWithJackson2Defaults().build());
    }

    private void orgChose(IssuanceKeyType keyType) {
        when(organizationRepository.findById(ORG_ID))
                .thenReturn(Optional.of(Organization.builder().id(ORG_ID).issuanceKeyType(keyType).build()));
    }

    private void deploysTo(String... providers) {
        List<CredentialReferenceEntity> creds = new ArrayList<>();
        for (String provider : providers) {
            creds.add(target(provider, null));
        }
        deploysTo(creds.toArray(CredentialReferenceEntity[]::new));
    }

    private static CredentialReferenceEntity target(String provider, String configJson) {
        return CredentialReferenceEntity.builder().credentialXref("cred-" + provider).provider(provider)
                .organizationId(ORG_ID).configJson(configJson).build();
    }

    private static CredentialReferenceEntity globalGcp(String provider) {
        return target(provider, "{\"projectId\":\"p\",\"location\":\"global\",\"targetProxy\":\"px\"}");
    }

    private void deploysTo(CredentialReferenceEntity... creds) {
        List<String> xrefs = new ArrayList<>();
        for (CredentialReferenceEntity cred : creds) {
            xrefs.add(cred.getCredentialXref());
        }
        List<CredentialReferenceEntity> found = List.of(creds);
        when(domainCredentialConfigRepository.findByUserDomainCertId(UDC_ID)).thenReturn(Optional.of(
                DomainCredentialConfigEntity.builder().userDomainCertId(UDC_ID).deploymentTargets(xrefs).build()));
        when(credentialReferenceRepository.findByCredentialXrefIn(xrefs)).thenReturn(found);
    }

    @Test
    void keepsTheOrganizationsChoiceWithoutAnRsaOnlyTarget() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("NGINX", "AZURE_KV");
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.ECDSA_P256);
    }

    @Test
    void azureFrontDoorTargetForcesRsa() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("NGINX", "AZURE_AFD");
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_3072);
    }

    @Test
    void anotherOrganizationsCredentialIsIgnored() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        List<String> xrefs = List.of("cred-other");
        when(domainCredentialConfigRepository.findByUserDomainCertId(UDC_ID)).thenReturn(Optional.of(
                DomainCredentialConfigEntity.builder().userDomainCertId(UDC_ID).deploymentTargets(xrefs).build()));
        when(credentialReferenceRepository.findByCredentialXrefIn(xrefs)).thenReturn(List.of(
                CredentialReferenceEntity.builder().credentialXref("cred-other").provider("AZURE_AFD")
                        .organizationId(ORG_ID + 1).build()));
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.ECDSA_P256);
    }

    @Test
    void rsaChoiceStaysRsaWithAnAzureFrontDoorTarget() {
        orgChose(IssuanceKeyType.RSA_3072);
        deploysTo("NGINX", "AZURE_AFD");
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_3072);
    }

    @Test
    void rsaChoiceWithoutTargetsIsKept() {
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

    private void issuedWith(String algorithm, Integer keySize) {
        CertificateKeyRow key = new CertificateKeyRow() {
            @Override public String getPublicKeyAlgorithm() { return algorithm; }
            @Override public Integer getKeySize() { return keySize; }
        };
        when(certificateRepository.findFirstByUserDomainCertIdAndStatusInOrderByCreatedAtDescIdDesc(
                UDC_ID, IssuanceKeyTypeResolver.ISSUED)).thenReturn(Optional.of(key));
    }

    @Test
    void acmTargetKeepsTheIssuedCertificatesKey() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("AWS_ALB");
        issuedWith("RSA", 2048);
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_2048);
    }

    @Test
    void everyAcmBackedTargetKeepsTheKey() {
        for (String provider : List.of("AWS_ACM", "AWS_ALB", "AWS_NLB", "AWS_CLOUDFRONT", "AWS_API_GW_HTTP",
                "AWS_API_GW_REST")) {
            org.mockito.Mockito.reset(organizationRepository, domainCredentialConfigRepository,
                    credentialReferenceRepository, certificateRepository, certDeploymentConfigRepository);
            orgChose(IssuanceKeyType.RSA_3072);
            deploysTo(provider);
            issuedWith("EC", 256);
            assertThat(resolver.resolve(ORG_ID, UDC_ID)).as(provider).isEqualTo(IssuanceKeyType.ECDSA_P256);
        }
    }

    @Test
    void acmTargetKeepsLargerKeys() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("AWS_CLOUDFRONT");
        issuedWith("RSA", 4096);
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_4096);
    }

    @Test
    void acmTargetWithAnUnrecordedKeyKeepsRsa2048() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("AWS_ACM");
        issuedWith(null, null);
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_2048);
    }

    @Test
    void acmTargetWithAnUnrecordedSizeKeepsRsa2048() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("AWS_ACM");
        issuedWith("RSA", null);
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_2048);
    }

    @Test
    void acmTargetWithAnEcKeyOfUnrecordedSizeKeepsEcdsaP256() {
        orgChose(IssuanceKeyType.RSA_3072);
        deploysTo("AWS_ACM");
        issuedWith("EC", null);
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.ECDSA_P256);
    }

    @Test
    void acmTargetKeepsAnEcP521Key() {
        orgChose(IssuanceKeyType.RSA_3072);
        deploysTo("AWS_ALB");
        issuedWith("EC", 521);
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.ECDSA_P521);
    }

    @Test
    void acmTargetWithAKeyNoTypeGeneratesGetsTheOrganizationsChoice() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("AWS_ACM");
        issuedWith("RSA", 1024);
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.ECDSA_P256);
    }

    @Test
    void acmAndAzureFrontDoorWithAKeyNoTypeGeneratesGetsRsa() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("AWS_ACM", "AZURE_AFD");
        issuedWith("Ed25519", 256);
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_3072);
    }

    @Test
    void newCertificateOnAnAcmTargetGetsTheOrganizationsChoice() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("AWS_ACM");
        when(certificateRepository.findFirstByUserDomainCertIdAndStatusInOrderByCreatedAtDescIdDesc(
                UDC_ID, IssuanceKeyTypeResolver.ISSUED)).thenReturn(Optional.empty());
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.ECDSA_P256);
    }

    @Test
    void anEcKeyOnAcmAndAzureFrontDoorConflict() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo("AWS_ACM", "AZURE_AFD");
        issuedWith("EC", 256);
        assertThatThrownBy(() -> resolver.resolve(ORG_ID, UDC_ID))
                .isInstanceOf(KeyTypeConflictException.class)
                .hasMessageContaining("AWS_ACM (cred-AWS_ACM) keeps its current ECDSA P-256 key")
                .hasMessageContaining("AZURE_AFD (cred-AZURE_AFD) accepts RSA keys only")
                .hasMessageNotContaining("Google Cloud");
    }

    // ---- Every target must accept the key (CER-236) ----

    @Test
    void azureFrontDoorAndGlobalGcpGetRsa2048() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo(target("AZURE_AFD", null), globalGcp("GCP_ALB"));
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_2048);
    }

    @Test
    void azureFrontDoorAndGlobalGcpGetRsa2048WhenTheOrganizationChoseRsa3072() {
        orgChose(IssuanceKeyType.RSA_3072);
        deploysTo(target("AZURE_AFD", null), globalGcp("GCP_PROXY_NLB"));
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_2048);
    }

    @Test
    void everyGcpProxyTargetOnAGlobalLocationIsLimited() {
        for (String provider : List.of("GCP_ALB", "GCP_API_GW", "GCP_CLOUD_CDN", "GCP_PROXY_NLB")) {
            org.mockito.Mockito.reset(organizationRepository, domainCredentialConfigRepository,
                    credentialReferenceRepository, certificateRepository, certDeploymentConfigRepository);
            orgChose(IssuanceKeyType.RSA_3072);
            deploysTo(globalGcp(provider));
            assertThat(resolver.resolve(ORG_ID, UDC_ID)).as(provider).isEqualTo(IssuanceKeyType.RSA_2048);
        }
    }

    @Test
    void globalGcpKeepsEcdsaP256() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo(globalGcp("GCP_ALB"), target("NGINX", null));
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.ECDSA_P256);
    }

    @Test
    void aBlankGcpLocationIsGlobal() {
        orgChose(IssuanceKeyType.RSA_3072);
        deploysTo(target("GCP_ALB", "{\"projectId\":\"p\",\"location\":\" \",\"targetProxy\":\"px\"}"));
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_2048);
    }

    @Test
    void aRegionalGcpTargetAcceptsEveryKey() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo(target("AZURE_AFD", null),
                target("GCP_ALB", "{\"projectId\":\"p\",\"location\":\"europe-west1\",\"targetProxy\":\"px\"}"));
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_3072);
    }

    @Test
    void aGlobalGcpTargetDeployedThroughACertificateMapAcceptsEveryKey() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo(target("AZURE_AFD", null), globalGcp("GCP_ALB"));
        when(certDeploymentConfigRepository.findActiveByCertAndCredentialXref(ORG_ID, UDC_ID, "cred-GCP_ALB"))
                .thenReturn(Optional.of(CertDeploymentConfigEntity.builder().configJson(
                        "{\"targets\":{},\"result\":{\"certificateName\":\"c\",\"certificateMap\":"
                                + "\"projects/p/locations/global/certificateMaps/m\"}}").build()));
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_3072);
    }

    @Test
    void aGlobalGcpTargetWhoseLastDeployHadNoMapIsLimited() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo(target("AZURE_AFD", null), globalGcp("GCP_ALB"));
        when(certDeploymentConfigRepository.findActiveByCertAndCredentialXref(ORG_ID, UDC_ID, "cred-GCP_ALB"))
                .thenReturn(Optional.of(CertDeploymentConfigEntity.builder().configJson(
                        "{\"targets\":{},\"result\":{\"certificateName\":\"c\"}}").build()));
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_2048);
    }

    @Test
    void anAcmKeyEveryOtherTargetAcceptsIsKept() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo(target("AWS_ALB", null), target("AZURE_AFD", null), globalGcp("GCP_ALB"));
        issuedWith("RSA", 2048);
        assertThat(resolver.resolve(ORG_ID, UDC_ID)).isEqualTo(IssuanceKeyType.RSA_2048);
    }

    @Test
    void anAcmKeyAGlobalGcpTargetRefusesConflicts() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        deploysTo(target("AWS_CLOUDFRONT", null), globalGcp("GCP_ALB"));
        issuedWith("RSA", 4096);
        assertThatThrownBy(() -> resolver.resolve(ORG_ID, UDC_ID))
                .isInstanceOf(KeyTypeConflictException.class)
                .hasMessageContaining("AWS_CLOUDFRONT (cred-AWS_CLOUDFRONT) keeps its current RSA 4096 key")
                .hasMessageContaining("GCP_ALB (cred-GCP_ALB) is global without a certificate map")
                .hasMessageContaining("regional load balancer");
    }

    @Test
    void theTargetsACallerPassesAreUsedInsteadOfTheStoredOnes() {
        orgChose(IssuanceKeyType.ECDSA_P256);
        List<String> targets = List.of("cred-AZURE_AFD", "cred-GCP_ALB");
        when(credentialReferenceRepository.findByCredentialXrefIn(targets))
                .thenReturn(List.of(target("AZURE_AFD", null), globalGcp("GCP_ALB")));
        assertThat(resolver.resolve(ORG_ID, UDC_ID, targets)).isEqualTo(IssuanceKeyType.RSA_2048);
        org.mockito.Mockito.verifyNoInteractions(domainCredentialConfigRepository);
    }

    @Test
    void preferenceIsTheChoiceThenItsFamilyThenTheOtherFamily() {
        assertThat(IssuanceKeyTypeResolver.preference(IssuanceKeyType.ECDSA_P256)).containsExactly(
                IssuanceKeyType.ECDSA_P256, IssuanceKeyType.ECDSA_P384, IssuanceKeyType.ECDSA_P521,
                IssuanceKeyType.RSA_3072, IssuanceKeyType.RSA_4096, IssuanceKeyType.RSA_2048);
        assertThat(IssuanceKeyTypeResolver.preference(IssuanceKeyType.RSA_3072)).containsExactly(
                IssuanceKeyType.RSA_3072, IssuanceKeyType.RSA_4096, IssuanceKeyType.RSA_2048,
                IssuanceKeyType.ECDSA_P256, IssuanceKeyType.ECDSA_P384, IssuanceKeyType.ECDSA_P521);
    }

    @Test
    void keyTypeOfAStoredKey() {
        assertThat(IssuanceKeyType.of("RSA", 3072)).isEqualTo(IssuanceKeyType.RSA_3072);
        assertThat(IssuanceKeyType.of(" rsa ", 4096)).isEqualTo(IssuanceKeyType.RSA_4096);
        assertThat(IssuanceKeyType.of("EC", 384)).isEqualTo(IssuanceKeyType.ECDSA_P384);
        assertThat(IssuanceKeyType.of("ECDSA", 256)).isEqualTo(IssuanceKeyType.ECDSA_P256);
        assertThat(IssuanceKeyType.of("EC", 521)).isEqualTo(IssuanceKeyType.ECDSA_P521);
        assertThat(IssuanceKeyType.of("EC", 224)).isNull();
        assertThat(IssuanceKeyType.of("RSA", 1024)).isNull();
        assertThat(IssuanceKeyType.of("Ed25519", 256)).isNull();
        assertThat(IssuanceKeyType.of(null, 2048)).isNull();
    }

    @Test
    void unknownOrganizationAndCertificateUseTheDefault() {
        assertThat(resolver.resolve(null, null)).isEqualTo(IssuanceKeyType.DEFAULT);
    }
}
