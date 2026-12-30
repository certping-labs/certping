// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.deployment;

import com.certmanagement.entity.CredentialReferenceEntity;
import com.certmanagement.exception.BadRequestException;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Issuance, conversion and manual deployment all resolve a Kubernetes target here. */
class KubernetesDeploymentConfigResolverTest {

    private final CertDeploymentConfigService configs = mock(CertDeploymentConfigService.class);
    private final KubernetesDeploymentConfigResolver resolver = new KubernetesDeploymentConfigResolver(configs);
    private final CredentialReferenceEntity cluster = new CredentialReferenceEntity();

    @Test
    void takeoverWithTheSavedDefaultIsRefusedInsteadOfIgnored() {
        cluster.setProvider("KUBERNETES_SECRETS");

        assertThatThrownBy(() -> resolver.resolveOrUpsert(1L, 2L, cluster, true, null, "x", true))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("allowTakeover cannot be used with useDefault");
        verifyNoInteractions(configs);
    }

    @Test
    void theSavedDefaultStillWorksWithTakeoverOff() {
        cluster.setProvider("KUBERNETES_SECRETS");
        when(configs.requireReconciledConfigJson(1L, 2L, cluster)).thenReturn("{}");

        assertThat(resolver.resolveOrUpsert(1L, 2L, cluster, true, null, "x", false)).isEqualTo("{}");
    }

    @Test
    void aManualDeploymentWithTheSavedSecretsSendsNoNewOnes() {
        cluster.setProvider("KUBERNETES_SECRETS");
        when(configs.requireReconciledConfigJson(1L, 2L, cluster)).thenReturn("{}");

        assertThat(resolver.resolveForManualDeploy(1L, 2L, cluster, true, null, "x", false)).isNull();
        verify(configs).requireReconciledConfigJson(1L, 2L, cluster);
    }

    @Test
    void aManualDeploymentWithNewSecretsChecksThemAndSavesNothing() {
        cluster.setProvider("KUBERNETES_SECRETS");
        when(configs.buildKubernetesConfig(cluster, null, true)).thenReturn("{\"nsMaps\":[]}");

        assertThat(resolver.resolveForManualDeploy(1L, 2L, cluster, null, null, "x", true)).isEqualTo("{\"nsMaps\":[]}");
        verify(configs, never()).validateAndUpsertKubernetesConfig(any(), any(), any(), any(), anyBoolean());
    }

    @Test
    void aManualDeploymentIsRefusedWithoutAKubernetesCredentialOrADomain() {
        cluster.setProvider("AZURE_KV");
        assertThatThrownBy(() -> resolver.resolveForManualDeploy(1L, 2L, cluster, null, null, "x", null))
                .isInstanceOf(BadRequestException.class);
        cluster.setProvider("KUBERNETES_SECRETS");
        assertThatThrownBy(() -> resolver.resolveForManualDeploy(1L, null, cluster, null, null, "x", null))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> resolver.resolveForManualDeploy(1L, 2L, cluster, true, null, "x", true))
                .hasMessageContaining("allowTakeover cannot be used with useDefault");
        verifyNoInteractions(configs);
    }
}
