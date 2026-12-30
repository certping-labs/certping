// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.deployment;

import com.certmanagement.entity.CredentialReferenceEntity;
import com.certmanagement.exception.BadRequestException;
import tools.jackson.databind.JsonNode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

@Slf4j
@Service
@RequiredArgsConstructor
public class KubernetesDeploymentConfigResolver {

    private final CertDeploymentConfigService certDeploymentConfigService;

    public String resolveOrUpsert(
            Long organizationId,
            Long userDomainCertId,
            CredentialReferenceEntity deployCred,
            Boolean useDefault,
            JsonNode nsSecretMap,
            String contextId,
            Boolean allowTakeover) {
        if (!"KUBERNETES_SECRETS".equals(deployCred.getProvider())) {
            throw new BadRequestException("config is supported only for provider KUBERNETES_SECRETS");
        }
        if (userDomainCertId == null) {
            throw new BadRequestException("Certificate has no userDomainCertId; cannot store kubernetes deployment config");
        }
        requireExplicitConfigForTakeover(useDefault, allowTakeover);
        if (Boolean.TRUE.equals(useDefault)) {
            if (nsSecretMap != null) {
                log.info("Ignoring kubernetes config.nsSecretMap because useDefault=true for target={}", contextId);
            }
            return certDeploymentConfigService.requireReconciledConfigJson(organizationId, userDomainCertId, deployCred);
        }
        return certDeploymentConfigService.validateAndUpsertKubernetesConfig(
                organizationId,
                userDomainCertId,
                deployCred,
                nsSecretMap,
                Boolean.TRUE.equals(allowTakeover));
    }

    /**
     * The Secrets a manual deployment names, checked but not saved: they become the ones renewals use only once the
     * agent reports the deployment done, so a deployment it refuses leaves the working Secrets in place. Null when
     * the deployment uses the saved Secrets ({@code useDefault}), which must exist.
     */
    public String resolveForManualDeploy(
            Long organizationId,
            Long userDomainCertId,
            CredentialReferenceEntity deployCred,
            Boolean useDefault,
            JsonNode nsSecretMap,
            String contextId,
            Boolean allowTakeover) {
        if (!"KUBERNETES_SECRETS".equals(deployCred.getProvider())) {
            throw new BadRequestException("config is supported only for provider KUBERNETES_SECRETS");
        }
        if (userDomainCertId == null) {
            throw new BadRequestException("Certificate has no userDomainCertId; cannot store kubernetes deployment config");
        }
        requireExplicitConfigForTakeover(useDefault, allowTakeover);
        if (Boolean.TRUE.equals(useDefault)) {
            if (nsSecretMap != null) {
                log.info("Ignoring kubernetes config.nsSecretMap because useDefault=true for target={}", contextId);
            }
            certDeploymentConfigService.requireReconciledConfigJson(organizationId, userDomainCertId, deployCred);
            return null;
        }
        return certDeploymentConfigService.buildKubernetesConfig(
                deployCred, nsSecretMap, Boolean.TRUE.equals(allowTakeover));
    }

    /** The saved default is used as it is, so a takeover sent with it would be dropped without a word. */
    public static void requireExplicitConfigForTakeover(Boolean useDefault, Boolean allowTakeover) {
        if (Boolean.TRUE.equals(useDefault) && Boolean.TRUE.equals(allowTakeover)) {
            throw new BadRequestException("allowTakeover cannot be used with useDefault. "
                    + "Send the namespaces and Secret names with allowTakeover instead");
        }
    }
}
