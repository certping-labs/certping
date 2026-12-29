// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.dto.credconfig;

import tools.jackson.databind.JsonNode;
import lombok.Data;

@Data
public class KubernetesDeploymentConfigRequest {
    private Boolean useDefault;
    private JsonNode nsSecretMap;
    /** Lets the agent replace a Secret of the same name that CertPing does not manage. Off unless true. */
    private Boolean allowTakeover;
}
