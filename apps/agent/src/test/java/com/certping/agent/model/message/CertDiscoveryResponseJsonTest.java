// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.model.message;

import com.certping.agent.config.ObjectMapperConfig;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The key metadata fields of message version 2, as the server reads them. */
class CertDiscoveryResponseJsonTest {

    private final JsonMapper mapper = new ObjectMapperConfig().objectMapper();

    @Test
    void aDiscoveryResponseSaysVersion2AndCarriesTheKeyMetadata() {
        CertDiscoveryResponse response = CertDiscoveryResponse.builder()
                .messageVersion(CertDiscoveryResponse.KEY_METADATA_VERSION)
                .requestId("req-1")
                .status("SUCCESS")
                .discoveredCerts(List.of(DiscoveredCertEntry.builder()
                        .resourceId("k8s/prod/shop/tls")
                        .keyAlgorithm("ML-DSA-65")
                        .publicKeyAlgorithmOid("2.16.840.1.101.3.4.3.18")
                        .publicKeyParameterSet("ML-DSA-65")
                        .curveName(null)
                        .keySize(null)
                        .signatureHash(null)
                        .build()))
                .build();

        JsonNode json = mapper.valueToTree(response);

        assertThat(json.get("messageVersion").asInt()).isEqualTo(2);
        JsonNode entry = json.get("discoveredCerts").get(0);
        assertThat(entry.get("publicKeyAlgorithmOid").asString()).isEqualTo("2.16.840.1.101.3.4.3.18");
        assertThat(entry.get("publicKeyParameterSet").asString()).isEqualTo("ML-DSA-65");
        assertThat(entry.get("keyAlgorithm").asString()).isEqualTo("ML-DSA-65");
    }

    @Test
    void anIssuanceResponseSaysVersion2() {
        CertIssuanceResponse response = CertIssuanceResponse.builder()
                .messageVersion(CertIssuanceResponse.KEY_METADATA_VERSION)
                .publicKeyAlgorithmOid("1.2.840.10045.2.1")
                .publicKeyParameterSet("P-256")
                .curveName("secp256r1")
                .signatureHash("SHA-256")
                .build();

        JsonNode json = mapper.valueToTree(response);

        assertThat(json.get("messageVersion").asInt()).isEqualTo(2);
        assertThat(json.get("curveName").asString()).isEqualTo("secp256r1");
        assertThat(json.get("signatureHash").asString()).isEqualTo("SHA-256");
    }
}
