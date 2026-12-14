// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.messaging.model;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

/** Agents of message version 2 send key metadata; older agents send neither it nor a version. */
class KeyMetadataMessageJsonTest {

    private final ObjectMapper mapper = JsonMapper.builderWithJackson2Defaults().build();

    @Test
    void aVersion2DiscoveryResponseIsRead() {
        CertDiscoveryResponse response = mapper.readValue("""
                {"messageVersion": 2, "requestId": "req-1", "status": "SUCCESS",
                 "discoveredCerts": [{"resourceId": "k8s/prod/shop/tls", "keyAlgorithm": "ML-DSA-65",
                   "publicKeyAlgorithmOid": "2.16.840.1.101.3.4.3.18", "publicKeyParameterSet": "ML-DSA-65",
                   "curveName": null, "keySize": null, "signatureHash": null}]}
                """, CertDiscoveryResponse.class);

        assertThat(response.getMessageVersion()).isEqualTo(CertDiscoveryResponse.KEY_METADATA_VERSION);
        assertThat(response.getDiscoveredCerts()).singleElement().satisfies(entry -> {
            assertThat(entry.getPublicKeyAlgorithmOid()).isEqualTo("2.16.840.1.101.3.4.3.18");
            assertThat(entry.getPublicKeyParameterSet()).isEqualTo("ML-DSA-65");
        });
    }

    @Test
    void anOlderAgentsDiscoveryResponseIsReadWithoutAVersion() {
        CertDiscoveryResponse response = mapper.readValue("""
                {"requestId": "req-1", "status": "SUCCESS",
                 "discoveredCerts": [{"resourceId": "arn:aws:acm:x", "keyAlgorithm": "RSA_2048"}]}
                """, CertDiscoveryResponse.class);

        assertThat(response.getMessageVersion()).isNull();
        assertThat(response.getDiscoveredCerts()).singleElement().satisfies(entry -> {
            assertThat(entry.getKeyAlgorithm()).isEqualTo("RSA_2048");
            assertThat(entry.getPublicKeyAlgorithmOid()).isNull();
        });
    }

    @Test
    void aVersion2IssuanceResponseIsRead() {
        CertIssuanceResponse response = mapper.readValue("""
                {"messageVersion": 2, "requestId": "req-1", "publicKeyAlgorithmOid": "1.2.840.10045.2.1",
                 "publicKeyParameterSet": "P-256", "curveName": "secp256r1", "signatureHash": "SHA-256"}
                """, CertIssuanceResponse.class);

        assertThat(response.getMessageVersion()).isEqualTo(2);
        assertThat(response.getCurveName()).isEqualTo("secp256r1");
        assertThat(response.getSignatureHash()).isEqualTo("SHA-256");
    }
}
