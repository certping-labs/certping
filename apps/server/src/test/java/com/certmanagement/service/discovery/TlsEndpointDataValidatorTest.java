// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.discovery;

import com.certmanagement.messaging.model.TlsEndpointData;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TlsEndpointDataValidatorTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    static final String VALID = """
            {"host":"a.example.test","port":443,"protocol":"TLS","tlsVersion":"TLS 1.3",
             "cipherSuite":"TLS_AES_256_GCM_SHA384","keyExchangeGroup":"X25519MLKEM768","postQuantumKeyExchange":true,
             "chainTrust":"UNKNOWN_ISSUER","chain":[{"subject":"CN=a","issuer":"CN=a","serialHex":"ab",
             "sha256Fingerprint":"%s","selfSigned":true}]}
            """.formatted("ab".repeat(32));

    @Test
    void readsWhatTheAgentSends() {
        TlsEndpointData data = TlsEndpointDataValidator.validateAndConvert(JSON.readTree(VALID));

        assertThat(data.host()).isEqualTo("a.example.test");
        assertThat(data.port()).isEqualTo(443);
        assertThat(data.keyExchangeGroup()).isEqualTo("X25519MLKEM768");
        assertThat(data.chain()).singleElement().extracting(TlsEndpointData.Certificate::sha256Fingerprint)
                .isEqualTo("ab".repeat(32));
    }

    @ParameterizedTest
    @CsvSource({"host,", "host,'a b'", "port,0", "port,70000", "protocol,FTP", "tlsVersion,SSL", "tlsVersion,",
            "keyExchangeGroup,'x y'", "chainTrust,MAYBE", "postQuantumKeyExchange,maybe"})
    void aValueTheAgentWouldNotSendIsRefused(String field, String value) {
        ObjectNode data = (ObjectNode) JSON.readTree(VALID);
        if (value != null && value.matches("\\d+")) {
            data.put(field, Integer.parseInt(value));
        } else {
            data.put(field, value);
        }

        assertThatThrownBy(() -> TlsEndpointDataValidator.validateAndConvert(data)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theChainIsRequiredAndBounded() {
        ObjectNode none = (ObjectNode) JSON.readTree(VALID);
        none.putArray("chain");
        ObjectNode many = (ObjectNode) JSON.readTree(VALID);
        JsonNode one = many.get("chain").get(0);
        for (int i = 0; i < 8; i++) {
            many.withArray("chain").add(one);
        }
        ObjectNode longName = (ObjectNode) JSON.readTree(VALID);
        ((ObjectNode) longName.get("chain").get(0)).put("subject", "x".repeat(300));
        ObjectNode control = (ObjectNode) JSON.readTree(VALID);
        ((ObjectNode) control.get("chain").get(0)).put("issuer", "a\u0000b");
        ObjectNode fingerprint = (ObjectNode) JSON.readTree(VALID);
        ((ObjectNode) fingerprint.get("chain").get(0)).put("sha256Fingerprint", "zz");

        for (JsonNode bad : new JsonNode[] {null, JSON.readTree("[]"), none, many, longName, control, fingerprint}) {
            assertThatThrownBy(() -> TlsEndpointDataValidator.validateAndConvert(bad)).isInstanceOf(IllegalArgumentException.class);
        }
    }
}
