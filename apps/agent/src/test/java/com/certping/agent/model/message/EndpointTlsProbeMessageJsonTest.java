// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.model.message;

import com.certping.agent.config.ObjectMapperConfig;
import com.certping.agent.model.message.EndpointTlsProbeResult.Acceptance;
import com.certping.agent.model.message.EndpointTlsProbeResult.ChainTrust;
import com.certping.agent.model.message.EndpointTlsProbeResult.FollowUp;
import com.certping.agent.model.message.EndpointTlsProbeResult.KeyAlgorithm;
import com.certping.agent.model.message.EndpointTlsProbeResult.Outcome;
import com.certping.agent.model.message.EndpointTlsProbeResult.PresentedCertificate;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The wire shapes of the shared ENDPOINT_TLS_PROBE contract. */
class EndpointTlsProbeMessageJsonTest {

    private final JsonMapper mapper = new ObjectMapperConfig().objectMapper();

    @Test
    void theJobIsRead() {
        EndpointTlsProbeMessage job = mapper.readValue("""
                {
                  "organizationId": "42",
                  "orgType": "B2B",
                  "requestId": "etp_3f2c",
                  "correlationId": "corr-1",
                  "requestedAt": "2026-12-10T10:00:00Z",
                  "probes": [ { "endpointXref": "ept_9a1b", "host": "example.com", "port": 8443 } ]
                }
                """, EndpointTlsProbeMessage.class);

        assertThat(job.getOrganizationId()).isEqualTo("42");
        assertThat(job.getRequestId()).isEqualTo("etp_3f2c");
        assertThat(job.getCorrelationId()).isEqualTo("corr-1");
        assertThat(job.getProbes()).singleElement().satisfies(probe -> {
            assertThat(probe.getEndpointXref()).isEqualTo("ept_9a1b");
            assertThat(probe.getHost()).isEqualTo("example.com");
            assertThat(probe.getPort()).isEqualTo(8443);
            assertThat(probe.getServerName()).isNull();
        });
        assertThat(job.isCertificateOnly()).isFalse();
        assertThat(job.getKeyAlgorithm()).isNull();
    }

    @Test
    void aCertificateOnlyJobWithAServerNameIsRead() {
        EndpointTlsProbeMessage job = mapper.readValue("""
                { "requestId": "dvp_1", "certificateOnly": true, "keyAlgorithm": "ECDSA",
                  "probes": [ { "endpointXref": "0", "host": "10.0.0.5", "port": 443, "serverName": "app.corp" } ] }
                """, EndpointTlsProbeMessage.class);

        assertThat(job.isCertificateOnly()).isTrue();
        assertThat(job.getKeyAlgorithm()).isEqualTo("ECDSA");
        assertThat(job.getProbes().getFirst().getServerName()).isEqualTo("app.corp");
    }

    @Test
    void theResponseCarriesExactlyTheContractFields() {
        EndpointTlsProbeResponse response = EndpointTlsProbeResponse.builder()
                .organizationId("42")
                .requestId("etp_3f2c")
                .results(List.of(EndpointTlsProbeResult.builder()
                        .endpointXref("ept_9a1b").host("example.com").port(443)
                        .checkedAt("2026-12-10T10:00:03Z")
                        .outcome(Outcome.HANDSHAKE_COMPLETED)
                        .tlsVersion("TLS 1.3").cipherSuite("TLS_AES_256_GCM_SHA384")
                        .pqKeyExchange(Acceptance.ACCEPTED).otherPqGroups(Acceptance.ACCEPTED).otherPqGroup("SecP256r1MLKEM768")
                        .tls12(new FollowUp(Acceptance.REFUSED, null))
                        .legacyTls(new FollowUp(Acceptance.REFUSED, null))
                        .chainTrust(ChainTrust.TRUSTED).chainTruncated(false)
                        .certificates(List.of(PresentedCertificate.builder()
                                .subject("CN=example.com").issuer("CN=E7,O=Let's Encrypt,C=US").serialHex("4ab")
                                .notBefore("2026-11-01T00:00:00Z").notAfter("2027-01-30T00:00:00Z")
                                .keyAlgorithm(KeyAlgorithm.ECDSA).keyBits(384).curve("P-384")
                                .signatureAlgorithm("SHA384withECDSA").sha256Fingerprint("ab12").selfSigned(false)
                                .build()))
                        .build()))
                .build();

        JsonNode json = mapper.readTree(mapper.writeValueAsString(response));

        assertThat(names(json)).containsExactlyInAnyOrder("organizationId", "requestId", "results");
        JsonNode result = json.get("results").get(0);
        assertThat(names(result)).containsExactlyInAnyOrder("endpointXref", "host", "port", "checkedAt", "outcome",
                "tlsVersion", "cipherSuite", "pqKeyExchange", "otherPqGroups", "otherPqGroup", "tls12", "legacyTls",
                "chainTrust", "chainTruncated", "certificates", "errorCode", "errorMessage");
        assertThat(result.get("port").asInt()).isEqualTo(443);
        assertThat(result.get("outcome").asString()).isEqualTo("HANDSHAKE_COMPLETED");
        assertThat(result.get("pqKeyExchange").asString()).isEqualTo("ACCEPTED");
        assertThat(result.get("otherPqGroup").asString()).isEqualTo("SecP256r1MLKEM768");
        assertThat(result.get("chainTruncated").isBoolean()).isTrue();
        assertThat(result.get("errorCode").isNull()).isTrue();
        assertThat(names(result.get("tls12"))).containsExactlyInAnyOrder("acceptance", "cipherSuite");
        assertThat(result.get("tls12").get("acceptance").asString()).isEqualTo("REFUSED");
        assertThat(result.get("tls12").get("cipherSuite").isNull()).isTrue();
        JsonNode certificate = result.get("certificates").get(0);
        assertThat(names(certificate)).containsExactlyInAnyOrder("subject", "issuer", "serialHex", "notBefore", "notAfter",
                "keyAlgorithm", "keyBits", "curve", "signatureAlgorithm", "sha256Fingerprint", "selfSigned");
        assertThat(certificate.get("keyAlgorithm").asString()).isEqualTo("ECDSA");
        assertThat(certificate.get("keyBits").asInt()).isEqualTo(384);
        assertThat(certificate.get("selfSigned").isBoolean()).isTrue();
    }

    @Test
    void aFailedProbeSendsNullsBelowTheOutcome() {
        JsonNode result = mapper.readTree(mapper.writeValueAsString(EndpointTlsProbeResult.builder()
                .endpointXref("ept_1").host("intranet.corp").port(8443).checkedAt("2026-12-10T10:00:03Z")
                .outcome(Outcome.UNREACHABLE).errorCode("CONNECT_TIMEOUT").errorMessage("Connect timed out")
                .build()));

        assertThat(result.get("outcome").asString()).isEqualTo("UNREACHABLE");
        for (String field : List.of("tlsVersion", "cipherSuite", "pqKeyExchange", "otherPqGroups", "otherPqGroup", "tls12",
                "legacyTls", "chainTrust", "chainTruncated", "certificates")) {
            assertThat(result.get(field).isNull()).as(field).isTrue();
        }
    }

    private static List<String> names(JsonNode node) {
        return new ArrayList<>(node.propertyNames());
    }
}
