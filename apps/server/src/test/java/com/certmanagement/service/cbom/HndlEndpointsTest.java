// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.repository.EndpointTlsCheckRepository;
import com.certmanagement.repository.EndpointTlsCheckRepository.HndlEvidence;
import com.certmanagement.repository.EndpointTlsCheckRepository.ServedEndpoint;
import com.certmanagement.dto.pqc.PqcReadinessReport.HndlRisk;
import com.certmanagement.service.cbom.pqc.HndlAssessor;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Endpoint;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class HndlEndpointsTest {

    @Test
    void aTls13EndpointIsHybridOnlyWhenTheStoredResultSaysSo() {
        assertThat(HndlEndpoints.endpoint(evidence("TLS 1.3", true, null)))
                .isEqualTo(new Endpoint("a.example.com", true, true, false));
        assertThat(HndlEndpoints.endpoint(evidence("TLS 1.3", false, null)))
                .isEqualTo(new Endpoint("a.example.com", true, false, false));
        assertThat(HndlEndpoints.endpoint(evidence("TLS 1.3", null, null)))
                .isEqualTo(new Endpoint("a.example.com", true, null, false));
    }

    @Test
    void anEndpointWithoutTls13IsClassical() {
        assertThat(HndlEndpoints.endpoint(evidence("TLS 1.2", null, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")))
                .isEqualTo(new Endpoint("a.example.com", false, false, false));
    }

    @Test
    void aTls12RsaSuiteIsKeyTransport() {
        assertThat(HndlEndpoints.endpoint(evidence("TLS 1.3", true, "TLS_RSA_WITH_AES_128_GCM_SHA256"))
                .rsaKeyTransport()).isTrue();
    }

    @Test
    void anOrganizationWithoutCompletedChecksHasNoEndpoints() {
        EndpointTlsCheckRepository checks = mock(EndpointTlsCheckRepository.class);
        when(checks.findHndlEvidence(1L)).thenReturn(List.of());

        assertThat(new HndlEndpoints(checks).forOrganization(1L)).isSameAs(HndlAssessor.NONE);
    }

    @Test
    void aDiscoveredEndpointIsEvidenceForItsHostAndForTheCertificateItServes() {
        EndpointTlsCheckRepository checks = mock(EndpointTlsCheckRepository.class);
        List<ServedEndpoint> served = List.of(served("10.0.0.5", "TLS 1.3", "TLS_AES_128_GCM_SHA256", true, "ab", false),
                served("old.example.com", "TLS 1.2", "TLS_RSA_WITH_AES_128_GCM_SHA256", false, "cd", false));
        when(checks.findServedEndpoints(1L)).thenReturn(served);

        HndlAssessor endpoints = new HndlEndpoints(checks).forOrganization(1L);

        assertThat(endpoints.assess(List.of("appliance"), "ab", false, null).risk()).isEqualTo(HndlRisk.LOW);
        assertThat(endpoints.assess(List.of("appliance"), "ee", false, null)).isEqualTo(HndlAssessor.NOT_CHECKED);
        assertThat(endpoints.assess(List.of("old.example.com"), null, true, null).reason())
                .isEqualTo(HndlAssessor.Reason.RSA_KEY_TRANSPORT);
    }

    /** An endpoint check asks the server more than discovery does, so where both looked the check decides. */
    @Test
    void aCheckedEndpointIsNotJudgedByDiscovery() {
        EndpointTlsCheckRepository checks = mock(EndpointTlsCheckRepository.class);
        List<HndlEvidence> checked = List.of(evidence("TLS 1.3", true, null));
        List<ServedEndpoint> served = List.of(
                served("a.example.com", "TLS 1.3", "TLS_AES_128_GCM_SHA256", false, "ab", true));
        when(checks.findHndlEvidence(1L)).thenReturn(checked);
        when(checks.findServedEndpoints(1L)).thenReturn(served);

        assertThat(new HndlEndpoints(checks).forOrganization(1L).assess(List.of("a.example.com"), "ab", false, null).risk())
                .isEqualTo(HndlRisk.LOW);
    }

    private static ServedEndpoint served(String host, String tlsVersion, String suite, Boolean hybrid, String fingerprint,
                                         boolean checked) {
        ServedEndpoint endpoint = mock(ServedEndpoint.class);
        when(endpoint.getHost()).thenReturn(host);
        when(endpoint.getTlsVersion()).thenReturn(tlsVersion);
        when(endpoint.getCipherSuite()).thenReturn(suite);
        when(endpoint.getPostQuantumKeyExchange()).thenReturn(hybrid);
        when(endpoint.getFingerprintSha256()).thenReturn(fingerprint);
        when(endpoint.getChecked()).thenReturn(checked);
        return endpoint;
    }

    private static HndlEvidence evidence(String tlsVersion, Boolean hybrid, String tls12Suite) {
        return new HndlEvidence() {
            @Override public String getHost() { return "a.example.com"; }
            @Override public String getTlsVersion() { return tlsVersion; }
            @Override public Boolean getPostQuantumKeyExchange() { return hybrid; }
            @Override public String getTls12CipherSuite() { return tls12Suite; }
        };
    }
}
