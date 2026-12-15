// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.repository.EndpointTlsCheckRepository;
import com.certmanagement.repository.EndpointTlsCheckRepository.HndlEvidence;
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

    private static HndlEvidence evidence(String tlsVersion, Boolean hybrid, String tls12Suite) {
        return new HndlEvidence() {
            @Override public String getHost() { return "a.example.com"; }
            @Override public String getTlsVersion() { return tlsVersion; }
            @Override public Boolean getPostQuantumKeyExchange() { return hybrid; }
            @Override public String getTls12CipherSuite() { return tls12Suite; }
        };
    }
}
