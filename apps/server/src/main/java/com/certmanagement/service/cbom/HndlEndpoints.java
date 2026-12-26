// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.repository.EndpointTlsCheckRepository;
import com.certmanagement.repository.EndpointTlsCheckRepository.HndlEvidence;
import com.certmanagement.repository.EndpointTlsCheckRepository.ServedEndpoint;
import com.certmanagement.service.cbom.pqc.HndlAssessor;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Endpoint;
import com.certmanagement.service.pqc.PqcScore;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.stream.Stream;

/**
 * The organization's endpoint TLS results as HNDL evidence: the newest completed check of each target, and what
 * TLS endpoint discovery read from the endpoints no check completed on. A check asks for a hybrid group alone, so
 * it decides where both looked.
 */
@Component
@RequiredArgsConstructor
public class HndlEndpoints {

    private final EndpointTlsCheckRepository checks;

    public HndlAssessor forOrganization(Long organizationId) {
        List<Endpoint> endpoints = Stream.concat(
                checks.findHndlEvidence(organizationId).stream().map(HndlEndpoints::endpoint),
                checks.findServedEndpoints(organizationId).stream()
                        .filter(served -> !Boolean.TRUE.equals(served.getChecked()))
                        .map(HndlEndpoints::endpoint)).toList();
        return endpoints.isEmpty() ? HndlAssessor.NONE : new HndlAssessor(endpoints);
    }

    static Endpoint endpoint(ServedEndpoint served) {
        boolean tls13 = PqcScore.TLS_13.equals(served.getTlsVersion());
        String suite = served.getCipherSuite();
        return new Endpoint(served.getHost(), tls13, tls13 ? served.getPostQuantumKeyExchange() : Boolean.FALSE,
                suite != null && suite.startsWith("TLS_RSA_"), served.getFingerprintSha256());
    }

    static Endpoint endpoint(HndlEvidence check) {
        boolean tls13 = PqcScore.TLS_13.equals(check.getTlsVersion());
        String suite = check.getTls12CipherSuite();
        return new Endpoint(check.getHost(), tls13, tls13 ? check.getPostQuantumKeyExchange() : Boolean.FALSE,
                suite != null && suite.startsWith("TLS_RSA_"));
    }
}
