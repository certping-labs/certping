// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.repository.EndpointTlsCheckRepository;
import com.certmanagement.repository.EndpointTlsCheckRepository.HndlEvidence;
import com.certmanagement.service.cbom.pqc.HndlAssessor;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Endpoint;
import com.certmanagement.service.pqc.PqcScore;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.List;

/** The organization's endpoint TLS results as HNDL evidence: the newest completed check of each target. */
@Component
@RequiredArgsConstructor
public class HndlEndpoints {

    private final EndpointTlsCheckRepository checks;

    public HndlAssessor forOrganization(Long organizationId) {
        List<Endpoint> endpoints = checks.findHndlEvidence(organizationId).stream().map(HndlEndpoints::endpoint)
                .toList();
        return endpoints.isEmpty() ? HndlAssessor.NONE : new HndlAssessor(endpoints);
    }

    static Endpoint endpoint(HndlEvidence check) {
        boolean tls13 = PqcScore.TLS_13.equals(check.getTlsVersion());
        String suite = check.getTls12CipherSuite();
        return new Endpoint(check.getHost(), tls13, tls13 ? check.getPostQuantumKeyExchange() : Boolean.FALSE,
                suite != null && suite.startsWith("TLS_RSA_"));
    }
}
