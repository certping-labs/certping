// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import com.certping.agent.model.message.EndpointTlsProbeResult;
import com.certping.agent.model.message.EndpointTlsProbeResult.Acceptance;
import com.certping.agent.model.message.EndpointTlsProbeResult.ChainTrust;
import com.certping.agent.model.message.EndpointTlsProbeResult.Outcome;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import java.time.Clock;

import static org.assertj.core.api.Assertions.assertThat;

/** Probes real public hosts; run with CERTPING_LIVE_TLS_TEST=1 on a runtime that offers X25519MLKEM768. */
@EnabledIfEnvironmentVariable(named = "CERTPING_LIVE_TLS_TEST", matches = "1")
class EndpointTlsProberLiveTest {

    private final EndpointTlsProber prober = new EndpointTlsProber(Clock.systemUTC());

    @Test
    void theRuntimeOffersTheHybridGroup() {
        assertThat(NamedGroupSupport.offers(EndpointTlsProber.HYBRID))
                .as("JSSE offers X25519MLKEM768; without it every host is NOT_TESTED")
                .isTrue();
    }

    @Test
    void cloudflareAcceptsTheHybrid() {
        EndpointTlsProbeResult result = prober.probe("ept_live", "cloudflare.com", 443);

        assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
        assertThat(result.getTlsVersion()).isEqualTo("TLS 1.3");
        assertThat(result.getPqKeyExchange()).isEqualTo(Acceptance.ACCEPTED);
        assertThat(result.getChainTrust()).isEqualTo(ChainTrust.TRUSTED);
    }

    @Test
    void githubRefusesTheHybrid() {
        EndpointTlsProbeResult result = prober.probe("ept_live", "github.com", 443);

        assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
        assertThat(result.getPqKeyExchange()).isEqualTo(Acceptance.REFUSED);
        assertThat(result.getChainTrust()).isEqualTo(ChainTrust.TRUSTED);
    }
}
