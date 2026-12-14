// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom.pqc;

import com.certmanagement.dto.pqc.PqcReadinessReport.HndlRisk;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Assessment;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Endpoint;
import com.certmanagement.service.cbom.pqc.HndlAssessor.Reason;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class HndlAssessorTest {

    @Test
    void anEcdsaCertificateOnAClassicalEndpointIsHigh() {
        HndlAssessor endpoints = new HndlAssessor(List.of(new Endpoint("shop.example.com", true, false, false)));

        assertThat(endpoints.assess(List.of("shop.example.com"), false, "digitalSignature"))
                .isEqualTo(new Assessment(HndlRisk.HIGH, Reason.CLASSICAL_KEY_EXCHANGE, "shop.example.com"));
    }

    @Test
    void anRsaCertificateOnAHybridEndpointIsLowWhateverItsKeyUsage() {
        HndlAssessor endpoints = new HndlAssessor(List.of(new Endpoint("api.example.com", true, true, false)));

        assertThat(endpoints.assess(List.of("api.example.com"), true, "digitalSignature, keyEncipherment"))
                .isEqualTo(new Assessment(HndlRisk.LOW, Reason.HYBRID_KEY_EXCHANGE, "api.example.com"));
    }

    @ParameterizedTest(name = "RSA key {0}, key usage {1} -> {2}")
    @CsvSource(nullValues = "-", textBlock = """
        true,  keyEncipherment,   HIGH
        true,  KEY_ENCIPHERMENT,  HIGH
        true,  -,                 HIGH
        true,  digitalSignature,  LOW
        false, keyEncipherment,   LOW
        """)
    void tls12RsaKeyTransportCountsOnlyForAnRsaKeyThatMayEncipher(boolean rsaKey, String keyUsage, HndlRisk risk) {
        HndlAssessor endpoints = new HndlAssessor(List.of(new Endpoint("api.example.com", true, true, true)));

        assertThat(endpoints.assess(List.of("api.example.com"), rsaKey, keyUsage).risk()).isEqualTo(risk);
    }

    @Test
    void aNameNoEndpointServesIsUnknownAndNotChecked() {
        HndlAssessor endpoints = new HndlAssessor(List.of(new Endpoint("api.example.com", true, false, false)));

        assertThat(endpoints.assess(List.of("intranet.example.com"), true, null))
                .isEqualTo(new Assessment(HndlRisk.UNKNOWN, Reason.NOT_CHECKED, null));
        assertThat(HndlAssessor.NONE.assess(List.of("api.example.com"), true, null).reason())
                .isEqualTo(Reason.NOT_CHECKED);
    }

    @Test
    void anEndpointWhoseHybridWasNotTestedIsUnknown() {
        HndlAssessor endpoints = new HndlAssessor(List.of(new Endpoint("api.example.com", true, null, false)));

        assertThat(endpoints.assess(List.of("api.example.com"), false, null).reason()).isEqualTo(Reason.NOT_TESTED);
    }

    @Test
    void theWorstEndpointDecidesAndLowNeedsEveryCheckedOneHybrid() {
        HndlAssessor endpoints = new HndlAssessor(List.of(new Endpoint("a.example.com", true, true, false),
                new Endpoint("b.example.com", true, null, false), new Endpoint("c.example.com", true, false, false)));

        assertThat(endpoints.assess(List.of("a.example.com", "b.example.com"), false, null).risk())
                .isEqualTo(HndlRisk.UNKNOWN);
        assertThat(endpoints.assess(List.of("a.example.com", "b.example.com", "c.example.com"), false, null))
                .isEqualTo(new Assessment(HndlRisk.HIGH, Reason.CLASSICAL_KEY_EXCHANGE, "c.example.com"));
        assertThat(endpoints.assess(List.of("a.example.com", "unchecked.example.com"), false, null).risk())
                .isEqualTo(HndlRisk.LOW);
    }

    @Test
    void aWildcardNameCoversHostsOneLabelDeep() {
        HndlAssessor endpoints = new HndlAssessor(List.of(new Endpoint("www.example.com", true, false, false),
                new Endpoint("a.b.example.com", true, true, false)));

        assertThat(endpoints.assess(List.of("*.example.com"), false, null).host()).isEqualTo("www.example.com");
        assertThat(endpoints.assess(List.of("*.b.example.com"), false, null).risk()).isEqualTo(HndlRisk.LOW);
        assertThat(endpoints.assess(List.of("*.com"), false, null).reason()).isEqualTo(Reason.NOT_CHECKED);
    }

    @Test
    void anEndpointWithoutTls13IsHighForThatReason() {
        HndlAssessor endpoints = new HndlAssessor(List.of(new Endpoint("old.example.com", false, false, false)));

        assertThat(endpoints.assess(List.of("old.example.com"), false, null))
                .isEqualTo(new Assessment(HndlRisk.HIGH, Reason.NO_TLS_13, "old.example.com"));
    }

    @Test
    void aUnicodeNameFindsItsALabelHost() {
        HndlAssessor endpoints = new HndlAssessor(List.of(new Endpoint("xn--bcher-kva.example", true, false, false),
                new Endpoint("www.xn--mnchen-3ya.example", true, true, false)));

        assertThat(endpoints.assess(List.of("bücher.example"), false, null).host()).isEqualTo("xn--bcher-kva.example");
        assertThat(endpoints.assess(List.of("*.München.example"), false, null).risk()).isEqualTo(HndlRisk.LOW);
    }

    @Test
    void namesAreMatchedWithoutCaseOrATrailingDot() {
        HndlAssessor endpoints = new HndlAssessor(List.of(new Endpoint("shop.example.com", true, false, false)));

        assertThat(endpoints.assess(List.of(" Shop.Example.COM. "), false, null).risk()).isEqualTo(HndlRisk.HIGH);
    }
}
