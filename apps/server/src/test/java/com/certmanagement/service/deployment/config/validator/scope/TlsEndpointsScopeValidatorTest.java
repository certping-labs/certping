// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.deployment.config.validator.scope;

import com.certmanagement.exception.BadRequestException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TlsEndpointsScopeValidatorTest {

    private final TlsEndpointsScopeValidator validator = new TlsEndpointsScopeValidator();

    private void validate(String json) {
        validator.validate(JsonMapper.builder().build().readTree(json));
    }

    private void validateTargets(String targets) {
        validate("{\"targets\":[" + targets + "],\"tlsPorts\":[443],\"activeScanApproved\":true}");
    }

    @Test
    void hostsAddressesAndRangesWithPortsAreAccepted() {
        assertThatCode(() -> validate("""
                {"targets":["intranet.corp","10.0.0.5","10.0.1.0/24","2001:db8::/126"],
                 "tlsPorts":[443],"smtpPorts":[25],"imapPorts":[143],"activeScanApproved":true}
                """)).doesNotThrowAnyException();
    }

    /** The scan is active: without the operator's approval there is nothing to save. */
    @ParameterizedTest
    @ValueSource(strings = {"", ",\"activeScanApproved\":false", ",\"activeScanApproved\":\"true\"", ",\"activeScanApproved\":null"})
    void theOptInIsRequired(String approval) {
        assertThatThrownBy(() -> validate("{\"targets\":[\"a.example.test\"],\"tlsPorts\":[443]" + approval + "}"))
                .isInstanceOf(BadRequestException.class).hasMessageContaining("activeScanApproved");
    }

    @Test
    void theCapCountsAddressesTimesPorts() {
        assertThatCode(() -> validateTargets("\"10.0.0.0/22\"")).doesNotThrowAnyException();
        for (String json : new String[] {
                "{\"targets\":[\"10.0.0.0/22\"],\"tlsPorts\":[443,8443],\"activeScanApproved\":true}",
                "{\"targets\":[\"10.0.0.0/22\"],\"tlsPorts\":[443],\"smtpPorts\":[25],\"activeScanApproved\":true}",
                "{\"targets\":[\"10.0.0.0/22\",\"a.example.test\"],\"tlsPorts\":[443],\"activeScanApproved\":true}",
                "{\"targets\":[\"10.0.0.0/8\"],\"tlsPorts\":[443],\"activeScanApproved\":true}",
                "{\"targets\":[\"2001:db8::/32\"],\"tlsPorts\":[443],\"activeScanApproved\":true}"}) {
            assertThatThrownBy(() -> validate(json)).isInstanceOf(BadRequestException.class).hasMessageContaining("1024");
        }
    }

    /** Addresses that lead back to the agent or to its cloud identity, alone or inside a range. */
    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "127.0.0.0/30", "::1", "0.0.0.0", "0.1.2.3", "169.254.169.254", "169.254.169.0/24",
            "fe80::1", "224.0.0.1", "100.100.100.200", "100.100.100.0/24", "168.63.129.16", "192.0.0.192", "fd00:ec2::254", "fd20:ce::254",
            "fd00:ec2::23", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1"})
    void localAndMetadataAddressesAreRefused(String target) {
        assertThatThrownBy(() -> validateTargets("\"" + target + "\""))
                .isInstanceOf(BadRequestException.class).hasMessageContaining("cannot be scanned");
    }

    @ParameterizedTest
    @ValueSource(strings = {"\"\"", "\"10.0.0.5/24\"", "\"10.0.0.0/33\"", "\"10.0.0.0/x\"", "\"a.test/24\"", "\"https://a.test\"",
            "\"a.test:443\"", "\"127.1\"", "\"a b\"", "5", "null", ""})
    void anInvalidTargetIsRefused(String targets) {
        assertThatThrownBy(() -> validateTargets(targets)).isInstanceOf(BadRequestException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"\"tlsPorts\":[]", "\"tlsPorts\":[0]", "\"tlsPorts\":[65536]", "\"tlsPorts\":[\"443\"]", "\"tlsPorts\":443",
            "\"tlsPorts\":[443.5]", "\"tlsPorts\":[443,443]", "\"smtpPorts\":[25],\"imapPorts\":[25]"})
    void portsAreRequiredValidAndUsedOnce(String ports) {
        assertThatThrownBy(() -> validate("{\"targets\":[\"a.example.test\"]," + ports + ",\"activeScanApproved\":true}"))
                .isInstanceOf(BadRequestException.class);
    }
}
