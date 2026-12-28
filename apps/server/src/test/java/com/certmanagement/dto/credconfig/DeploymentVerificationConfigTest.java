// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.dto.credconfig;

import com.certmanagement.dto.credconfig.DeploymentVerificationConfig.Endpoint;
import com.certmanagement.exception.BadRequestException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DeploymentVerificationConfigTest {

    @Test
    void theStoredFormHasDefaultsAndNoRepeats() {
        DeploymentVerificationConfig config = new DeploymentVerificationConfig(List.of(
                new Endpoint(" WWW.Example.com. ", null, "www.example.com"),
                new Endpoint("www.example.com", 443, ""),
                new Endpoint("10.0.0.5", 8443, "App.Example.com")), null).normalized();

        assertThat(config.endpoints()).containsExactly(new Endpoint("www.example.com", 443, null),
                new Endpoint("10.0.0.5", 8443, "app.example.com"));
        assertThat(config.retryMinutes()).isEqualTo(10);
        assertThat(config.normalized()).isEqualTo(config);
    }

    @Test
    void noEndpointsIsOff() {
        assertThat(new DeploymentVerificationConfig(List.of(), 5).normalized().off()).isTrue();
        assertThat(new DeploymentVerificationConfig(null, null).normalized().off()).isTrue();
    }

    @ParameterizedTest
    @CsvSource(nullValues = "null", value = {"null,443,null", "https://a.example.com,443,null", "*.example.com,443,null",
            "a.example.com,0,null", "a.example.com,65536,null", "10.0.0.5,443,10.0.0.6", "10.0.0.5,443,*.example.com"})
    void anInvalidEndpointIsRefused(String host, Integer port, String serverName) {
        assertThatThrownBy(() -> new DeploymentVerificationConfig(
                List.of(new Endpoint(host, port, serverName)), 5).normalized()).isInstanceOf(BadRequestException.class);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1, 1441})
    void theTimeIsLimited(int minutes) {
        assertThatThrownBy(() -> new DeploymentVerificationConfig(
                List.of(new Endpoint("a.example.com", 443, null)), minutes).normalized())
                .isInstanceOf(BadRequestException.class);
    }

    @Test
    void moreThanTenEndpointsAreRefused() {
        assertThatThrownBy(() -> new DeploymentVerificationConfig(IntStream.rangeClosed(1, 11)
                .mapToObj(i -> new Endpoint("a" + i + ".example.com", 443, null)).toList(), 5).normalized())
                .isInstanceOf(BadRequestException.class);
    }
}
