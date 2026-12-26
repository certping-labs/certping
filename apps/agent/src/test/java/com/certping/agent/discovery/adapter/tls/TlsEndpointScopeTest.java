// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.discovery.adapter.tls;

import com.certping.agent.discovery.adapter.tls.TlsEndpointScope.Endpoint;
import com.certping.agent.exception.PermanentAgentException;
import com.certping.agent.model.message.TlsEndpointData.Protocol;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;
import java.util.List;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TlsEndpointScopeTest {

    private static TlsEndpointScope scope(List<String> targets, Integer... tlsPorts) {
        return new TlsEndpointScope(targets, List.of(tlsPorts), null, null, true);
    }

    @Test
    void everyTargetIsCombinedWithEveryPort() {
        TlsEndpointScope scope = new TlsEndpointScope(List.of("Mail.Example.test."), List.of(443), List.of(25), List.of(143), true);

        assertThat(scope.endpoints()).containsExactly(
                new Endpoint("mail.example.test", 443, Protocol.TLS, true),
                new Endpoint("mail.example.test", 25, Protocol.SMTP_STARTTLS, true),
                new Endpoint("mail.example.test", 143, Protocol.IMAP_STARTTLS, true));
    }

    @Test
    void aRangeIsExpandedAndAnAddressNamedOnItsOwnStaysNamed() {
        assertThat(scope(List.of("192.0.2.254/31", "192.0.2.255"), 443).endpoints()).containsExactly(
                new Endpoint("192.0.2.254", 443, Protocol.TLS, false),
                new Endpoint("192.0.2.255", 443, Protocol.TLS, true));
        assertThat(scope(List.of("2001:db8::fffe/127"), 443).endpoints()).extracting(Endpoint::host)
                .containsExactly("2001:db8:0:0:0:0:0:fffe", "2001:db8:0:0:0:0:0:ffff");
    }

    @Test
    void theCapCountsAddressesTimesPorts() {
        assertThat(scope(List.of("10.0.0.0/22"), 443).endpoints()).hasSize(1024);
        assertThatThrownBy(() -> scope(List.of("10.0.0.0/22"), 443, 8443).endpoints()).hasMessageContaining("1024");
        assertThatThrownBy(() -> scope(List.of("10.0.0.0/22", "one.example.test"), 443).endpoints()).hasMessageContaining("1024");
    }

    /** A range too large to list is refused by its size, not by listing it. */
    @ParameterizedTest
    @ValueSource(strings = {"10.0.0.0/8", "0.0.0.0/0", "2001:db8::/64", "::/0"})
    void aHugeRangeIsRefused(String range) {
        assertThatThrownBy(() -> scope(List.of(range), 443).endpoints())
                .isInstanceOf(PermanentAgentException.class).hasMessageContaining("1024");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "10.0.0.5/24", "10.0.0.0/33", "10.0.0.0/-1", "10.0.0.0/x", "host.test/24", "a b", "http://x.test"})
    void anInvalidTargetIsRefused(String target) {
        assertThatThrownBy(() -> scope(List.of(target), 443).endpoints()).isInstanceOf(PermanentAgentException.class);
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(booleans = false)
    void aScopeWithoutTheOptInIsRefused(Boolean approved) {
        TlsEndpointScope scope = new TlsEndpointScope(List.of("one.example.test"), List.of(443), null, null, approved);

        assertThatThrownBy(scope::endpoints).isInstanceOf(PermanentAgentException.class).hasMessageContaining("activeScanApproved");
    }

    @Test
    void portsAreRequiredValidAndUsedOnce() {
        List<String> targets = List.of("one.example.test");
        assertThatThrownBy(() -> scope(targets).endpoints()).isInstanceOf(PermanentAgentException.class);
        assertThatThrownBy(() -> scope(targets, 0).endpoints()).isInstanceOf(PermanentAgentException.class);
        assertThatThrownBy(() -> scope(targets, 65536).endpoints()).isInstanceOf(PermanentAgentException.class);
        assertThatThrownBy(() -> new TlsEndpointScope(targets, Arrays.asList(443, null), null, null, true).endpoints())
                .isInstanceOf(PermanentAgentException.class);
        assertThatThrownBy(() -> new TlsEndpointScope(targets, List.of(25), List.of(25), null, true).endpoints())
                .isInstanceOf(PermanentAgentException.class);
        assertThatThrownBy(() -> scope(targets, IntStream.rangeClosed(1, 1025).boxed().toArray(Integer[]::new)).endpoints())
                .hasMessageContaining("1024");
    }
}
