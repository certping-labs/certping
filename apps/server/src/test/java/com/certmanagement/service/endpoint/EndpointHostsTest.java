// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.endpoint;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class EndpointHostsTest {

    @Test
    void anIpv6AddressIsStoredOneWay() {
        assertThat(EndpointHosts.parse("[::1]")).contains("::1");
        assertThat(EndpointHosts.parse("0:0:0:0:0:0:0:1")).contains("::1");
        assertThat(EndpointHosts.parse("FD00:0:0:0:0:0:0:1")).contains("fd00::1");
        assertThat(EndpointHosts.parse("2001:db8:0:0:1:0:0:1")).contains("2001:db8::1:0:0:1");
        assertThat(EndpointHosts.parse("2001:db8:1:2:3:4:5:6")).contains("2001:db8:1:2:3:4:5:6");
        assertThat(EndpointHosts.parse("::ffff:10.0.0.5")).contains("10.0.0.5");
    }
}
