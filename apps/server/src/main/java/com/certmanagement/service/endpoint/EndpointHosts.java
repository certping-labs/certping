// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.endpoint;

import com.certmanagement.exception.EndpointTlsException;

import java.net.IDN;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/** The hosts a target may name: a DNS name (internal ones included) or an IP literal, lower case. */
public final class EndpointHosts {

    static final int DEFAULT_PORT = 443;
    static final int MAX_HOST_LENGTH = 253;

    private static final Pattern LABEL = Pattern.compile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$");
    private static final Pattern IPV4_SHAPE = Pattern.compile("^[0-9.]+$");
    private static final Pattern IPV4 = Pattern.compile("^[0-9]{1,3}(?:\\.[0-9]{1,3}){3}$");
    private static final Pattern IPV6_SHAPE = Pattern.compile("^[0-9a-f:.]+$");

    private EndpointHosts() {
    }

    /** The host trimmed, lower-cased and without a trailing dot; IDNs as their A-labels. */
    static String normalize(String raw) {
        return parse(raw).orElseThrow(() -> EndpointTlsException.invalid(
                "Enter a host name or an IP address, such as intranet.corp or 10.0.0.5."));
    }

    static int port(Integer port) {
        if (port == null) {
            return DEFAULT_PORT;
        }
        if (port < 1 || port > 65535) {
            throw EndpointTlsException.invalid("The port must be from 1 to 65535.");
        }
        return port;
    }

    /** A managed certificate's domain as a host; empty for a wildcard or anything that is not a host. */
    static Optional<String> managed(String domain) {
        if (domain == null || domain.contains("*")) {
            return Optional.empty();
        }
        return parse(domain);
    }

    /** The host as a target stores it; empty when it is not one. */
    public static Optional<String> parse(String raw) {
        if (raw == null) {
            return Optional.empty();
        }
        String host = raw.strip().toLowerCase(Locale.ROOT);
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        if (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (host.isEmpty() || host.length() > MAX_HOST_LENGTH) {
            return Optional.empty();
        }
        if (host.contains(":")) {
            return IPV6_SHAPE.matcher(host).matches() && literal(host, true) ? Optional.of(canonicalIpv6(host)) : Optional.empty();
        }
        if (IPV4_SHAPE.matcher(host).matches()) {
            return IPV4.matcher(host).matches() && literal(host, false) ? Optional.of(host) : Optional.empty();
        }
        return dnsName(host);
    }

    private static Optional<String> dnsName(String host) {
        String ascii;
        try {
            ascii = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        if (ascii.isEmpty() || ascii.length() > MAX_HOST_LENGTH) {
            return Optional.empty();
        }
        for (String label : ascii.split("\\.", -1)) {
            if (!LABEL.matcher(label).matches()) {
                return Optional.empty();
            }
        }
        return Optional.of(ascii);
    }

    /** RFC 5952 form, so one address is stored one way; an IPv4-mapped address becomes its IPv4 form. */
    static String canonicalIpv6(String host) {
        InetAddress address = Inet6Address.ofLiteral(host);
        if (!(address instanceof Inet6Address)) {
            return address.getHostAddress();
        }
        String[] groups = address.getHostAddress().split(":");
        int bestStart = -1;
        int bestLength = 1;
        for (int i = 0; i < groups.length; i++) {
            int j = i;
            while (j < groups.length && groups[j].equals("0")) {
                j++;
            }
            if (j - i > bestLength) {
                bestStart = i;
                bestLength = j - i;
            }
            i = Math.max(i, j);
        }
        if (bestStart < 0) {
            return String.join(":", groups);
        }
        return String.join(":", Arrays.copyOfRange(groups, 0, bestStart)) + "::"
                + String.join(":", Arrays.copyOfRange(groups, bestStart + bestLength, groups.length));
    }

    private static boolean literal(String host, boolean ipv6) {
        try {
            if (ipv6) {
                Inet6Address.ofLiteral(host);
            } else {
                Inet4Address.ofLiteral(host);
            }
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
