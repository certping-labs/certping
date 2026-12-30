// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.discovery.adapter.tls;

import com.certping.agent.exception.PermanentAgentException;
import com.certping.agent.model.message.TlsEndpointData.Protocol;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.math.BigInteger;
import java.net.IDN;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Parsed {@code credentialScopeJson} for {@code TLS_ENDPOINTS} discovery.
 *
 * @param targets            host names, IP addresses and CIDR ranges
 * @param tlsPorts           ports that start with TLS
 * @param smtpPorts          ports that switch to TLS with SMTP STARTTLS
 * @param imapPorts          ports that switch to TLS with IMAP STARTTLS
 * @param activeScanApproved must be true: the scan opens connections to every target
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record TlsEndpointScope(List<String> targets, List<Integer> tlsPorts, List<Integer> smtpPorts,
                               List<Integer> imapPorts, Boolean activeScanApproved) {

    /** Addresses times ports in one scan. The server refuses more too; this is the agent's own check. */
    static final int MAX_ENDPOINTS = 1024;

    private static final Pattern DNS_NAME = Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*");

    /** @param named the scope names this host or address itself, rather than a range that contains it */
    record Endpoint(String host, int port, Protocol protocol, boolean named) {
    }

    /** Every endpoint once, in the order given; one named on its own and also in a range counts as named. */
    List<Endpoint> endpoints() {
        if (!Boolean.TRUE.equals(activeScanApproved)) {
            throw invalid("activeScanApproved must be true: the scan opens connections to every target");
        }
        Map<Integer, Protocol> ports = new LinkedHashMap<>();
        addPorts(ports, tlsPorts, Protocol.TLS);
        addPorts(ports, smtpPorts, Protocol.SMTP_STARTTLS);
        addPorts(ports, imapPorts, Protocol.IMAP_STARTTLS);
        if (ports.isEmpty() || targets == null || targets.isEmpty()) {
            throw invalid("at least one target and one port are required");
        }
        int maxAddresses = MAX_ENDPOINTS / ports.size();
        Map<String, Boolean> namedByHost = new LinkedHashMap<>();
        int addresses = 0;
        for (String target : targets) {
            List<String> hosts = hosts(target, maxAddresses - addresses);
            addresses += hosts.size();
            boolean named = !target.contains("/");
            hosts.forEach(host -> namedByHost.merge(host, named, Boolean::logicalOr));
        }
        List<Endpoint> endpoints = new ArrayList<>(namedByHost.size() * ports.size());
        namedByHost.forEach((host, named) ->
                ports.forEach((port, protocol) -> endpoints.add(new Endpoint(host, port, protocol, named))));
        return endpoints;
    }

    private static void addPorts(Map<Integer, Protocol> ports, List<Integer> added, Protocol protocol) {
        for (Integer port : added == null ? List.<Integer>of() : added) {
            if (port == null || port < 1 || port > 65535) {
                throw invalid("a port is not between 1 and 65535");
            }
            if (ports.putIfAbsent(port, protocol) != null) {
                throw invalid("port " + port + " is listed twice");
            }
            if (ports.size() > MAX_ENDPOINTS) {
                throw tooMany();
            }
        }
    }

    private static List<String> hosts(String target, int room) {
        if (target == null) {
            throw invalid("a target is empty");
        }
        int slash = target.indexOf('/');
        if (slash >= 0) {
            return range(target, slash, room);
        }
        if (room < 1) {
            throw tooMany();
        }
        String host = target.strip().toLowerCase(Locale.ROOT);
        host = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        InetAddress address = literal(host);
        return List.of(address == null ? dnsName(host) : address.getHostAddress());
    }

    /** The addresses of a CIDR range, refused by its prefix when there are more than {@code room}. */
    private static List<String> range(String target, int slash, int room) {
        InetAddress network = literal(target.substring(0, slash).strip());
        String length = target.substring(slash + 1).strip();
        if (network == null || !length.matches("[0-9]{1,3}")) {
            throw invalid("a target is not a CIDR range");
        }
        byte[] first = network.getAddress();
        int hostBits = first.length * 8 - Integer.parseInt(length);
        if (hostBits < 0) {
            throw invalid("a CIDR range has a prefix longer than its address");
        }
        if (hostBits > 30 || (1 << hostBits) > room) {
            throw tooMany();
        }
        BigInteger start = new BigInteger(1, first);
        int size = 1 << hostBits;
        if (!start.mod(BigInteger.valueOf(size)).equals(BigInteger.ZERO)) {
            throw invalid("a CIDR range does not start at its network address");
        }
        List<String> hosts = new ArrayList<>(size);
        for (int i = 0; i < size; i++) {
            hosts.add(address(start.add(BigInteger.valueOf(i)), first.length).getHostAddress());
        }
        return hosts;
    }

    private static InetAddress address(BigInteger value, int length) {
        byte[] bytes = new byte[length];
        byte[] number = value.toByteArray();
        int copied = Math.min(length, number.length);
        System.arraycopy(number, number.length - copied, bytes, length - copied, copied);
        try {
            return InetAddress.getByAddress(bytes);
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    private static InetAddress literal(String host) {
        String bare = host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
        try {
            return InetAddress.ofLiteral(bare);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String dnsName(String host) {
        String ascii;
        try {
            ascii = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            throw invalid("a target is not a host name, an IP address or a CIDR range");
        }
        if (ascii.length() > 253 || !DNS_NAME.matcher(ascii).matches()) {
            throw invalid("a target is not a host name, an IP address or a CIDR range");
        }
        return ascii;
    }

    private static PermanentAgentException tooMany() {
        return invalid("the scan covers more than " + MAX_ENDPOINTS + " endpoints (addresses times ports)");
    }

    static PermanentAgentException invalid(String why) {
        return new PermanentAgentException("DISCOVERY_TLS_SCOPE_INVALID", "TLS endpoint discovery scope: " + why);
    }
}
