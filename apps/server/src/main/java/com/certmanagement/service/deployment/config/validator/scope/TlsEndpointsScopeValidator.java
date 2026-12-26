// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.deployment.config.validator.scope;

import com.certmanagement.exception.BadRequestException;
import com.certmanagement.messaging.model.TargetType;
import com.certmanagement.service.deployment.config.DeploymentScopeValidator;
import com.certmanagement.service.endpoint.EndpointHosts;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import static com.certmanagement.service.deployment.config.validator.scope.ScopeValidationUtils.requireNonEmptyArray;
import static com.certmanagement.service.deployment.config.validator.scope.ScopeValidationUtils.requireObject;

/**
 * Validates {@code TLS_ENDPOINTS} discovery scope:
 * {@code { targets[], tlsPorts?[], smtpPorts?[], imapPorts?[], activeScanApproved: true }}, with at least one port.
 *
 * <p>Refused are addresses that lead back to the agent or to its cloud identity rather than to a server of the
 * operator: loopback, link-local, unspecified, multicast and cloud metadata addresses, alone or inside a range.
 * Private ranges are what the scan is for. The agent checks all of this again, and the addresses a host name
 * resolves to, which only it can see.
 */
@Component
public class TlsEndpointsScopeValidator implements DeploymentScopeValidator {

    private static final String CTX = "TLS_ENDPOINTS";
    /** Addresses times ports in one scan; a host name counts as one address. */
    static final int MAX_ENDPOINTS = 1024;
    private static final Set<InetAddress> METADATA = Set.of(
            InetAddress.ofLiteral("100.100.100.200"), InetAddress.ofLiteral("168.63.129.16"),
            InetAddress.ofLiteral("192.0.0.192"), InetAddress.ofLiteral("fd00:ec2::254"), InetAddress.ofLiteral("fd00:ec2::23"),
            InetAddress.ofLiteral("fd20:ce::254"));
    private static final byte[] NAT64_PREFIX = {0, 0x64, (byte) 0xff, (byte) 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};
    private static final byte[] LOCAL_NAT64_PREFIX = {0, 0x64, (byte) 0xff, (byte) 0x9b, 0, 1};

    @Override
    public Set<TargetType> supportedTargetTypes() {
        return Set.of(TargetType.TLS_ENDPOINTS);
    }

    @Override
    public void validate(JsonNode configJson) {
        requireObject(configJson, CTX);
        JsonNode approved = configJson.get("activeScanApproved");
        if (approved == null || !approved.isBoolean() || !approved.asBoolean()) {
            throw new BadRequestException(CTX + ": activeScanApproved must be true, because the scan opens connections "
                    + "to every target");
        }
        Set<Integer> ports = new HashSet<>();
        for (String field : new String[] {"tlsPorts", "smtpPorts", "imapPorts"}) {
            addPorts(configJson.get(field), field, ports);
        }
        if (ports.isEmpty()) {
            throw new BadRequestException(CTX + ": at least one port is required");
        }
        requireNonEmptyArray(configJson, "targets", CTX);
        long addresses = 0;
        for (JsonNode target : configJson.get("targets")) {
            addresses += addresses(target.asString().strip(), MAX_ENDPOINTS / ports.size() - addresses);
        }
    }

    private static void addPorts(JsonNode list, String field, Set<Integer> ports) {
        if (list == null || list.isNull()) {
            return;
        }
        if (!list.isArray()) {
            throw new BadRequestException(CTX + ": " + field + " must be a list of ports");
        }
        for (JsonNode port : list) {
            if (!port.isInt() || port.asInt() < 1 || port.asInt() > 65535) {
                throw new BadRequestException(CTX + ": " + field + " must be a list of ports from 1 to 65535");
            }
            if (!ports.add(port.asInt())) {
                throw new BadRequestException(CTX + ": port " + port.asInt() + " is listed twice");
            }
            if (ports.size() > MAX_ENDPOINTS) {
                throw tooMany();
            }
        }
    }

    /** How many addresses {@code target} stands for, once all of them may be scanned. */
    private static long addresses(String target, long room) {
        int slash = target.indexOf('/');
        if (slash >= 0) {
            return range(target, slash, room);
        }
        if (room < 1) {
            throw tooMany();
        }
        String host = EndpointHosts.parse(target).orElseThrow(() -> new BadRequestException(CTX + ": '" + shown(target)
                + "' is not a host name, an IP address or a CIDR range"));
        InetAddress address = literal(host);
        if (address != null) {
            requireScannable(address, target);
        }
        return 1;
    }

    private static long range(String target, int slash, long room) {
        InetAddress network = EndpointHosts.parse(target.substring(0, slash)).map(TlsEndpointsScopeValidator::literal).orElse(null);
        String length = target.substring(slash + 1);
        if (network == null || !length.matches("[0-9]{1,3}")
                || Integer.parseInt(length) > network.getAddress().length * 8) {
            throw new BadRequestException(CTX + ": '" + shown(target) + "' is not a CIDR range such as 10.0.1.0/24");
        }
        byte[] first = network.getAddress();
        int hostBits = first.length * 8 - Integer.parseInt(length);
        if (hostBits > 30 || (1L << hostBits) > room) {
            throw tooMany();
        }
        BigInteger start = new BigInteger(1, first);
        int size = 1 << hostBits;
        if (!start.mod(BigInteger.valueOf(size)).equals(BigInteger.ZERO)) {
            throw new BadRequestException(CTX + ": '" + shown(target) + "' does not start at its network address");
        }
        for (int i = 0; i < size; i++) {
            requireScannable(address(start.add(BigInteger.valueOf(i)), first.length), target);
        }
        return size;
    }

    private static void requireScannable(InetAddress address, String target) {
        if (!scannable(address)) {
            throw new BadRequestException(CTX + ": '" + shown(target) + "' cannot be scanned: loopback, link-local, "
                    + "unspecified, multicast and cloud metadata addresses are refused");
        }
    }

    private static boolean scannable(InetAddress address) {
        byte[] bytes = address.getAddress();
        if (address.isLoopbackAddress() || address.isLinkLocalAddress() || address.isAnyLocalAddress()
                || address.isMulticastAddress() || METADATA.contains(address) || (bytes.length == 4 && bytes[0] == 0)) {
            return false;
        }
        if (bytes.length != 16) {
            return true;
        }
        if (startsWith(bytes, LOCAL_NAT64_PREFIX)) {
            return false;
        }
        return !startsWith(bytes, NAT64_PREFIX) || scannable(address(new BigInteger(1, Arrays.copyOfRange(bytes, 12, 16)), 4));
    }

    private static boolean startsWith(byte[] bytes, byte[] prefix) {
        return Arrays.equals(bytes, 0, prefix.length, prefix, 0, prefix.length);
    }

    private static InetAddress literal(String host) {
        try {
            return InetAddress.ofLiteral(host);
        } catch (IllegalArgumentException e) {
            return null;
        }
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

    private static BadRequestException tooMany() {
        return new BadRequestException(CTX + ": one scan covers at most " + MAX_ENDPOINTS
                + " endpoints (addresses times ports). Use smaller ranges or fewer ports.");
    }

    private static String shown(String target) {
        String clean = target.replaceAll("\\p{Cntrl}", " ");
        return clean.length() > 100 ? clean.substring(0, 100) + "..." : clean;
    }
}
