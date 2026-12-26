// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom.pqc;

import com.certmanagement.dto.pqc.PqcReadinessReport.HndlRisk;
import com.certmanagement.service.endpoint.EndpointHosts;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Stream;

/**
 * Harvest Now Decrypt Later (HNDL) risk of a certificate, from the newest checks of the endpoints that serve its
 * names. Recorded traffic stays confidential only if its key exchange is a post-quantum hybrid (ML-KEM, FIPS 203);
 * the certificate's signature key plays no part in that. Its key matters only for RSA key transport over TLS 1.2,
 * where the session secret is encrypted to it, so key usage is read only there.
 *
 * <p>A certificate is HIGH when any of its checked endpoints is, LOW only when every checked endpoint negotiates a
 * hybrid, and UNKNOWN when none of its names has a completed check.
 */
public final class HndlAssessor {

    public static final HndlAssessor NONE = new HndlAssessor(List.of());

    /** Why a certificate got its risk, worst first. */
    public enum Reason {
        /** A TLS 1.2 handshake used RSA key transport, which an RSA certificate for the name allows. */
        RSA_KEY_TRANSPORT,
        /** The endpoint has no TLS 1.3, so no hybrid key exchange is possible. */
        NO_TLS_13,
        /** The endpoint negotiates TLS 1.3 with only a classical key exchange (ECDHE, DHE). */
        CLASSICAL_KEY_EXCHANGE,
        /** The check completed but whether the endpoint accepts a hybrid was not tested. */
        NOT_TESTED,
        /** Every checked endpoint negotiates a post-quantum hybrid key exchange. */
        HYBRID_KEY_EXCHANGE,
        /** No endpoint serving the certificate's names has a completed check. */
        NOT_CHECKED,
        /** An IoT device certificate: the device negotiates its key exchange, and no endpoint check covers it. */
        DEVICE
    }

    /** The risk, why, and the host that decided it (null when no endpoint was checked). */
    public record Assessment(HndlRisk risk, Reason reason, String host) {
    }

    public static final Assessment NOT_CHECKED = new Assessment(HndlRisk.UNKNOWN, Reason.NOT_CHECKED, null);
    public static final Assessment DEVICE = new Assessment(HndlRisk.UNKNOWN, Reason.DEVICE, null);

    /**
     * The newest completed check of one endpoint.
     *
     * @param host             the endpoint's host as stored: lower case, IDNs as A-labels
     * @param tls13            whether the endpoint negotiated TLS 1.3
     * @param hybrid           true when a TLS 1.3 handshake accepted a post-quantum hybrid group, false when the
     *                         endpoint refused it or has no TLS 1.3, null when not tested
     * @param rsaKeyTransport  true when the endpoint's TLS 1.2 handshake chose a TLS_RSA_ cipher suite
     * @param leafFingerprint  the certificate it served, when that alone ties it to one, such as an endpoint found
     *                         by address; null otherwise
     */
    public record Endpoint(String host, boolean tls13, Boolean hybrid, boolean rsaKeyTransport, String leafFingerprint) {

        public Endpoint(String host, boolean tls13, Boolean hybrid, boolean rsaKeyTransport) {
            this(host, tls13, hybrid, rsaKeyTransport, null);
        }
    }

    private final Map<String, List<Endpoint>> byHost = new HashMap<>();
    /** Endpoints by their host minus its first label, for wildcard names. */
    private final Map<String, List<Endpoint>> byParent = new HashMap<>();
    private final Map<String, List<Endpoint>> byLeaf = new HashMap<>();

    public HndlAssessor(Collection<Endpoint> endpoints) {
        for (Endpoint endpoint : endpoints) {
            byHost.computeIfAbsent(endpoint.host(), h -> new ArrayList<>()).add(endpoint);
            String parent = parent(endpoint.host());
            if (endpoint.leafFingerprint() != null) {
                byLeaf.computeIfAbsent(endpoint.leafFingerprint(), f -> new ArrayList<>()).add(endpoint);
            }
            if (parent != null) byParent.computeIfAbsent(parent, h -> new ArrayList<>()).add(endpoint);
        }
    }

    public boolean isEmpty() {
        return byHost.isEmpty();
    }

    /**
     * @param names     the certificate's names: its domain and SANs, wildcards included
     * @param rsaKey    whether the certificate's key is RSA (not RSASSA-PSS, which cannot encrypt)
     * @param keyUsage  the keyUsage extension as stored, null when unknown
     */
    public Assessment assess(Collection<String> names, boolean rsaKey, String keyUsage) {
        return assess(names, null, rsaKey, keyUsage);
    }

    /** As above, and by the endpoints that served the certificate with {@code fingerprint} (nullable). */
    public Assessment assess(Collection<String> names, String fingerprint, boolean rsaKey, String keyUsage) {
        boolean keyTransport = rsaKey && allowsKeyEncipherment(keyUsage);
        List<Endpoint> serving = fingerprint == null ? List.of() : byLeaf.getOrDefault(fingerprint, List.of());
        return Stream.concat(names.stream().filter(Objects::nonNull).flatMap(this::endpoints), serving.stream())
                .distinct()
                .map(endpoint -> assess(endpoint, keyTransport))
                .min(Comparator.comparing(Assessment::reason))
                .orElse(NOT_CHECKED);
    }

    private static Assessment assess(Endpoint endpoint, boolean keyTransport) {
        if (keyTransport && endpoint.rsaKeyTransport()) {
            return new Assessment(HndlRisk.HIGH, Reason.RSA_KEY_TRANSPORT, endpoint.host());
        }
        if (endpoint.hybrid() == null) {
            return new Assessment(HndlRisk.UNKNOWN, Reason.NOT_TESTED, endpoint.host());
        }
        if (endpoint.hybrid()) return new Assessment(HndlRisk.LOW, Reason.HYBRID_KEY_EXCHANGE, endpoint.host());
        return new Assessment(HndlRisk.HIGH, endpoint.tls13() ? Reason.CLASSICAL_KEY_EXCHANGE : Reason.NO_TLS_13,
                endpoint.host());
    }

    /** A name normalised as endpoint hosts are, so a Unicode name finds the A-label host. */
    private Stream<Endpoint> endpoints(String name) {
        String trimmed = name.strip();
        boolean wildcard = trimmed.startsWith("*.");
        return EndpointHosts.parse(wildcard ? trimmed.substring(2) : trimmed)
                .map(host -> (wildcard ? byParent : byHost).getOrDefault(host, List.<Endpoint>of()).stream())
                .orElseGet(Stream::empty);
    }

    private static String parent(String host) {
        int dot = host.indexOf('.');
        return dot > 0 && dot < host.length() - 1 ? host.substring(dot + 1) : null;
    }

    /** Unknown key usage allows it: the handshake itself showed the key was used for transport. */
    private static boolean allowsKeyEncipherment(String keyUsage) {
        // An empty list is an IoT certificate without the extension, which X.509 leaves unrestricted.
        if (keyUsage == null || keyUsage.replaceAll("[\\[\\]\\s]", "").isEmpty()) return true;
        String usage = keyUsage.toUpperCase(Locale.ROOT);
        return usage.contains("KEYENCIPHERMENT") || usage.contains("KEY_ENCIPHERMENT");
    }
}
