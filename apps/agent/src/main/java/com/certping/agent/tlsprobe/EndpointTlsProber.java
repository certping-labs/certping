// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import com.certping.agent.model.message.EndpointTlsProbeResult;
import com.certping.agent.model.message.EndpointTlsProbeResult.Acceptance;
import com.certping.agent.model.message.EndpointTlsProbeResult.AddressResult;
import com.certping.agent.model.message.EndpointTlsProbeResult.FollowUp;
import com.certping.agent.model.message.EndpointTlsProbeResult.Outcome;
import lombok.extern.slf4j.Slf4j;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.BindException;
import java.net.ConnectException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.NoRouteToHostException;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Opens a few TLS handshakes with one host and reports what they showed. The first is browser-like: TLS 1.2
 * or 1.3, offering X25519MLKEM768, x25519, secp256r1 and secp384r1, and gives the version, the suite and
 * the certificates. If it completes, the follow-ups run in parallel at the address it reached, each
 * with its own budget, and one the server reset is tried again alone afterwards:
 * X25519MLKEM768 alone over TLS 1.3 (JSSE cannot say which group a handshake used, so this is how the
 * hybrid is proven), the two other ML-KEM hybrids alone in a hand-built TLS 1.3 hello (JSSE offers neither),
 * TLS 1.2 alone, and TLS 1.0 and 1.1 alone. If the server refuses it, hand-built hellos still ask about TLS
 * 1.2 and the legacy versions, since the refusal may only mean JSSE does not offer what the server needs.
 * Nothing is sent after a handshake. Safe for concurrent use.
 */
@Slf4j
public class EndpointTlsProber {

    static final String HYBRID = "X25519MLKEM768";
    static final List<RawHybridHello.Group> OTHER_HYBRIDS = List.of(RawHybridHello.Group.values());
    static final List<String> CLASSIC_GROUPS = List.of("x25519", "secp256r1", "secp384r1");
    /** Includes the FFDHE groups so the JDK still offers its DHE suites. */
    static final List<String> TLS12_GROUPS = List.of(
            "x25519", "secp256r1", "secp384r1", "secp521r1", "ffdhe2048", "ffdhe3072", "ffdhe4096");
    static final int MAX_ERROR_MESSAGE = 300;
    /** Addresses of one host a certificate probe looks at. */
    static final int MAX_ADDRESSES = 16;
    /** A follow-up with less time left than this is not started. */
    private static final long MIN_FOLLOW_UP_NANOS = TimeUnit.MILLISECONDS.toNanos(200);

    private static final String[] TLS_12_13 = {"TLSv1.3", "TLSv1.2"};
    private static final String[] TLS_13 = {"TLSv1.3"};
    private static final String[] TLS_12 = {"TLSv1.2"};

    private static final KeyOffer ANY_KEY = new KeyOffer(TLS_12_13, null, null);
    /**
     * What to offer, in turn, to be shown a certificate with an RSA or an ECDSA key. JSSE says the same schemes for
     * the key and for the signatures in the chain, and a server may hold back a certificate whose issuer signed with
     * another. So ECDSA also names PKCS#1, which TLS 1.3 allows only in a chain and the suites rule out for the key in
     * TLS 1.2. RSA has no such scheme for an ECDSA issuer, so it is asked for again over TLS 1.2, by suite alone.
     */
    private static final Map<String, List<KeyOffer>> KEY_OFFERS = Map.of(
            "RSA", List.of(
                    new KeyOffer(TLS_12_13, "TLS_(ECDHE_|DHE_)?RSA_WITH_.*", List.of(
                            "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
                            "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512",
                            "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512")),
                    new KeyOffer(TLS_12, "TLS_(ECDHE_|DHE_)?RSA_WITH_.*", null),
                    ANY_KEY),
            "ECDSA", List.of(
                    new KeyOffer(TLS_12_13, "TLS_ECDHE_ECDSA_WITH_.*", List.of(
                            "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512",
                            "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512")),
                    ANY_KEY));

    private static final Set<InetAddress> METADATA = Set.of(
            InetAddress.ofLiteral("100.100.100.200"), InetAddress.ofLiteral("168.63.129.16"),
            InetAddress.ofLiteral("192.0.0.192"), InetAddress.ofLiteral("fd00:ec2::254"), InetAddress.ofLiteral("fd00:ec2::23"),
            InetAddress.ofLiteral("fd20:ce::254"));
    private static final byte[] NAT64_PREFIX = {0, 0x64, (byte) 0xff, (byte) 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};
    private static final byte[] LOCAL_NAT64_PREFIX = {0, 0x64, (byte) 0xff, (byte) 0x9b, 0, 1};

    /** Name lookups have no timeout of their own, so each runs here and is waited on only within the budget. */
    private static final ExecutorService RESOLVERS = Executors.newCachedThreadPool(
            Thread.ofPlatform().daemon().name("tls-probe-dns-", 0).factory());

    /** Closes a socket at its deadline: a socket read timeout alone lets a server that trickles bytes run on. */
    private static final ScheduledExecutorService WATCHDOG = Executors.newSingleThreadScheduledExecutor(
            Thread.ofPlatform().daemon().name("tls-probe-watchdog").factory());

    @FunctionalInterface
    public interface Resolver {
        InetAddress[] resolve(String host) throws IOException;
    }

    @FunctionalInterface
    public interface Connector {
        Socket connect(InetSocketAddress address, int timeoutMillis) throws IOException;
    }

    public record Budgets(Duration firstHandshake, Duration followUp, Duration host) {
        public static final Budgets DEFAULT = new Budgets(Duration.ofSeconds(6), Duration.ofSeconds(2), Duration.ofSeconds(12));
    }

    /** @param tls12Suites the TLS 1.2 suites to offer; it and {@code signatureSchemes} are null for JSSE's own */
    private record KeyOffer(String[] protocols, String tls12Suites, List<String> signatureSchemes) {
        void applyTo(SSLParameters parameters) {
            if (signatureSchemes != null) {
                parameters.setSignatureSchemes(signatureSchemes.toArray(String[]::new));
            }
            if (tls12Suites != null) {
                parameters.setCipherSuites(Arrays.stream(parameters.getCipherSuites())
                        .filter(suite -> !suite.contains("_WITH_") || suite.matches(tls12Suites)).toArray(String[]::new));
            }
        }
    }

    private final Clock clock;
    private final Resolver resolver;
    private final Connector connector;
    private final Predicate<InetAddress> addressPolicy;
    private final Supplier<ChainInspector.Anchors> trustAnchors;
    private final Budgets budgets;

    /**
     * Probes over the JVM's resolver, refusing local-only addresses. A chain is judged against the JVM's
     * effective trust store, and one that reaches only a root added to it (CERTPING_EXTRA_CA_CERTS) shows as
     * PRIVATE_CA.
     */
    public EndpointTlsProber(Clock clock) {
        this(clock, Budgets.DEFAULT);
    }

    public EndpointTlsProber(Clock clock, Budgets budgets) {
        this(clock, InetAddress::getAllByName, EndpointTlsProber::connectSocket, EndpointTlsProber::dialable,
                new JvmTrustAnchors(), budgets);
    }

    EndpointTlsProber(Clock clock, Resolver resolver, Connector connector, Predicate<InetAddress> addressPolicy,
                      Supplier<ChainInspector.Anchors> trustAnchors, Budgets budgets) {
        this.clock = clock;
        this.resolver = resolver;
        this.connector = connector;
        this.addressPolicy = addressPolicy;
        this.trustAnchors = trustAnchors;
        this.budgets = budgets;
    }

    public Budgets budgets() {
        return budgets;
    }

    /**
     * Private ranges are dialed: the agent runs in the customer's network to reach internal hosts. Refused
     * are loopback, the agent's own interface addresses, 0.0.0.0/8, link-local, multicast, the cloud
     * metadata addresses outside link-local, the NAT64 (64:ff9b::/96) forms of all of these, and the
     * local-use NAT64 prefix 64:ff9b:1::/48, whose embedded address cannot be read without its length.
     */
    static boolean dialable(InetAddress address) {
        if (address.isLoopbackAddress() || address.isLinkLocalAddress() || address.isAnyLocalAddress()
                || address.isMulticastAddress() || METADATA.contains(address)) {
            return false;
        }
        if (address instanceof Inet4Address && address.getAddress()[0] == 0) {
            return false;
        }
        byte[] bytes = address.getAddress();
        if (bytes.length == 16 && startsWith(bytes, LOCAL_NAT64_PREFIX)) {
            return false;
        }
        if (bytes.length == 16 && startsWith(bytes, NAT64_PREFIX)) {
            try {
                return dialable(InetAddress.getByAddress(Arrays.copyOfRange(bytes, 12, 16)));
            } catch (UnknownHostException e) {
                return false;
            }
        }
        try {
            return NetworkInterface.getByInetAddress(address) == null;
        } catch (SocketException e) {
            return true;
        }
    }

    private static boolean startsWith(byte[] bytes, byte[] prefix) {
        return Arrays.equals(bytes, 0, prefix.length, prefix, 0, prefix.length);
    }

    /** Never throws: not reaching the server is an outcome. */
    public EndpointTlsProbeResult probe(String endpointXref, String host, int port) {
        return probe(endpointXref, host, port, null, false, null);
    }

    /**
     * One handshake with every address of the host, at most {@value #MAX_ADDRESSES}, to read the certificate each
     * serves; never throws. A server that refuses to show a certificate of {@code keyAlgorithm} is asked again for
     * any, so the one it does serve is reported.
     *
     * @param sni          the name to ask for when it is not the host, or null
     * @param keyAlgorithm {@code RSA} or {@code ECDSA}, for a server that holds one of each; otherwise any is taken
     */
    public EndpointTlsProbeResult probeCertificate(String endpointXref, String host, int port, String sni, String keyAlgorithm) {
        return probe(endpointXref, host, port, sni, true, keyAlgorithm);
    }

    /**
     * One handshake for a discovery scan, asking for {@code host} by SNI unless it is an address; never throws.
     *
     * @param startTls how to switch the connection to TLS first, or null when it starts with TLS
     */
    public TlsEndpointScan scan(String host, int port, StartTls startTls) {
        Instant checkedAt = now();
        EndpointTlsProbeResult.EndpointTlsProbeResultBuilder result = result(null, host, port, null, checkedAt);
        Contact contact = contact(result, host, port, null, System.nanoTime() + budgets.host().toNanos(), new Opening(startTls, true));
        if (contact.failure() != null) {
            return new TlsEndpointScan(contact.failure(), null, null, null);
        }
        Handshake first = contact.first();
        if (!first.completed()) {
            return new TlsEndpointScan(notCompleted(result, first), null, null, null);
        }
        NegotiatedGroup group = first.group();
        Boolean postQuantum;
        if (group != null && group.postQuantum()) {
            postQuantum = true;
        } else {
            // Only TLS 1.3 has hybrids, so an unread group leaves the answer open there and nowhere else.
            boolean unread = group == null && "TLSv1.3".equals(first.protocol());
            postQuantum = unread || !NamedGroupSupport.offers(HYBRID) ? null : Boolean.FALSE;
        }
        return new TlsEndpointScan(completed(result, first, contact.name(), checkedAt).build(), first.chain().getFirst(),
                group == null ? null : group.name(), postQuantum);
    }

    private EndpointTlsProbeResult probe(String endpointXref, String host, int port, String sni, boolean certificateOnly,
                                         String keyAlgorithm) {
        long hostDeadline = System.nanoTime() + budgets.host().toNanos();
        Instant checkedAt = now();
        EndpointTlsProbeResult.EndpointTlsProbeResultBuilder result = result(endpointXref, host, port, sni, checkedAt);
        if (certificateOnly) {
            Resolution resolution = resolve(result, host, port, sni);
            if (resolution.failure() != null) {
                return resolution.failure();
            }
            List<AddressLook> looks = lookAtEach(resolution.allowed().stream().distinct().limit(MAX_ADDRESSES).toList(), port,
                    resolution.name(), keyAlgorithm, hostDeadline);
            return certificates(result, looks, resolution.distinctAddresses() - looks.size(), resolution.name(), checkedAt);
        }
        Contact contact = contact(result, host, port, sni, hostDeadline, Opening.TLS);
        if (contact.failure() != null) {
            return contact.failure();
        }
        Handshake first = contact.first();
        InetSocketAddress at = contact.at();
        String name = contact.name();
        if (!first.completed()) {
            return first.refused() ? refused(result, first, at, name, hostDeadline) : notCompleted(result, first);
        }
        completed(result, first, name, checkedAt);
        List<Attempt> followUps = inParallel(List.of(
                () -> NamedGroupSupport.offers(HYBRID)
                        ? followUp(at, name, hostDeadline, TLS_13, List.of(HYBRID)) : Attempt.NOT_TESTED,
                () -> rawHybridFollowUp(at, name, hostDeadline),
                () -> {
                    Attempt jsse = followUp(at, name, hostDeadline, TLS_12, TLS12_GROUPS);
                    return jsse.reset() || jsse.followUp().getAcceptance() != Acceptance.REFUSED
                            ? jsse : rawFollowUp(at, name, hostDeadline, RawTlsHello.Version.TLS_1_2);
                },
                () -> rawFollowUp(at, name, hostDeadline, RawTlsHello.Version.LEGACY)));
        return result.pqKeyExchange(followUps.get(0).followUp().getAcceptance())
                .otherPqGroups(followUps.get(1).followUp().getAcceptance()).otherPqGroup(followUps.get(1).group())
                .tls12(followUps.get(2).followUp()).legacyTls(followUps.get(3).followUp()).build();
    }

    /**
     * The addresses of a host the agent may dial, the name to ask for, and how many distinct addresses it has; or the
     * {@code failure} that came before them.
     */
    private record Resolution(EndpointTlsProbeResult failure, String name, List<InetAddress> allowed, int distinctAddresses) {
        static Resolution failed(EndpointTlsProbeResult failure) {
            return new Resolution(failure, null, null, 0);
        }
    }

    /** Resolves {@code host} and keeps the addresses the policy allows. */
    private Resolution resolve(EndpointTlsProbeResult.EndpointTlsProbeResultBuilder result, String host, int port, String sni) {
        String dialed = bareHost(host);
        String name = sni == null ? dialed : bareHost(sni);
        if (dialed == null || name == null) {
            return Resolution.failed(failed(result, Outcome.NO_ADDRESS, "INVALID_HOST", "The host is empty"));
        }
        if (port < 1 || port > 65535) {
            return Resolution.failed(failed(result, Outcome.NOT_ALLOWED, "INVALID_PORT", "The port is not between 1 and 65535"));
        }

        InetAddress[] addresses;
        Future<InetAddress[]> lookup = RESOLVERS.submit(() -> resolver.resolve(dialed));
        try {
            addresses = lookup.get(budgets.firstHandshake().toNanos(), TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            lookup.cancel(true);
            return Resolution.failed(failed(result, Outcome.NO_ADDRESS, "RESOLUTION_TIMEOUT", "The name did not resolve in time"));
        } catch (InterruptedException e) {
            lookup.cancel(true);
            Thread.currentThread().interrupt();
            return Resolution.failed(failed(result, Outcome.NO_ADDRESS, "RESOLUTION_FAILED", "The name lookup was interrupted"));
        } catch (ExecutionException e) {
            if (e.getCause() instanceof UnknownHostException) {
                return Resolution.failed(failed(result, Outcome.NO_ADDRESS, "NAME_NOT_RESOLVED", "The name does not resolve"));
            }
            return Resolution.failed(failed(result, Outcome.NO_ADDRESS, "RESOLUTION_FAILED",
                    "The name could not be resolved: " + describe(e.getCause())));
        }
        if (addresses == null || addresses.length == 0) {
            return Resolution.failed(failed(result, Outcome.NO_ADDRESS, "NAME_NOT_RESOLVED", "The name has no address"));
        }
        List<InetAddress> allowed = new ArrayList<>();
        for (InetAddress address : addresses) {
            if (addressPolicy.test(address)) {
                allowed.add(address);
            }
        }
        if (allowed.isEmpty()) {
            return Resolution.failed(failed(result, Outcome.NOT_ALLOWED, "ADDRESS_NOT_ALLOWED",
                    "Every address of the host is the agent's own, link-local, unspecified, multicast or a cloud metadata address"));
        }
        return new Resolution(null, name, allowed, (int) Arrays.stream(addresses).distinct().count());
    }

    /** The first handshake with a host, or the {@code failure} that came before it. */
    private record Contact(EndpointTlsProbeResult failure, String name, InetSocketAddress at, Handshake first) {
        static Contact failed(EndpointTlsProbeResult failure) {
            return new Contact(failure, null, null, null);
        }
    }

    /** Resolves, checks and dials {@code host}, then runs the browser-like handshake. */
    private Contact contact(EndpointTlsProbeResult.EndpointTlsProbeResultBuilder result, String host, int port, String sni,
                            long hostDeadline, Opening opening) {
        Resolution resolution = resolve(result, host, port, sni);
        if (resolution.failure() != null) {
            return Contact.failed(resolution.failure());
        }
        String name = resolution.name();
        List<InetAddress> allowed = resolution.allowed();

        long firstDeadline = Math.min(System.nanoTime() + budgets.firstHandshake().toNanos(), hostDeadline);
        Socket raw = null;
        InetAddress reached = null;
        IOException connectError = null;
        for (int i = 0; i < allowed.size() && raw == null; i++) {
            long left = firstDeadline - System.nanoTime();
            if (left <= 0) {
                connectError = new SocketTimeoutException("No connection within the first handshake's budget");
                break;
            }
            // Shares what is left among the addresses not yet tried, so one silent address cannot spend it all.
            int timeout = (int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(left / (allowed.size() - i)));
            try {
                raw = connector.connect(new InetSocketAddress(allowed.get(i), port), timeout);
                reached = allowed.get(i);
            } catch (IOException e) {
                connectError = e;
            }
        }
        if (raw == null) {
            return Contact.failed(failed(result, Outcome.UNREACHABLE, connectErrorCode(connectError), describe(connectError)));
        }
        return new Contact(null, name, new InetSocketAddress(reached, port),
                handshake(raw, name, port, firstDeadline, TLS_12_13, browserGroups(), opening, ANY_KEY));
    }

    private EndpointTlsProbeResult notCompleted(EndpointTlsProbeResult.EndpointTlsProbeResultBuilder result, Handshake first) {
        return failed(result, Outcome.HANDSHAKE_FAILED, first.errorCode(), describe(first.error()));
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.SECONDS);
    }

    private static EndpointTlsProbeResult.EndpointTlsProbeResultBuilder result(String endpointXref, String host, int port,
                                                                               String sni, Instant checkedAt) {
        return EndpointTlsProbeResult.builder()
                .endpointXref(endpointXref).host(host).port(port).serverName(sni).checkedAt(checkedAt.toString());
    }

    private EndpointTlsProbeResult.EndpointTlsProbeResultBuilder completed(
            EndpointTlsProbeResult.EndpointTlsProbeResultBuilder result, Handshake first, String name, Instant checkedAt) {
        String sniName = serverName(name);
        return result.outcome(Outcome.HANDSHAKE_COMPLETED)
                .tlsVersion(versionName(first.protocol()))
                .cipherSuite(first.cipherSuite())
                .certificates(ChainInspector.describe(first.chain()))
                .chainTruncated(first.chain().size() > ChainInspector.MAX_CHAIN)
                .chainTrust(ChainInspector.judge(first.chain(), sniName == null ? name : sniName, checkedAt, trustAnchors.get()));
    }

    /** What one address showed; {@code handshake} is null when no connection was made, and {@code error} says why. */
    private record AddressLook(InetAddress address, Handshake handshake, IOException error) {

        /** An IPv6 address of a name seen by an agent without IPv6: true for every dual-stack name there. */
        boolean withoutNetwork() {
            return address instanceof Inet6Address && error != null && (error instanceof BindException
                    || String.valueOf(error.getMessage()).matches("(?i)network (is )?unreachable.*"));
        }

        boolean completed() {
            return handshake != null && handshake.completed();
        }

        AddressResult result() {
            if (!completed()) {
                return handshake == null
                        ? new AddressResult(address.getHostAddress(), Outcome.UNREACHABLE, connectErrorCode(error), null, null)
                        : new AddressResult(address.getHostAddress(), Outcome.HANDSHAKE_FAILED, handshake.errorCode(), null, null);
            }
            X509Certificate leaf = handshake.chain().getFirst();
            return new AddressResult(address.getHostAddress(), Outcome.HANDSHAKE_COMPLETED, null,
                    ChainInspector.fingerprint(leaf), leaf.getNotAfter().toInstant().toString());
        }
    }

    private List<AddressLook> lookAtEach(List<InetAddress> addresses, int port, String name, String keyAlgorithm, long hostDeadline) {
        List<Future<AddressLook>> running = new ArrayList<>();
        try (ExecutorService tasks = Executors.newVirtualThreadPerTaskExecutor()) {
            for (InetAddress address : addresses) {
                running.add(tasks.submit(() -> look(address, port, name, keyAlgorithm, hostDeadline)));
            }
        }
        List<AddressLook> looks = running.stream().map(Future::resultNow).toList();
        List<AddressLook> withNetwork = looks.stream().filter(look -> !look.withoutNetwork()).toList();
        return withNetwork.isEmpty() ? looks : withNetwork;
    }

    private AddressLook look(InetAddress address, int port, String name, String keyAlgorithm, long hostDeadline) {
        List<KeyOffer> offers = KEY_OFFERS.getOrDefault(String.valueOf(keyAlgorithm), List.of(ANY_KEY));
        try {
            Handshake handshake = null;
            for (int i = 0; i < offers.size() && (handshake == null || !handshake.completed() && handshake.refused()); i++) {
                handshake = connectAndShake(address, port, name, offers.get(i), hostDeadline);
            }
            return new AddressLook(address, handshake, null);
        } catch (IOException e) {
            return new AddressLook(address, null, e);
        }
    }

    private Handshake connectAndShake(InetAddress address, int port, String name, KeyOffer offer, long hostDeadline) throws IOException {
        long deadline = Math.min(System.nanoTime() + budgets.firstHandshake().toNanos(), hostDeadline);
        Socket raw = connector.connect(new InetSocketAddress(address, port), millisLeft(deadline));
        return handshake(raw, name, port, deadline, offer.protocols(), browserGroups(), Opening.TLS, offer);
    }

    /** The result's own fields are those of the first address that answered. */
    private EndpointTlsProbeResult certificates(EndpointTlsProbeResult.EndpointTlsProbeResultBuilder result,
                                                List<AddressLook> looks, int skipped, String name, Instant checkedAt) {
        result.addresses(looks.stream().map(AddressLook::result).toList()).addressesSkipped(skipped);
        AddressLook shown = looks.stream().filter(AddressLook::completed).findFirst().orElse(looks.getFirst());
        if (shown.completed()) {
            completed(result, shown.handshake(), name, checkedAt);
            return result.build();
        }
        AddressResult failure = shown.result();
        return failed(result, failure.getOutcome(), failure.getErrorCode(),
                describe(shown.handshake() == null ? shown.error() : shown.handshake().error()));
    }

    private static String connectErrorCode(IOException error) {
        return error instanceof SocketTimeoutException ? "CONNECT_TIMEOUT"
                : error instanceof ConnectException ? "CONNECTION_REFUSED"
                : error instanceof NoRouteToHostException ? "NO_ROUTE" : "CONNECT_FAILED";
    }

    private static List<String> browserGroups() {
        List<String> groups = new ArrayList<>();
        if (NamedGroupSupport.offers(HYBRID)) {
            groups.add(HYBRID);
        }
        groups.addAll(CLASSIC_GROUPS);
        return groups;
    }

    /**
     * A follow-up's answer, the hybrid group the server chose when one was asked about, and whether it was a
     * connection reset, which may only mean too many connections at once.
     */
    private record Attempt(FollowUp followUp, String group, boolean reset) {
        static final Attempt NOT_TESTED = new Attempt(new FollowUp(Acceptance.NOT_TESTED, null), false);

        Attempt(FollowUp followUp, boolean reset) {
            this(followUp, null, reset);
        }
    }

    /**
     * Runs the checks at once, each with its own budget, so a slow host does not run the last ones out of
     * time. A check the server reset is run again alone, and that answer stands.
     */
    private static List<Attempt> inParallel(List<Supplier<Attempt>> checks) {
        List<Future<Attempt>> running = new ArrayList<>();
        try (ExecutorService tasks = Executors.newVirtualThreadPerTaskExecutor()) {
            for (Supplier<Attempt> check : checks) {
                running.add(tasks.submit(check::get));
            }
        }
        List<Attempt> answers = new ArrayList<>();
        for (int i = 0; i < checks.size(); i++) {
            Attempt attempt = running.get(i).resultNow();
            answers.add(attempt.reset() ? checks.get(i).get() : attempt);
        }
        return answers;
    }

    /**
     * The first handshake was refused. The hand-built hellos tell a server that speaks TLS 1.2 only with
     * suites JSSE disables, or only TLS 1.0 or 1.1, from one that refuses everything.
     */
    private EndpointTlsProbeResult refused(EndpointTlsProbeResult.EndpointTlsProbeResultBuilder result, Handshake first,
                                           InetSocketAddress at, String name, long hostDeadline) {
        List<Attempt> followUps = inParallel(List.of(
                () -> rawFollowUp(at, name, hostDeadline, RawTlsHello.Version.TLS_1_2),
                () -> rawFollowUp(at, name, hostDeadline, RawTlsHello.Version.LEGACY)));
        FollowUp tls12 = followUps.get(0).followUp();
        FollowUp legacy = followUps.get(1).followUp();
        result.tls12(tls12).legacyTls(legacy);
        if (tls12.getAcceptance() == Acceptance.ACCEPTED) {
            return failed(result, Outcome.HANDSHAKE_FAILED, "CLIENT_SUITES_DISABLED",
                    "The server accepts TLS 1.2 only with suites this agent's Java runtime disables; it chose "
                            + tls12.getCipherSuite());
        }
        if (legacy.getAcceptance() == Acceptance.ACCEPTED) {
            return failed(result, Outcome.HANDSHAKE_FAILED, "LEGACY_TLS_ONLY",
                    "The server accepts only TLS 1.0 or 1.1; it chose " + legacy.getCipherSuite());
        }
        return failed(result, Outcome.HANDSHAKE_FAILED, "TLS_REFUSED", describe(first.error()));
    }

    /** A result for a probe that did not run or did not finish within its job's time. */
    public EndpointTlsProbeResult notProbed(String endpointXref, String host, int port, String errorCode, String errorMessage) {
        return failed(EndpointTlsProbeResult.builder()
                        .endpointXref(endpointXref).host(host).port(port)
                        .checkedAt(clock.instant().truncatedTo(ChronoUnit.SECONDS).toString()),
                Outcome.NOT_PROBED, errorCode, errorMessage);
    }

    private Attempt followUp(InetSocketAddress at, String name, long hostDeadline, String[] protocols, List<String> groups) {
        long deadline = Math.min(System.nanoTime() + budgets.followUp().toNanos(), hostDeadline);
        Socket raw = connectForFollowUp(at, deadline);
        if (raw == null) {
            return Attempt.NOT_TESTED;
        }
        Handshake handshake = handshake(raw, name, at.getPort(), deadline, protocols, groups, Opening.TLS, ANY_KEY);
        if (handshake.completed()) {
            return new Attempt(new FollowUp(Acceptance.ACCEPTED, handshake.cipherSuite()), false);
        }
        if (!handshake.timedOut() && refusedByServer(handshake.error())) {
            return new Attempt(new FollowUp(Acceptance.REFUSED, null), connectionReset(handshake.error()));
        }
        log.debug("TLS follow-up {} to {} not tested: {}", String.join(",", protocols), at, describe(handshake.error()));
        return Attempt.NOT_TESTED;
    }

    private Attempt rawFollowUp(InetSocketAddress at, String name, long hostDeadline, RawTlsHello.Version version) {
        return rawFollowUp(at, hostDeadline, (out, in) -> {
            out.write(RawTlsHello.clientHello(serverName(name), version));
            out.flush();
            RawTlsHello.Answer answer = RawTlsHello.read(in, version);
            return new Attempt(new FollowUp(answer.acceptance(), answer.cipherSuite()), false);
        });
    }

    private Attempt rawHybridFollowUp(InetSocketAddress at, String name, long hostDeadline) {
        byte[] hello;
        try {
            hello = RawHybridHello.clientHello(serverName(name), OTHER_HYBRIDS);
        } catch (GeneralSecurityException e) {
            log.debug("No key share for the ML-KEM hybrids: {}", e.getMessage());
            return Attempt.NOT_TESTED;
        }
        return rawFollowUp(at, hostDeadline, (out, in) -> {
            out.write(hello);
            out.flush();
            RawHybridHello.Answer answer = RawHybridHello.read(in, OTHER_HYBRIDS);
            return new Attempt(new FollowUp(answer.acceptance(), answer.cipherSuite()),
                    answer.group() == null ? null : answer.group().ianaName, false);
        });
    }

    @FunctionalInterface
    private interface Exchange {
        Attempt run(OutputStream out, InputStream in) throws IOException;
    }

    /** Sends one hand-built hello over a fresh connection and reads the first answer. */
    private Attempt rawFollowUp(InetSocketAddress at, long hostDeadline, Exchange exchange) {
        long deadline = Math.min(System.nanoTime() + budgets.followUp().toNanos(), hostDeadline);
        Socket raw = connectForFollowUp(at, deadline);
        if (raw == null) {
            return Attempt.NOT_TESTED;
        }
        AtomicBoolean expired = new AtomicBoolean();
        ScheduledFuture<?> alarm = closeAt(raw, deadline, expired);
        try {
            raw.setSoTimeout(millisLeft(deadline));
            return exchange.run(raw.getOutputStream(), raw.getInputStream());
        } catch (IOException e) {
            boolean refused = !expired.get() && !(e instanceof SocketTimeoutException) && refusedByServer(e);
            return refused ? new Attempt(new FollowUp(Acceptance.REFUSED, null), connectionReset(e)) : Attempt.NOT_TESTED;
        } finally {
            alarm.cancel(false);
            closeQuietly(raw);
        }
    }

    private Socket connectForFollowUp(InetSocketAddress at, long deadline) {
        long left = deadline - System.nanoTime();
        if (left < MIN_FOLLOW_UP_NANOS) {
            return null;
        }
        try {
            return connector.connect(at, (int) TimeUnit.NANOSECONDS.toMillis(left));
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * One handshake over {@code raw}, which it always closes. The version, suite and chain are captured
     * when the server's certificate arrives. A chain the JVM trusts for the name lets the handshake finish,
     * which proves the server holds the key; any other is refused there, so no connection to an unverified
     * server is ever completed, and its trust is judged afterwards so it is still reported.
     *
     * @param opening what to do before the ClientHello
     * @param offer   the kind of server key to ask for
     */
    private static Handshake handshake(Socket raw, String name, int port, long deadline, String[] protocols, List<String> groups,
                                       Opening opening, KeyOffer offer) {
        AtomicBoolean expired = new AtomicBoolean();
        ScheduledFuture<?> alarm = closeAt(raw, deadline, expired);
        RecordingSocket recording = opening.readGroup() && raw instanceof RecordingSocket socket ? socket : null;
        CaptureThenVerify capture = new CaptureThenVerify(recording);
        try {
            raw.setSoTimeout(millisLeft(deadline));
            if (opening.startTls() != null) {
                opening.startTls().negotiate(raw.getInputStream(), raw.getOutputStream());
            }
            if (recording != null) {
                recording.startRecording();
            }
            SSLContext context = SSLContext.getInstance("TLS");
            // A fresh context per handshake: its empty session cache rules out resuming an earlier session,
            // which would skip the certificates and the key exchange being measured.
            context.init(null, new TrustManager[] {capture}, null);
            SSLSocket ssl = (SSLSocket) context.getSocketFactory().createSocket(raw, name, port, true);
            SSLParameters parameters = ssl.getSSLParameters();
            parameters.setProtocols(protocols);
            parameters.setNamedGroups(groups.toArray(String[]::new));
            offer.applyTo(parameters);
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            String serverName = serverName(name);
            parameters.setServerNames(serverName == null ? List.of() : List.<SNIServerName>of(new SNIHostName(serverName)));
            ssl.setSSLParameters(parameters);
            ssl.startHandshake();
            return capture.captured != null ? capture.captured
                    : new Handshake(null, null, List.of(), null, new SSLException("the server presented no certificate"), false);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            // An alert after the server's certificate, such as one asking for a client certificate, comes
            // after the version and suite were chosen.
            if (capture.captured != null && (!capture.verified || alertReceived(e))) {
                return capture.captured;
            }
            return new Handshake(null, null, List.of(), null, e, expired.get() || e instanceof SocketTimeoutException);
        } finally {
            alarm.cancel(false);
            // Closing the TCP socket, not the TLS one, sends no close_notify after the handshake.
            closeQuietly(raw);
        }
    }

    /** What happens on a connection before its ClientHello, and whether the group the server chooses is read. */
    private record Opening(StartTls startTls, boolean readGroup) {
        static final Opening TLS = new Opening(null, false);
    }

    static boolean alertReceived(Throwable error) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (t instanceof SSLException && t.getMessage() != null && t.getMessage().contains("Received fatal alert")) {
                return true;
            }
        }
        return false;
    }

    static boolean connectionReset(Throwable error) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (t instanceof SocketException && t.getMessage() != null
                    && (t.getMessage().contains("Connection reset") || t.getMessage().contains("Broken pipe"))) {
                return true;
            }
        }
        return false;
    }

    private record Handshake(String protocol, String cipherSuite, List<X509Certificate> chain, NegotiatedGroup group,
                             Exception error, boolean timedOut) {
        boolean completed() {
            return protocol != null;
        }

        boolean refused() {
            return !timedOut && refusedByServer(error);
        }

        String errorCode() {
            if (error instanceof StartTls.RefusedException) {
                return "STARTTLS_REFUSED";
            }
            return timedOut ? "HANDSHAKE_TIMEOUT" : refused() ? "TLS_REFUSED" : "HANDSHAKE_ERROR";
        }
    }

    /**
     * Whether a handshake ended because the server sent an alert, closed the connection, or chose a
     * protocol version that was not offered. Anything else, such as a reply that is not TLS or a check on
     * our side, says nothing about what the server accepts.
     */
    static boolean refusedByServer(Throwable error) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (t instanceof EOFException) {
                return true;
            }
            String message = t.getMessage() == null ? "" : t.getMessage();
            if (t instanceof SSLException && (message.contains("Received fatal alert")
                    || message.contains("Remote host terminated")
                    || message.contains("is not accepted by client preferences"))) {
                return true;
            }
            if (t instanceof SocketException && (message.contains("Connection reset") || message.contains("Broken pipe"))) {
                return true;
            }
        }
        return false;
    }


    private static ScheduledFuture<?> closeAt(Socket socket, long deadline, AtomicBoolean expired) {
        return WATCHDOG.schedule(() -> {
            expired.set(true);
            closeQuietly(socket);
        }, Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
    }

    private static int millisLeft(long deadline) {
        return (int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()));
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException e) {
            // Nothing more to release.
        }
    }

    static Socket connectSocket(InetSocketAddress address, int timeoutMillis) throws IOException {
        Socket socket = new RecordingSocket();
        try {
            socket.connect(address, timeoutMillis);
            return socket;
        } catch (IOException e) {
            closeQuietly(socket);
            throw e;
        }
    }

    /** Lower case, without brackets around an IPv6 literal or a trailing dot; null when empty. */
    static String bareHost(String host) {
        if (host == null) {
            return null;
        }
        String bare = host.trim().toLowerCase(Locale.ROOT);
        if (bare.startsWith("[") && bare.endsWith("]")) {
            bare = bare.substring(1, bare.length() - 1);
        }
        if (bare.endsWith(".")) {
            bare = bare.substring(0, bare.length() - 1);
        }
        return bare.isEmpty() ? null : bare;
    }

    /** The SNI name, or null for an IP literal or a name SNI cannot carry. */
    private static String serverName(String name) {
        if (ChainInspector.ipLiteral(name) != null) {
            return null;
        }
        try {
            return new SNIHostName(name).getAsciiName();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String versionName(String protocol) {
        return switch (protocol) {
            case "TLSv1.3" -> "TLS 1.3";
            case "TLSv1.2" -> "TLS 1.2";
            case "TLSv1.1" -> "TLS 1.1";
            case "TLSv1" -> "TLS 1.0";
            default -> protocol;
        };
    }

    private static EndpointTlsProbeResult failed(EndpointTlsProbeResult.EndpointTlsProbeResultBuilder result,
                                                 Outcome outcome, String errorCode, String errorMessage) {
        return result.outcome(outcome).errorCode(errorCode).errorMessage(bounded(errorMessage)).build();
    }

    private static String describe(Throwable error) {
        if (error == null) {
            return null;
        }
        return error.getMessage() == null ? error.getClass().getSimpleName() : error.getMessage();
    }

    private static String bounded(String message) {
        if (message == null) {
            return null;
        }
        String clean = message.replaceAll("\\p{Cntrl}", " ").strip();
        return clean.length() > MAX_ERROR_MESSAGE ? clean.substring(0, MAX_ERROR_MESSAGE) : clean;
    }

    /**
     * Captures the server's version, suite and chain when its certificate arrives, then hands the chain to
     * the JVM's default trust manager, whose refusal ends the handshake there.
     */
    private static final class CaptureThenVerify extends X509ExtendedTrustManager {
        private final RecordingSocket recording;
        volatile Handshake captured;
        volatile boolean verified;

        /** @param recording where to read the group from, or null to leave it out */
        CaptureThenVerify(RecordingSocket recording) {
            this.recording = recording;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            capture(chain, socket instanceof SSLSocket ssl ? ssl.getHandshakeSession() : null);
            JvmTrust.MANAGER.checkServerTrusted(chain, authType, socket);
            verified = true;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            capture(chain, engine == null ? null : engine.getHandshakeSession());
            JvmTrust.MANAGER.checkServerTrusted(chain, authType, engine);
            verified = true;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("a server chain is checked with its connection");
        }

        private void capture(X509Certificate[] chain, SSLSession session) {
            if (session != null && chain != null) {
                captured = new Handshake(session.getProtocol(), session.getCipherSuite(), List.of(chain), group(session), null, false);
            }
        }

        private NegotiatedGroup group(SSLSession session) {
            try {
                return recording == null ? null
                        : NegotiatedGroup.read(recording.recorded(), session.getProtocol(), session.getCipherSuite());
            } catch (IOException e) {
                return null;
            }
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            throw new CertificateException("the probe is a client");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            throw new CertificateException("the probe is a client");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("the probe is a client");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    /** The JVM's default trust manager, loaded once. */
    private static final class JvmTrust {
        static final X509ExtendedTrustManager MANAGER = load();

        private static X509ExtendedTrustManager load() {
            try {
                TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                factory.init((KeyStore) null);
                for (TrustManager manager : factory.getTrustManagers()) {
                    if (manager instanceof X509ExtendedTrustManager x509) {
                        return x509;
                    }
                }
                throw new IllegalStateException("The JVM has no X.509 trust manager");
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("The JVM trust store could not be read", e);
            }
        }
    }

    /**
     * The JDK's own roots and the JVM default trust store's, loaded once. When the JDK's own store cannot be
     * read the effective store stands in for it, so a public chain is never reported as PRIVATE_CA.
     */
    static final class JvmTrustAnchors implements Supplier<ChainInspector.Anchors> {
        private final Path builtInStore;
        private final Supplier<Set<TrustAnchor>> effectiveStore;
        private volatile ChainInspector.Anchors anchors;

        JvmTrustAnchors() {
            this(Path.of(System.getProperty("java.home"), "lib", "security", "cacerts"), JvmTrustAnchors::effective);
        }

        JvmTrustAnchors(Path builtInStore, Supplier<Set<TrustAnchor>> effectiveStore) {
            this.builtInStore = builtInStore;
            this.effectiveStore = effectiveStore;
        }

        @Override
        public ChainInspector.Anchors get() {
            ChainInspector.Anchors loaded = anchors;
            if (loaded == null) {
                Set<TrustAnchor> effective = effectiveStore.get();
                Set<TrustAnchor> builtIn = builtIn(builtInStore);
                loaded = new ChainInspector.Anchors(builtIn == null ? effective : builtIn, effective);
                anchors = loaded;
            }
            return loaded;
        }

        /** Null when the store cannot be read. */
        private static Set<TrustAnchor> builtIn(Path store) {
            Set<TrustAnchor> loaded = new HashSet<>();
            try {
                KeyStore keyStore = KeyStore.getInstance(store.toFile(), (char[]) null);
                for (String alias : Collections.list(keyStore.aliases())) {
                    if (keyStore.getCertificate(alias) instanceof X509Certificate root) {
                        loaded.add(new TrustAnchor(root, null));
                    }
                }
            } catch (GeneralSecurityException | IOException | IllegalArgumentException e) {
                log.warn("The JDK's own trust store could not be read; endpoint chains the JVM trusts will show TRUSTED, "
                        + "including those from added private roots: {}", e.getMessage());
                return null;
            }
            return Set.copyOf(loaded);
        }

        private static Set<TrustAnchor> effective() {
            Set<TrustAnchor> loaded = new HashSet<>();
            try {
                TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                factory.init((KeyStore) null);
                for (TrustManager manager : factory.getTrustManagers()) {
                    if (manager instanceof X509TrustManager x509) {
                        for (X509Certificate issuer : x509.getAcceptedIssuers()) {
                            loaded.add(new TrustAnchor(issuer, null));
                        }
                    }
                }
            } catch (GeneralSecurityException e) {
                log.warn("The JVM trust store could not be read; endpoint chains will show UNKNOWN_ISSUER: {}", e.getMessage());
            }
            return Set.copyOf(loaded);
        }
    }
}
