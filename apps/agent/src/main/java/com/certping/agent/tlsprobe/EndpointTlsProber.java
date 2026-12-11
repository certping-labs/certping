// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import com.certping.agent.model.message.EndpointTlsProbeResult;
import com.certping.agent.model.message.EndpointTlsProbeResult.Acceptance;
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
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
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
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Opens a few TLS handshakes with one host and reports what they showed. The first is browser-like: TLS 1.2
 * or 1.3, offering X25519MLKEM768, x25519, secp256r1 and secp384r1, and gives the version, the suite and
 * the certificates. Only if it completes do the follow-ups run, one after another, at the address it
 * reached: X25519MLKEM768 alone over TLS 1.3 (JSSE cannot say which group a handshake used, so this is
 * how the hybrid is proven), the two other ML-KEM hybrids alone, TLS 1.2 alone, and TLS 1.0 and 1.1
 * alone. Nothing is sent after a handshake. Safe for concurrent use.
 */
@Slf4j
public class EndpointTlsProber {

    static final String HYBRID = "X25519MLKEM768";
    static final List<String> OTHER_HYBRIDS = List.of("SecP256r1MLKEM768", "SecP384r1MLKEM1024");
    static final List<String> CLASSIC_GROUPS = List.of("x25519", "secp256r1", "secp384r1");
    /** Includes the FFDHE groups so the JDK still offers its DHE suites. */
    static final List<String> TLS12_GROUPS = List.of(
            "x25519", "secp256r1", "secp384r1", "secp521r1", "ffdhe2048", "ffdhe3072", "ffdhe4096");
    static final int MAX_ERROR_MESSAGE = 300;
    /** A follow-up with less time left than this is not started. */
    private static final long MIN_FOLLOW_UP_NANOS = TimeUnit.MILLISECONDS.toNanos(200);

    private static final String[] TLS_12_13 = {"TLSv1.3", "TLSv1.2"};
    private static final String[] TLS_13 = {"TLSv1.3"};
    private static final String[] TLS_12 = {"TLSv1.2"};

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

    private final Clock clock;
    private final Resolver resolver;
    private final Connector connector;
    private final Predicate<InetAddress> addressPolicy;
    private final Supplier<Set<TrustAnchor>> trustAnchors;
    private final Budgets budgets;

    /** Probes over the JVM's resolver, refusing local-only addresses, judging trust against the JVM's default trust store. */
    public EndpointTlsProber(Clock clock) {
        this(clock, InetAddress::getAllByName, EndpointTlsProber::connectSocket, EndpointTlsProber::dialable,
                new JvmTrustAnchors(), Budgets.DEFAULT);
    }

    EndpointTlsProber(Clock clock, Resolver resolver, Connector connector, Predicate<InetAddress> addressPolicy,
                      Supplier<Set<TrustAnchor>> trustAnchors, Budgets budgets) {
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
     * Private ranges are dialed: the agent runs in the customer's network to reach internal hosts. Only
     * addresses that would reach the agent's own machine or no host at all are refused, which also keeps
     * a job away from link-local cloud metadata endpoints.
     */
    static boolean dialable(InetAddress address) {
        return !(address.isLoopbackAddress() || address.isLinkLocalAddress() || address.isAnyLocalAddress()
                || address.isMulticastAddress());
    }

    /** Never throws: not reaching the server is an outcome. */
    public EndpointTlsProbeResult probe(String endpointXref, String host, int port) {
        long hostDeadline = System.nanoTime() + budgets.host().toNanos();
        Instant checkedAt = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        EndpointTlsProbeResult.EndpointTlsProbeResultBuilder result = EndpointTlsProbeResult.builder()
                .endpointXref(endpointXref).host(host).port(port).checkedAt(checkedAt.toString());
        String name = bareHost(host);
        if (name == null) {
            return failed(result, Outcome.NO_ADDRESS, "INVALID_HOST", "The host is empty");
        }
        if (port < 1 || port > 65535) {
            return failed(result, Outcome.NOT_ALLOWED, "INVALID_PORT", "The port is not between 1 and 65535");
        }

        InetAddress[] addresses;
        try {
            addresses = resolver.resolve(name);
        } catch (UnknownHostException e) {
            return failed(result, Outcome.NO_ADDRESS, "NAME_NOT_RESOLVED", "The name does not resolve");
        } catch (IOException | RuntimeException e) {
            return failed(result, Outcome.NO_ADDRESS, "RESOLUTION_FAILED", "The name could not be resolved: " + e.getMessage());
        }
        if (addresses == null || addresses.length == 0) {
            return failed(result, Outcome.NO_ADDRESS, "NAME_NOT_RESOLVED", "The name has no address");
        }
        List<InetAddress> allowed = new ArrayList<>();
        for (InetAddress address : addresses) {
            if (addressPolicy.test(address)) {
                allowed.add(address);
            }
        }
        if (allowed.isEmpty()) {
            return failed(result, Outcome.NOT_ALLOWED, "ADDRESS_NOT_ALLOWED",
                    "Every address of the host is loopback, link-local, unspecified or multicast");
        }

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
            String code = connectError instanceof SocketTimeoutException ? "CONNECT_TIMEOUT"
                    : connectError instanceof ConnectException ? "CONNECTION_REFUSED" : "CONNECT_FAILED";
            return failed(result, Outcome.UNREACHABLE, code, describe(connectError));
        }

        List<String> firstGroups = new ArrayList<>();
        if (NamedGroupSupport.offers(HYBRID)) {
            firstGroups.add(HYBRID);
        }
        firstGroups.addAll(CLASSIC_GROUPS);
        Handshake first = handshake(raw, name, port, firstDeadline, TLS_12_13, firstGroups);
        if (!first.completed()) {
            String code = first.timedOut() ? "HANDSHAKE_TIMEOUT"
                    : refusedByServer(first.error()) ? "TLS_REFUSED" : "HANDSHAKE_ERROR";
            return failed(result, Outcome.HANDSHAKE_FAILED, code, describe(first.error()));
        }

        InetSocketAddress at = new InetSocketAddress(reached, port);
        result.outcome(Outcome.HANDSHAKE_COMPLETED)
                .tlsVersion(versionName(first.protocol()))
                .cipherSuite(first.cipherSuite())
                .certificates(ChainInspector.describe(first.chain()))
                .chainTruncated(first.chain().size() > ChainInspector.MAX_CHAIN)
                .chainTrust(ChainInspector.judge(first.chain(), name, checkedAt, trustAnchors.get()));

        result.pqKeyExchange(NamedGroupSupport.offers(HYBRID)
                ? followUp(at, name, hostDeadline, TLS_13, List.of(HYBRID)).getAcceptance()
                : Acceptance.NOT_TESTED);
        List<String> otherHybrids = OTHER_HYBRIDS.stream().filter(NamedGroupSupport::offers).toList();
        result.otherPqGroups(otherHybrids.isEmpty()
                ? Acceptance.NOT_TESTED
                : followUp(at, name, hostDeadline, TLS_13, otherHybrids).getAcceptance());
        result.tls12(followUp(at, name, hostDeadline, TLS_12, TLS12_GROUPS));
        result.legacyTls(legacyFollowUp(at, name, hostDeadline));
        return result.build();
    }

    /** A result for a probe that did not run or did not finish within its job's time. */
    public EndpointTlsProbeResult notProbed(String endpointXref, String host, int port, String errorCode, String errorMessage) {
        return failed(EndpointTlsProbeResult.builder()
                        .endpointXref(endpointXref).host(host).port(port)
                        .checkedAt(clock.instant().truncatedTo(ChronoUnit.SECONDS).toString()),
                Outcome.UNREACHABLE, errorCode, errorMessage);
    }

    private FollowUp followUp(InetSocketAddress at, String name, long hostDeadline, String[] protocols, List<String> groups) {
        long deadline = Math.min(System.nanoTime() + budgets.followUp().toNanos(), hostDeadline);
        Socket raw = connectForFollowUp(at, deadline);
        if (raw == null) {
            return new FollowUp(Acceptance.NOT_TESTED, null);
        }
        Handshake handshake = handshake(raw, name, at.getPort(), deadline, protocols, groups);
        if (handshake.completed()) {
            return new FollowUp(Acceptance.ACCEPTED, handshake.cipherSuite());
        }
        if (!handshake.timedOut() && refusedByServer(handshake.error())) {
            return new FollowUp(Acceptance.REFUSED, null);
        }
        log.debug("TLS follow-up {} to {} not tested: {}", String.join(",", protocols), at, describe(handshake.error()));
        return new FollowUp(Acceptance.NOT_TESTED, null);
    }

    private FollowUp legacyFollowUp(InetSocketAddress at, String name, long hostDeadline) {
        long deadline = Math.min(System.nanoTime() + budgets.followUp().toNanos(), hostDeadline);
        Socket raw = connectForFollowUp(at, deadline);
        if (raw == null) {
            return new FollowUp(Acceptance.NOT_TESTED, null);
        }
        AtomicBoolean expired = new AtomicBoolean();
        ScheduledFuture<?> alarm = closeAt(raw, deadline, expired);
        try {
            raw.setSoTimeout(millisLeft(deadline));
            raw.getOutputStream().write(LegacyTlsHello.clientHello(serverName(name)));
            raw.getOutputStream().flush();
            LegacyTlsHello.Answer answer = LegacyTlsHello.read(raw.getInputStream());
            return new FollowUp(answer.acceptance(), answer.cipherSuite());
        } catch (IOException e) {
            boolean refused = !expired.get() && !(e instanceof SocketTimeoutException) && refusedByServer(e);
            return new FollowUp(refused ? Acceptance.REFUSED : Acceptance.NOT_TESTED, null);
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
     * One handshake over {@code raw}, which it always closes. It stops at the server's certificate: the
     * version, suite and chain are captured there and the handshake is aborted, so no connection to an
     * unverified server is ever completed; trust is judged afterwards, so an untrusted chain is still
     * reported.
     */
    private static Handshake handshake(Socket raw, String name, int port, long deadline, String[] protocols, List<String> groups) {
        AtomicBoolean expired = new AtomicBoolean();
        ScheduledFuture<?> alarm = closeAt(raw, deadline, expired);
        CaptureAndAbort capture = new CaptureAndAbort();
        try {
            raw.setSoTimeout(millisLeft(deadline));
            SSLContext context = SSLContext.getInstance("TLS");
            // A fresh context per handshake: its empty session cache rules out resuming an earlier session,
            // which would skip the certificates and the key exchange being measured.
            context.init(null, new TrustManager[] {capture}, null);
            SSLSocket ssl = (SSLSocket) context.getSocketFactory().createSocket(raw, name, port, true);
            SSLParameters parameters = ssl.getSSLParameters();
            parameters.setProtocols(protocols);
            parameters.setNamedGroups(groups.toArray(String[]::new));
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            String serverName = serverName(name);
            parameters.setServerNames(serverName == null ? List.of() : List.<SNIServerName>of(new SNIHostName(serverName)));
            ssl.setSSLParameters(parameters);
            ssl.startHandshake();
            return new Handshake(null, null, List.of(), new SSLException("the handshake was not stopped at the certificate"), false);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            if (capture.captured != null) {
                return capture.captured;
            }
            return new Handshake(null, null, List.of(), e, expired.get() || e instanceof SocketTimeoutException);
        } finally {
            alarm.cancel(false);
            // Closing the TCP socket, not the TLS one, sends no close_notify after the handshake.
            closeQuietly(raw);
        }
    }

    private record Handshake(String protocol, String cipherSuite, List<X509Certificate> chain, Exception error, boolean timedOut) {
        boolean completed() {
            return protocol != null;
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
        Socket socket = new Socket();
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
     * Captures the server's version, suite and chain when its certificate arrives, then refuses it, which
     * ends the handshake there. It never accepts a chain.
     */
    private static final class CaptureAndAbort extends X509ExtendedTrustManager {
        volatile Handshake captured;

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            SSLSession session = socket instanceof SSLSocket ssl ? ssl.getHandshakeSession() : null;
            throw capture(chain, session);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            throw capture(chain, engine == null ? null : engine.getHandshakeSession());
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw capture(chain, null);
        }

        private CertificateException capture(X509Certificate[] chain, SSLSession session) {
            if (session != null && chain != null) {
                captured = new Handshake(session.getProtocol(), session.getCipherSuite(), List.of(chain), null, false);
            }
            return new CertificateException("probe stops at the server certificate");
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

    /** The JVM default trust store's certificates, loaded once. */
    private static final class JvmTrustAnchors implements Supplier<Set<TrustAnchor>> {
        private volatile Set<TrustAnchor> anchors;

        @Override
        public Set<TrustAnchor> get() {
            Set<TrustAnchor> loaded = anchors;
            if (loaded == null) {
                loaded = load();
                anchors = loaded;
            }
            return loaded;
        }

        private static Set<TrustAnchor> load() {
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
