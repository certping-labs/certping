// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import com.certping.agent.model.message.EndpointTlsProbeResult.ChainTrust;
import com.certping.agent.model.message.EndpointTlsProbeResult.Outcome;
import com.certping.agent.tlsprobe.TestTls.Identity;
import com.certping.agent.tlsprobe.TestTls.RawServer;
import com.certping.agent.tlsprobe.TestTls.TlsServer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.NoRouteToHostException;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.security.cert.TrustAnchor;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** The discovery scan of one endpoint: the leaf, the negotiated group, and STARTTLS before the handshake. */
class EndpointTlsScanTest {

    private static final String[] TLS_12 = {"TLSv1.2"};
    private static final String[] TLS_12_13 = {"TLSv1.3", "TLSv1.2"};

    private static Identity ca;
    private static Identity mail;

    @BeforeAll
    static void identities() throws Exception {
        ca = TestTls.ca("Scan Test CA");
        mail = TestTls.leaf(ca, "mail.example.test");
    }

    private static EndpointTlsProber prober() {
        return new EndpointTlsProber(Clock.systemUTC(), host -> new InetAddress[] {InetAddress.getLoopbackAddress()},
                EndpointTlsProber::connectSocket, address -> true,
                () -> ChainInspector.Anchors.only(Set.of(new TrustAnchor(ca.chain()[0], null))),
                new EndpointTlsProber.Budgets(Duration.ofSeconds(2), Duration.ofSeconds(1), Duration.ofSeconds(4)));
    }

    @Test
    void reportsTheHybridGroupTheServerChose() throws Exception {
        assumeTrue(NamedGroupSupport.offers(EndpointTlsProber.HYBRID), "this runtime does not offer X25519MLKEM768");
        try (TlsServer server = new TlsServer(mail, TLS_12_13, "X25519MLKEM768", "x25519")) {
            TlsEndpointScan scan = prober().scan("mail.example.test", server.port(), null);

            assertThat(scan.result().getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
            assertThat(scan.result().getTlsVersion()).isEqualTo("TLS 1.3");
            assertThat(scan.result().getChainTrust()).isEqualTo(ChainTrust.TRUSTED);
            assertThat(scan.leaf()).isEqualTo(mail.chain()[0]);
            assertThat(scan.keyExchangeGroup()).isEqualTo("X25519MLKEM768");
            assertThat(scan.postQuantumKeyExchange()).isTrue();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"x25519", "secp256r1", "secp384r1"})
    void reportsAClassicalGroupOverTls13(String group) throws Exception {
        try (TlsServer server = new TlsServer(mail, TLS_12_13, group)) {
            TlsEndpointScan scan = prober().scan("mail.example.test", server.port(), null);

            assertThat(scan.keyExchangeGroup()).isEqualTo(group);
            assertThat(scan.postQuantumKeyExchange())
                    .isEqualTo(NamedGroupSupport.offers(EndpointTlsProber.HYBRID) ? Boolean.FALSE : null);
        }
    }

    /** Over TLS 1.2 the group comes after the certificate, which the JVM does not trust here. */
    @Test
    void reportsTheGroupOverTls12() throws Exception {
        try (TlsServer server = new TlsServer(mail, TLS_12, "secp384r1")) {
            TlsEndpointScan scan = prober().scan("mail.example.test", server.port(), null);

            assertThat(scan.result().getTlsVersion()).isEqualTo("TLS 1.2");
            assertThat(scan.keyExchangeGroup()).isEqualTo("secp384r1");
        }
    }

    @Test
    void upgradesSmtpWithStartTlsAndSendsTheServerName() throws Exception {
        List<String> commands = new CopyOnWriteArrayList<>();
        List<String> names = new CopyOnWriteArrayList<>();
        try (RawServer server = new RawServer(socket -> {
            say(socket, "220-mail.example.test ESMTP\r\n220 ready\r\n");
            commands.add(line(socket));
            say(socket, "250-mail.example.test\r\n250-SIZE 1000\r\n250-STARTTLS\r\n250 HELP\r\n");
            commands.add(line(socket));
            say(socket, "220 go ahead\r\n");
            tls(socket, mail, names);
        })) {
            TlsEndpointScan scan = prober().scan("mail.example.test", server.port(), StartTls.SMTP);

            assertThat(scan.result().getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
            assertThat(scan.leaf()).isEqualTo(mail.chain()[0]);
            assertThat(scan.keyExchangeGroup()).isNotNull();
            assertThat(commands).containsExactly("EHLO certping.invalid", "STARTTLS");
            assertThat(names).containsExactly("mail.example.test");
        }
    }

    @Test
    void upgradesImapWithStartTls() throws Exception {
        List<String> commands = new CopyOnWriteArrayList<>();
        try (RawServer server = new RawServer(socket -> {
            say(socket, "* OK IMAP4rev1 ready\r\n");
            commands.add(line(socket));
            say(socket, "* CAPABILITY IMAP4rev1\r\na1 OK begin\r\n");
            tls(socket, mail, new CopyOnWriteArrayList<>());
        })) {
            TlsEndpointScan scan = prober().scan("mail.example.test", server.port(), StartTls.IMAP);

            assertThat(scan.leaf()).isEqualTo(mail.chain()[0]);
            assertThat(commands).containsExactly("a1 STARTTLS");
        }
    }

    @Test
    void anSmtpServerWithoutStartTlsIsNotSentTheCommand() throws Exception {
        List<String> commands = new CopyOnWriteArrayList<>();
        try (RawServer server = new RawServer(socket -> {
            say(socket, "220 ready\r\n");
            commands.add(line(socket));
            say(socket, "250 secret-banner\r\n");
            commands.add(String.valueOf(line(socket)));
        })) {
            TlsEndpointScan scan = prober().scan("mail.example.test", server.port(), StartTls.SMTP);

            assertThat(scan.result().getOutcome()).isEqualTo(Outcome.HANDSHAKE_FAILED);
            assertThat(scan.result().getErrorCode()).isEqualTo("STARTTLS_REFUSED");
            assertThat(scan.result().getErrorMessage()).doesNotContain("secret-banner");
            assertThat(scan.leaf()).isNull();
            assertThat(commands).doesNotContain("STARTTLS");
        }
    }

    @Test
    void anImapServerThatRefusesStartTlsIsReported() throws Exception {
        try (RawServer server = new RawServer(socket -> {
            say(socket, "* OK ready\r\n");
            line(socket);
            say(socket, "a1 BAD unknown command\r\n");
        })) {
            assertThat(prober().scan("mail.example.test", server.port(), StartTls.IMAP).result().getErrorCode())
                    .isEqualTo("STARTTLS_REFUSED");
        }
    }

    /** A server that never ends its greeting is given up at the size cap, not when it runs out of bytes. */
    @Test
    void anEndlessStartTlsReplyIsCutOff() throws Exception {
        AtomicInteger sent = new AtomicInteger();
        try (RawServer server = new RawServer(socket -> {
            byte[] block = "220-padding padding padding padding\r\n".repeat(100).getBytes(StandardCharsets.US_ASCII);
            try {
                while (sent.get() < 200_000_000) {
                    socket.getOutputStream().write(block);
                    sent.addAndGet(block.length);
                }
            } catch (IOException e) {
                // The probe hung up.
            }
        })) {
            TlsEndpointScan scan = prober().scan("mail.example.test", server.port(), StartTls.SMTP);

            assertThat(scan.result().getErrorCode()).isEqualTo("STARTTLS_REFUSED");
            assertThat(sent.get()).isLessThan(20_000_000);
        }
    }

    @Test
    void aSilentStartTlsServerTimesOut() throws Exception {
        try (RawServer server = new RawServer(EndpointTlsScanTest::line)) {
            assertThat(prober().scan("mail.example.test", server.port(), StartTls.SMTP).result().getErrorCode())
                    .isEqualTo("HANDSHAKE_TIMEOUT");
        }
    }

    @Test
    void aServerWithoutTlsHasNoLeaf() throws Exception {
        try (RawServer server = new RawServer(socket -> say(socket, "HTTP/1.1 400 Bad Request\r\n\r\n"))) {
            TlsEndpointScan scan = prober().scan("mail.example.test", server.port(), null);

            assertThat(scan.result().getOutcome()).isEqualTo(Outcome.HANDSHAKE_FAILED);
            assertThat(scan.leaf()).isNull();
            assertThat(scan.keyExchangeGroup()).isNull();
        }
    }

    /** A name that resolves to the agent itself is refused after the lookup, before any connection. */
    @Test
    void aNameResolvingToLoopbackIsNotDialled() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        EndpointTlsProber real = new EndpointTlsProber(Clock.systemUTC(),
                host -> new InetAddress[] {InetAddress.getLoopbackAddress(), InetAddress.ofLiteral("169.254.169.254"),
                        InetAddress.ofLiteral("168.63.129.16"), InetAddress.ofLiteral("fd00:ec2::23"),
                        InetAddress.ofLiteral("fd20:ce::254")},
                (address, timeout) -> {
                    connections.incrementAndGet();
                    throw new IOException("dialled " + address);
                }, EndpointTlsProber::dialable, () -> ChainInspector.Anchors.only(Set.of()), EndpointTlsProber.Budgets.DEFAULT);

        TlsEndpointScan scan = real.scan("rebind.example.test", 443, null);

        assertThat(scan.result().getOutcome()).isEqualTo(Outcome.NOT_ALLOWED);
        assertThat(connections).hasValue(0);
    }

    /** Nothing at the address is told apart from an agent that cannot open a connection at all. */
    @Test
    void anUnreachableHostAndAnAgentWithoutSocketsHaveDifferentCodes() {
        assertThat(connectFailure(new NoRouteToHostException("No route to host"))).isEqualTo("NO_ROUTE");
        assertThat(connectFailure(new SocketException("Too many open files"))).isEqualTo("CONNECT_FAILED");
    }

    private static String connectFailure(IOException error) {
        return new EndpointTlsProber(Clock.systemUTC(), host -> new InetAddress[] {InetAddress.ofLiteral("192.0.2.1")},
                (address, timeout) -> {
                    throw error;
                }, EndpointTlsProber::dialable, () -> ChainInspector.Anchors.only(Set.of()), EndpointTlsProber.Budgets.DEFAULT)
                .scan("one.example.test", 443, null).result().getErrorCode();
    }

    private static void say(Socket socket, String text) {
        try {
            OutputStream out = socket.getOutputStream();
            out.write(text.getBytes(StandardCharsets.US_ASCII));
            out.flush();
        } catch (IOException e) {
            // The probe hung up.
        }
    }

    /** One line, read a byte at a time so nothing of the TLS handshake is taken; null at the end of the stream. */
    private static String line(Socket socket) {
        try {
            StringBuilder line = new StringBuilder();
            int b;
            while ((b = socket.getInputStream().read()) != '\n') {
                if (b < 0) {
                    return null;
                }
                line.append((char) b);
            }
            return line.toString().strip();
        } catch (IOException e) {
            return null;
        }
    }

    /** Serves {@code identity} over the connection and adds the server name the client asked for to {@code names}. */
    private static void tls(Socket socket, Identity identity, List<String> names) {
        try {
            SSLSocket ssl = (SSLSocket) TestTls.context(identity).getSocketFactory()
                    .createSocket(socket, null, socket.getPort(), false);
            ssl.setUseClientMode(false);
            SSLParameters parameters = ssl.getSSLParameters();
            parameters.setSNIMatchers(List.of(new SNIMatcher(0) {
                @Override
                public boolean matches(SNIServerName name) {
                    names.add(new String(name.getEncoded(), StandardCharsets.US_ASCII));
                    return true;
                }
            }));
            ssl.setSSLParameters(parameters);
            ssl.startHandshake();
        } catch (Exception e) {
            // The probe ends the handshake at a certificate the JVM does not trust.
        }
    }
}
