// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import com.certping.agent.model.message.EndpointTlsProbeResult.Acceptance;
import com.certping.agent.model.message.EndpointTlsProbeResult;
import com.certping.agent.tlsprobe.TestTls.RawServer;
import com.certping.agent.tlsprobe.TestTls.TlsServer;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class RawTlsHelloTest {

    @Test
    void theClientHelloIsAWellFormedRecord() {
        byte[] hello = RawTlsHello.clientHello("intranet.corp", RawTlsHello.Version.LEGACY);

        assertThat(hello[0]).isEqualTo((byte) 0x16);
        assertThat(((hello[3] & 0xFF) << 8 | (hello[4] & 0xFF))).isEqualTo(hello.length - 5);
        assertThat(hello[9]).isEqualTo((byte) 0x03);
        assertThat(hello[10]).isEqualTo((byte) 0x02);
        assertThat(new String(hello, StandardCharsets.US_ASCII)).contains("intranet.corp");
        assertThat(NamedGroupSupport.supportedGroups(ByteBuffer.wrap(hello))).containsExactlyInAnyOrder(0x001D, 0x0017, 0x0018);
    }

    @Test
    void aServerHelloForTls11IsAccepted() throws IOException {
        RawTlsHello.Answer answer = RawTlsHello.read(stream(serverHello(0x0302, 0xC013)), RawTlsHello.Version.LEGACY);

        assertThat(answer.acceptance()).isEqualTo(Acceptance.ACCEPTED);
        assertThat(answer.cipherSuite()).isEqualTo("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA");
    }

    @Test
    void aServerHelloSplitAcrossRecordsIsRead() throws IOException {
        byte[] record = serverHello(0x0301, 0x002F);
        byte[] body = java.util.Arrays.copyOfRange(record, 5, record.length);
        ByteArrayOutputStream split = new ByteArrayOutputStream();
        split.writeBytes(header(22, 10));
        split.write(body, 0, 10);
        split.writeBytes(header(22, body.length - 10));
        split.write(body, 10, body.length - 10);

        RawTlsHello.Answer answer = RawTlsHello.read(new ByteArrayInputStream(split.toByteArray()), RawTlsHello.Version.LEGACY);

        assertThat(answer.acceptance()).isEqualTo(Acceptance.ACCEPTED);
        assertThat(answer.cipherSuite()).isEqualTo("TLS_RSA_WITH_AES_128_CBC_SHA");
    }

    @Test
    void aServerHelloForTls12IsARefusal() throws IOException {
        assertThat(RawTlsHello.read(stream(serverHello(0x0303, 0xC02F)), RawTlsHello.Version.LEGACY).acceptance()).isEqualTo(Acceptance.REFUSED);
    }

    @Test
    void aTls12HelloIsAcceptedOnlyForATls12ServerHello() throws IOException {
        byte[] hello = RawTlsHello.clientHello("intranet.corp", RawTlsHello.Version.TLS_1_2);
        assertThat(hello[9]).isEqualTo((byte) 0x03);
        assertThat(hello[10]).isEqualTo((byte) 0x03);

        RawTlsHello.Answer answer = RawTlsHello.read(stream(serverHello(0x0303, 0x009C)), RawTlsHello.Version.TLS_1_2);
        assertThat(answer.acceptance()).isEqualTo(Acceptance.ACCEPTED);
        assertThat(answer.cipherSuite()).isEqualTo("TLS_RSA_WITH_AES_128_GCM_SHA256");
        assertThat(RawTlsHello.read(stream(serverHello(0x0302, 0x002F)), RawTlsHello.Version.TLS_1_2).acceptance())
                .isEqualTo(Acceptance.REFUSED);
    }

    @Test
    void aWarningBeforeTheServerHelloIsSkipped() throws IOException {
        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        reply.writeBytes(new byte[] {0x15, 0x03, 0x01, 0x00, 0x02, 0x01, 0x70});
        reply.writeBytes(serverHello(0x0302, 0xC013));

        assertThat(RawTlsHello.read(stream(reply.toByteArray()), RawTlsHello.Version.LEGACY).acceptance())
                .isEqualTo(Acceptance.ACCEPTED);
        byte[] closeNotify = {0x15, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00};
        assertThat(RawTlsHello.read(stream(closeNotify), RawTlsHello.Version.LEGACY).acceptance())
                .isEqualTo(Acceptance.REFUSED);
    }

    @Test
    void anAlertOrACloseIsARefusal() throws IOException {
        byte[] alert = {0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46};

        assertThat(RawTlsHello.read(stream(alert), RawTlsHello.Version.LEGACY).acceptance()).isEqualTo(Acceptance.REFUSED);
        assertThat(RawTlsHello.read(stream(new byte[0]), RawTlsHello.Version.LEGACY).acceptance()).isEqualTo(Acceptance.REFUSED);
    }

    @Test
    void aReplyThatIsNotTlsIsNotTested() throws IOException {
        byte[] http = "HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

        assertThat(RawTlsHello.read(stream(http), RawTlsHello.Version.LEGACY).acceptance()).isEqualTo(Acceptance.NOT_TESTED);
    }

    @Test
    void aServerAcceptingTls10IsReportedByTheProbe() throws Exception {
        // JSSE cannot serve TLS 1.0 without changing JVM-wide security properties, so a front answers the
        // legacy hello with a TLS 1.0 ServerHello and relays every other connection to a JSSE server.
        try (TlsServer tls = new TlsServer(TestTls.leaf(null, "localhost"), new String[] {"TLSv1.3", "TLSv1.2"});
             RawServer front = new RawServer(socket -> {
                 try {
                     InputStream in = socket.getInputStream();
                     byte[] header = in.readNBytes(5);
                     byte[] body = in.readNBytes(((header[3] & 0xFF) << 8) | (header[4] & 0xFF));
                     if (body.length > 6 && body[4] == 0x03 && body[5] == 0x02) {
                         socket.getOutputStream().write(serverHello(0x0301, 0xC014));
                         socket.getOutputStream().flush();
                         in.read();
                         return;
                     }
                     try (Socket upstream = new Socket(InetAddress.getLoopbackAddress(), tls.port())) {
                         upstream.getOutputStream().write(header);
                         upstream.getOutputStream().write(body);
                         Thread back = Thread.ofVirtual().start(() -> relay(upstream, socket));
                         relay(socket, upstream);
                         back.join();
                     }
                 } catch (IOException | InterruptedException e) {
                     // Either side went away.
                 }
             })) {
            EndpointTlsProbeResult result = new EndpointTlsProber(Clock.systemUTC(),
                    host -> new InetAddress[] {InetAddress.getLoopbackAddress()}, EndpointTlsProber::connectSocket,
                    address -> true, () -> ChainInspector.Anchors.only(Set.of()), EndpointTlsProber.Budgets.DEFAULT)
                    .probe("ept_1", "localhost", front.port());

            assertThat(result.getOutcome()).isEqualTo(EndpointTlsProbeResult.Outcome.HANDSHAKE_COMPLETED);
            assertThat(result.getTls12().getAcceptance()).isEqualTo(Acceptance.ACCEPTED);
            assertThat(result.getLegacyTls().getAcceptance()).isEqualTo(Acceptance.ACCEPTED);
            assertThat(result.getLegacyTls().getCipherSuite()).isEqualTo("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA");
        }
    }

    private static void relay(Socket from, Socket to) {
        try {
            from.getInputStream().transferTo(to.getOutputStream());
        } catch (IOException e) {
            // Closed.
        } finally {
            try {
                to.shutdownOutput();
            } catch (IOException e) {
                // Closed.
            }
        }
    }

    private static InputStream stream(byte[] bytes) {
        return new ByteArrayInputStream(bytes);
    }

    private static byte[] header(int type, int length) {
        return new byte[] {(byte) type, 0x03, 0x01, (byte) (length >>> 8), (byte) length};
    }

    static byte[] serverHello(int version, int suite) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(version >>> 8);
        body.write(version);
        body.writeBytes(new byte[32]);
        body.write(0);
        body.write(suite >>> 8);
        body.write(suite);
        body.write(0);
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        handshake.write(0x02);
        handshake.write(0);
        handshake.write(body.size() >>> 8);
        handshake.write(body.size());
        handshake.writeBytes(body.toByteArray());
        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.writeBytes(header(22, handshake.size()));
        record.writeBytes(handshake.toByteArray());
        return record.toByteArray();
    }
}
