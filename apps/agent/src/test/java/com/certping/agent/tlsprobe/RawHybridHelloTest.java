// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import com.certping.agent.model.message.EndpointTlsProbeResult;
import com.certping.agent.model.message.EndpointTlsProbeResult.Acceptance;
import com.certping.agent.tlsprobe.RawHybridHello.Group;
import com.certping.agent.tlsprobe.TestTls.RawServer;
import com.certping.agent.tlsprobe.TestTls.TlsServer;
import org.junit.jupiter.api.Test;

import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class RawHybridHelloTest {

    private static final List<Group> BOTH = List.of(Group.values());
    private static final int TLS_1_3 = 0x0304;
    private static final byte[] HELLO_RETRY_RANDOM = HexFormat.of().parseHex(
            "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c");

    @Test
    void theClientHelloOffersOnlyTheTwoHybridsWithAShareForEach() throws Exception {
        byte[] hello = RawHybridHello.clientHello("intranet.corp", BOTH);

        assertThat(hello[0]).isEqualTo((byte) 0x16);
        assertThat(((hello[3] & 0xFF) << 8 | (hello[4] & 0xFF))).isEqualTo(hello.length - 5);
        assertThat(new String(hello, StandardCharsets.US_ASCII)).contains("intranet.corp");
        assertThat(NamedGroupSupport.supportedGroups(ByteBuffer.wrap(hello))).containsExactlyInAnyOrder(0x11EB, 0x11ED);
        Map<Integer, byte[]> shares = keyShares(hello);
        assertThat(shares.keySet()).containsExactly(0x11EB, 0x11ED);
        assertThat(shares.get(0x11EB)).hasSize(65 + 1184);
        assertThat(shares.get(0x11ED)).hasSize(97 + 1568);
    }

    @Test
    void eachShareIsTheEcPointThenAnMlKemKeyThatEncapsulates() throws Exception {
        Map<Integer, byte[]> shares = keyShares(RawHybridHello.clientHello(null, BOTH));

        assertUsable(shares.get(0x11EB), "secp256r1", 32, "ML-KEM-768");
        assertUsable(shares.get(0x11ED), "secp384r1", 48, "ML-KEM-1024");
    }

    @Test
    void aTls13ServerHelloNamesTheGroupItChose() throws IOException {
        RawHybridHello.Answer answer = RawHybridHello.read(stream(serverHello(0x1302, TLS_1_3, 0x11ED, 97 + 1568)), BOTH);

        assertThat(answer.acceptance()).isEqualTo(Acceptance.ACCEPTED);
        assertThat(answer.group()).isEqualTo(Group.SECP384R1_MLKEM1024);
        assertThat(answer.cipherSuite()).isEqualTo("TLS_AES_256_GCM_SHA384");
    }

    @Test
    void aHelloRetryRequestForAGroupThatAlreadyHadAShareIsNotTested() throws IOException {
        RawHybridHello.Answer answer = RawHybridHello.read(stream(serverHello(0x1301, TLS_1_3, 0x11EB, 0)), BOTH);

        assertThat(answer.acceptance()).isEqualTo(Acceptance.NOT_TESTED);
        assertThat(answer.group()).isNull();
    }

    @Test
    void aServerHelloSplitAcrossRecordsIsRead() throws IOException {
        byte[] record = serverHello(0x1301, TLS_1_3, 0x11EB, 65 + 1088);
        byte[] body = Arrays.copyOfRange(record, 5, record.length);
        ByteArrayOutputStream split = new ByteArrayOutputStream();
        split.writeBytes(header(22, 100));
        split.write(body, 0, 100);
        split.writeBytes(header(22, body.length - 100));
        split.write(body, 100, body.length - 100);

        assertThat(RawHybridHello.read(new ByteArrayInputStream(split.toByteArray()), BOTH).group())
                .isEqualTo(Group.SECP256R1_MLKEM768);
    }

    @Test
    void aServerChoosingTls12OrAnAlertIsARefusal() throws IOException {
        byte[] alert = {0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28};

        assertThat(RawHybridHello.read(stream(serverHello(0xC02F, 0, 0, 0)), BOTH).acceptance()).isEqualTo(Acceptance.REFUSED);
        assertThat(RawHybridHello.read(stream(alert), BOTH).acceptance()).isEqualTo(Acceptance.REFUSED);
        assertThat(RawHybridHello.read(stream(new byte[0]), BOTH).acceptance()).isEqualTo(Acceptance.REFUSED);
    }

    @Test
    void aGroupThatWasNotOfferedIsARefusal() throws IOException {
        assertThat(RawHybridHello.read(stream(serverHello(0x1301, TLS_1_3, 0x001D, 32)), BOTH).acceptance())
                .isEqualTo(Acceptance.REFUSED);
        assertThat(RawHybridHello.read(stream(serverHello(0x1301, TLS_1_3, 0x11ED, 0)),
                List.of(Group.SECP256R1_MLKEM768)).acceptance()).isEqualTo(Acceptance.REFUSED);
    }

    @Test
    void aReplyThatIsNotTlsIsNotTested() throws IOException {
        byte[] http = "HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

        assertThat(RawHybridHello.read(stream(http), BOTH).acceptance()).isEqualTo(Acceptance.NOT_TESTED);
    }

    @Test
    void aServerHelloDeclaringMoreThan64KbIsNotRead() throws IOException {
        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        reply.writeBytes(header(22, 4));
        reply.writeBytes(new byte[] {0x02, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF});
        reply.writeBytes(header(22, 16384));
        reply.writeBytes(new byte[16384]);

        assertThat(RawHybridHello.read(stream(reply.toByteArray()), BOTH).acceptance()).isEqualTo(Acceptance.NOT_TESTED);
        assertThat(RawTlsHello.read(stream(reply.toByteArray()), RawTlsHello.Version.TLS_1_2).acceptance())
                .isEqualTo(Acceptance.NOT_TESTED);
    }

    @Test
    void theProbeReportsTheHybridAServerAccepted() throws Exception {
        // JSSE serves neither hybrid, so a front answers the hybrid hello and relays every other connection.
        try (TlsServer tls = new TlsServer(TestTls.leaf(null, "localhost"), new String[] {"TLSv1.3", "TLSv1.2"});
             RawServer front = new RawServer(socket -> {
                 try {
                     InputStream in = socket.getInputStream();
                     byte[] header = in.readNBytes(5);
                     byte[] body = in.readNBytes(((header[3] & 0xFF) << 8) | (header[4] & 0xFF));
                     byte[] record = ByteBuffer.allocate(5 + body.length).put(header).put(body).array();
                     if (NamedGroupSupport.supportedGroups(ByteBuffer.wrap(record)).contains(0x11EB)) {
                         socket.getOutputStream().write(serverHello(0x1302, TLS_1_3, 0x11EB, 65 + 1088));
                         socket.getOutputStream().flush();
                         in.read();
                         return;
                     }
                     try (Socket upstream = new Socket(InetAddress.getLoopbackAddress(), tls.port())) {
                         upstream.getOutputStream().write(record);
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
            assertThat(result.getOtherPqGroups()).isEqualTo(Acceptance.ACCEPTED);
            assertThat(result.getOtherPqGroup()).isEqualTo("SecP256r1MLKEM768");
        }
    }

    private static void assertUsable(byte[] share, String curve, int coordinate, String kem) throws Exception {
        assertThat(share[0]).isEqualTo((byte) 4);
        ECPoint point = new ECPoint(new BigInteger(1, Arrays.copyOfRange(share, 1, 1 + coordinate)),
                new BigInteger(1, Arrays.copyOfRange(share, 1 + coordinate, 1 + 2 * coordinate)));
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec(curve));
        var ours = ec.generateKeyPair();
        PublicKey theirs = KeyFactory.getInstance("EC")
                .generatePublic(new ECPublicKeySpec(point, ((ECPublicKey) ours.getPublic()).getParams()));
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(ours.getPrivate());
        agreement.doPhase(theirs, true);
        assertThat(agreement.generateSecret()).hasSize(coordinate);

        byte[] template = KeyPairGenerator.getInstance(kem).generateKeyPair().getPublic().getEncoded();
        byte[] encapsulationKey = Arrays.copyOfRange(share, 1 + 2 * coordinate, share.length);
        byte[] spki = Arrays.copyOf(template, template.length);
        System.arraycopy(encapsulationKey, 0, spki, template.length - encapsulationKey.length, encapsulationKey.length);
        PublicKey kemKey = KeyFactory.getInstance(kem).generatePublic(new X509EncodedKeySpec(spki));
        assertThat(KEM.getInstance("ML-KEM").newEncapsulator(kemKey).encapsulate().key()).isNotNull();
    }

    /** The key_share extension's entries, by group. */
    private static Map<Integer, byte[]> keyShares(byte[] record) {
        ByteBuffer hello = ByteBuffer.wrap(record);
        hello.position(5 + 4 + 2 + 32);
        hello.position(hello.position() + 1 + (hello.get(hello.position()) & 0xFF));
        hello.position(hello.position() + 2 + (hello.getShort(hello.position()) & 0xFFFF));
        hello.position(hello.position() + 1 + (hello.get(hello.position()) & 0xFF));
        int end = hello.position() + 2 + (hello.getShort() & 0xFFFF);
        Map<Integer, byte[]> shares = new LinkedHashMap<>();
        while (hello.position() < end) {
            int type = hello.getShort() & 0xFFFF;
            int length = hello.getShort() & 0xFFFF;
            if (type != 0x0033) {
                hello.position(hello.position() + length);
                continue;
            }
            int sharesEnd = hello.position() + 2 + (hello.getShort() & 0xFFFF);
            while (hello.position() < sharesEnd) {
                int group = hello.getShort() & 0xFFFF;
                byte[] share = new byte[hello.getShort() & 0xFFFF];
                hello.get(share);
                shares.put(group, share);
            }
        }
        return shares;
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
        return new byte[] {(byte) type, 0x03, 0x03, (byte) (length >>> 8), (byte) length};
    }

    /**
     * A ServerHello choosing {@code suite}; with {@code version} 0 it has no supported_versions (TLS 1.2), and
     * with {@code shareLength} 0 it is a HelloRetryRequest, whose key_share holds only the group.
     */
    private static byte[] serverHello(int suite, int version, int group, int shareLength) {
        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        if (version != 0) {
            u16(extensions, 0x002B);
            u16(extensions, 2);
            u16(extensions, version);
            u16(extensions, 0x0033);
            u16(extensions, shareLength == 0 ? 2 : 4 + shareLength);
            u16(extensions, group);
            if (shareLength != 0) {
                u16(extensions, shareLength);
                extensions.writeBytes(new byte[shareLength]);
            }
        }
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        u16(body, 0x0303);
        body.writeBytes(shareLength == 0 && version != 0 ? HELLO_RETRY_RANDOM : new byte[32]);
        body.write(32);
        body.writeBytes(new byte[32]);
        u16(body, suite);
        body.write(0);
        u16(body, extensions.size());
        body.writeBytes(extensions.toByteArray());
        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.writeBytes(header(22, body.size() + 4));
        record.write(0x02);
        record.write(0);
        u16(record, body.size());
        record.writeBytes(body.toByteArray());
        return record.toByteArray();
    }

    private static void u16(ByteArrayOutputStream out, int value) {
        out.write(value >>> 8);
        out.write(value);
    }
}
