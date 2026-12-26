// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import com.certping.agent.model.message.EndpointTlsProbeResult.Acceptance;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * Asks a server whether it accepts the SecP256r1MLKEM768 or SecP384r1MLKEM1024 hybrid (RFC 10024) with a
 * hand-built TLS 1.3 ClientHello carrying a real key share for each, and reads the group the ServerHello's
 * key_share chose. JSSE through Java 25 offers neither group. Nothing is sent after the ServerHello, so the keys are never used.
 */
final class RawHybridHello {

    /** In the order offered. Unlike X25519MLKEM768, each share puts the EC point before the ML-KEM part. */
    enum Group {
        SECP256R1_MLKEM768(0x11EB, "SecP256r1MLKEM768", "secp256r1", "ML-KEM-768", 1184),
        SECP384R1_MLKEM1024(0x11ED, "SecP384r1MLKEM1024", "secp384r1", "ML-KEM-1024", 1568);

        final int code;
        final String ianaName;
        private final String curve;
        private final String kem;
        private final int encapsulationKeyLength;

        Group(int code, String ianaName, String curve, String kem, int encapsulationKeyLength) {
            this.code = code;
            this.ianaName = ianaName;
            this.curve = curve;
            this.kem = kem;
            this.encapsulationKeyLength = encapsulationKeyLength;
        }

        /** The uncompressed EC point, then the ML-KEM encapsulation key. */
        byte[] keyShare() throws GeneralSecurityException {
            KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
            ec.initialize(new ECGenParameterSpec(curve), RANDOM);
            ECPublicKey point = (ECPublicKey) ec.generateKeyPair().getPublic();
            int size = (point.getParams().getCurve().getField().getFieldSize() + 7) / 8;
            // The X.509 encoding ends with the raw encapsulation key.
            byte[] spki = KeyPairGenerator.getInstance(kem).generateKeyPair().getPublic().getEncoded();
            ByteArrayOutputStream share = new ByteArrayOutputStream();
            share.write(4);
            share.writeBytes(fixed(point.getW().getAffineX(), size));
            share.writeBytes(fixed(point.getW().getAffineY(), size));
            share.writeBytes(Arrays.copyOfRange(spki, spki.length - encapsulationKeyLength, spki.length));
            return share.toByteArray();
        }
    }

    /** {@code group} is set when accepted. */
    record Answer(Acceptance acceptance, Group group, String cipherSuite) {
        static final Answer REFUSED = new Answer(Acceptance.REFUSED, null, null);
        static final Answer NOT_TLS = new Answer(Acceptance.NOT_TESTED, null, null);
    }

    static final Map<Integer, String> SUITES = Map.of(
            0x1301, "TLS_AES_128_GCM_SHA256", 0x1302, "TLS_AES_256_GCM_SHA384", 0x1303, "TLS_CHACHA20_POLY1305_SHA256");
    private static final int[] SIGNATURE_SCHEMES = {
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0401, 0x0501, 0x0601};
    private static final int TLS_1_2 = 0x0303;
    private static final int TLS_1_3 = 0x0304;
    /** RFC 8446 4.1.3: the random of a HelloRetryRequest. */
    private static final byte[] RETRY_RANDOM = HexFormat.of().parseHex(
            "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c");
    private static final SecureRandom RANDOM = new SecureRandom();

    private RawHybridHello() {
    }

    /** A TLS record carrying a TLS 1.3 ClientHello offering only {@code groups}; {@code serverName} is null for an IP host. */
    static byte[] clientHello(String serverName, List<Group> groups) throws GeneralSecurityException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        u16(body, TLS_1_2);
        body.writeBytes(random(32));
        body.write(32);
        body.writeBytes(random(32)); // a legacy session id, as browsers send for middlebox compatibility
        u16(body, SUITES.size() * 2);
        for (int suite : List.of(0x1301, 0x1302, 0x1303)) {
            u16(body, suite);
        }
        body.write(1);
        body.write(0);

        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        if (serverName != null) {
            byte[] name = serverName.getBytes(StandardCharsets.US_ASCII);
            u16(extensions, 0x0000);
            u16(extensions, name.length + 5);
            u16(extensions, name.length + 3);
            extensions.write(0);
            u16(extensions, name.length);
            extensions.writeBytes(name);
        }
        u16(extensions, 0x000A); // supported_groups
        u16(extensions, groups.size() * 2 + 2);
        u16(extensions, groups.size() * 2);
        groups.forEach(group -> u16(extensions, group.code));
        u16(extensions, 0x000D); // signature_algorithms
        u16(extensions, SIGNATURE_SCHEMES.length * 2 + 2);
        u16(extensions, SIGNATURE_SCHEMES.length * 2);
        for (int scheme : SIGNATURE_SCHEMES) {
            u16(extensions, scheme);
        }
        u16(extensions, 0x002B); // supported_versions: TLS 1.3
        u16(extensions, 3);
        extensions.write(2);
        u16(extensions, TLS_1_3);
        ByteArrayOutputStream shares = new ByteArrayOutputStream();
        for (Group group : groups) {
            byte[] share = group.keyShare();
            u16(shares, group.code);
            u16(shares, share.length);
            shares.writeBytes(share);
        }
        u16(extensions, 0x0033); // key_share
        u16(extensions, shares.size() + 2);
        u16(extensions, shares.size());
        extensions.writeBytes(shares.toByteArray());
        u16(body, extensions.size());
        body.writeBytes(extensions.toByteArray());

        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(0x16);
        u16(record, 0x0301);
        u16(record, body.size() + 4);
        record.write(0x01);
        record.write(0);
        u16(record, body.size());
        record.writeBytes(body.toByteArray());
        return record.toByteArray();
    }

    /** The server's answer to a {@link #clientHello} offering {@code offered}. */
    static Answer read(InputStream in, List<Group> offered) throws IOException {
        return RawTlsHello.firstServerHello(in, bytes -> serverHello(bytes, offered), Answer.REFUSED, Answer.NOT_TLS);
    }

    /**
     * The answer a ServerHello or HelloRetryRequest gives, or null while more bytes are needed. A server that
     * does not choose TLS 1.3, or chooses a group that was not offered, took none of the groups.
     */
    private static Answer serverHello(byte[] bytes, List<Group> offered) {
        if (bytes[0] != 0x02) {
            return Answer.NOT_TLS;
        }
        if (bytes.length < 4) {
            return null;
        }
        int length = RawTlsHello.declaredLength(bytes);
        if (length > RawTlsHello.MAX_SERVER_HELLO) {
            return Answer.NOT_TLS;
        }
        if (bytes.length < 4 + length) {
            return null;
        }
        try {
            ServerHello hello = ServerHello.parse(ByteBuffer.wrap(bytes, 4, length));
            if (hello.version() != TLS_1_3) {
                return Answer.REFUSED;
            }
            for (Group group : offered) {
                if (hello.group() != null && hello.group() == group.code) {
                    // The hello already carries a share for every offered group, so a retry asking for one of
                    // them breaks the protocol and says nothing about what the server accepts.
                    if (Arrays.equals(hello.random(), RETRY_RANDOM)) {
                        return Answer.NOT_TLS;
                    }
                    return new Answer(Acceptance.ACCEPTED, group, SUITES.getOrDefault(hello.suite(), String.format("0x%04X", hello.suite())));
                }
            }
            return Answer.REFUSED;
        } catch (BufferUnderflowException | IllegalArgumentException e) {
            return Answer.NOT_TLS;
        }
    }

    /** A TLS 1.3 ServerHello or HelloRetryRequest; {@code group} is the key_share's, null without one. */
    record ServerHello(byte[] random, int suite, int version, Integer group) {

        /** Throws BufferUnderflowException or IllegalArgumentException when {@code message} is malformed. */
        static ServerHello parse(ByteBuffer message) {
            skip(message, 2); // legacy_version
            byte[] random = new byte[32];
            message.get(random);
            skip(message, message.get() & 0xFF);
            int suite = message.getShort() & 0xFFFF;
            message.get(); // compression
            int version = 0;
            Integer group = null;
            int end = message.position() + (message.getShort() & 0xFFFF);
            while (message.position() < end) {
                int type = message.getShort() & 0xFFFF;
                int extensionLength = message.getShort() & 0xFFFF;
                int next = message.position() + extensionLength;
                if (type == 0x002B) {
                    version = message.getShort() & 0xFFFF;
                } else if (type == 0x0033) {
                    // A ServerHello's share and a HelloRetryRequest's selected_group both start with the group.
                    group = message.getShort() & 0xFFFF;
                }
                message.position(next);
            }
            return new ServerHello(random, suite, version, group);
        }
    }

    private static byte[] fixed(BigInteger value, int size) {
        byte[] bytes = value.toByteArray();
        byte[] out = new byte[size];
        int copy = Math.min(bytes.length, size);
        System.arraycopy(bytes, bytes.length - copy, out, size - copy, copy);
        return out;
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static void skip(ByteBuffer buffer, int bytes) {
        buffer.position(buffer.position() + bytes);
    }

    private static void u16(ByteArrayOutputStream out, int value) {
        out.write(value >>> 8);
        out.write(value);
    }
}
