// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import com.certping.agent.model.message.EndpointTlsProbeResult.Acceptance;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * Asks a server whether it accepts a TLS version with a hand-built ClientHello and reads only its first
 * answer. JSSE cannot do this for TLS 1.0 and 1.1, nor for TLS 1.2 with RSA key exchange, static ECDH or
 * 3DES: jdk.tls.disabledAlgorithms disables them for every socket of the JVM, and changing that Security
 * property would weaken the agent's other connections. Nothing is sent after the ServerHello.
 */
final class RawTlsHello {

    enum Version {
        /** Offers TLS 1.0 and 1.1; a ServerHello choosing either is acceptance. */
        LEGACY(0x0302),
        /** Offers TLS 1.2 only; a ServerHello choosing it is acceptance. */
        TLS_1_2(0x0303);

        final int wire;

        Version(int wire) {
            this.wire = wire;
        }

        boolean accepts(int chosen) {
            return this == LEGACY ? chosen <= LEGACY.wire : chosen == wire;
        }
    }

    /** Every suite browsers ever offered for these versions, insecure ones included, so the server chooses. */
    static final Map<Integer, String> SUITES = new LinkedHashMap<>();
    private static final Map<Integer, String> TLS_12_SUITES = new LinkedHashMap<>();

    static {
        TLS_12_SUITES.put(0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384");
        TLS_12_SUITES.put(0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256");
        TLS_12_SUITES.put(0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
        TLS_12_SUITES.put(0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        TLS_12_SUITES.put(0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256");
        TLS_12_SUITES.put(0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256");
        TLS_12_SUITES.put(0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384");
        TLS_12_SUITES.put(0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256");
        TLS_12_SUITES.put(0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384");
        TLS_12_SUITES.put(0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256");
        TLS_12_SUITES.put(0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384");
        TLS_12_SUITES.put(0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256");
        TLS_12_SUITES.put(0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384");
        TLS_12_SUITES.put(0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256");
        TLS_12_SUITES.put(0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256");
        TLS_12_SUITES.put(0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256");

        SUITES.put(0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA");
        SUITES.put(0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA");
        SUITES.put(0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA");
        SUITES.put(0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA");
        SUITES.put(0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA");
        SUITES.put(0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA");
        SUITES.put(0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA");
        SUITES.put(0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA");
        SUITES.put(0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA");
        SUITES.put(0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA");
        SUITES.put(0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA");
        SUITES.put(0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA");
        SUITES.put(0x0005, "TLS_RSA_WITH_RC4_128_SHA");
        SUITES.put(0x0004, "TLS_RSA_WITH_RC4_128_MD5");
        TLS_12_SUITES.putAll(SUITES);
    }

    /** ECDSA, RSA-PSS and RSA PKCS#1 with SHA-256/384/512, then SHA-1. */
    private static final int[] SIGNATURE_SCHEMES = {
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201};
    private static final int TLS_1_0 = 0x0301;
    private static final int MAX_RECORD = 16384 + 2048;
    /** A ServerHello declaring more than this is not answered; a real one is a few kilobytes at most. */
    static final int MAX_SERVER_HELLO = 65536;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** The server's answer: {@code cipherSuite} is set when it accepted. */
    record Answer(Acceptance acceptance, String cipherSuite) {
        static final Answer REFUSED = new Answer(Acceptance.REFUSED, null);
        static final Answer NOT_TLS = new Answer(Acceptance.NOT_TESTED, null);
    }

    private RawTlsHello() {
    }

    /** A TLS record carrying a ClientHello for {@code version}; {@code serverName} is null for an IP host. */
    static byte[] clientHello(String serverName, Version version) {
        Map<Integer, String> suites = suites(version);
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        u16(body, version.wire);
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        body.writeBytes(random);
        body.write(0); // no session id
        u16(body, (suites.size() + 1) * 2);
        suites.keySet().forEach(suite -> u16(body, suite));
        u16(body, 0x00FF); // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
        body.write(1);
        body.write(0); // null compression

        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        if (serverName != null) {
            byte[] name = serverName.getBytes(StandardCharsets.US_ASCII);
            u16(extensions, 0x0000);
            u16(extensions, name.length + 5);
            u16(extensions, name.length + 3);
            extensions.write(0); // host_name
            u16(extensions, name.length);
            extensions.writeBytes(name);
        }
        u16(extensions, 0x000A); // supported_groups: x25519, secp256r1, secp384r1
        u16(extensions, 8);
        u16(extensions, 6);
        u16(extensions, 0x001D);
        u16(extensions, 0x0017);
        u16(extensions, 0x0018);
        u16(extensions, 0x000B); // ec_point_formats: uncompressed
        u16(extensions, 2);
        extensions.write(1);
        extensions.write(0);
        if (version == Version.TLS_1_2) {
            u16(extensions, 0x000D); // signature_algorithms
            u16(extensions, SIGNATURE_SCHEMES.length * 2 + 2);
            u16(extensions, SIGNATURE_SCHEMES.length * 2);
            for (int scheme : SIGNATURE_SCHEMES) {
                u16(extensions, scheme);
            }
        }
        u16(body, extensions.size());
        body.writeBytes(extensions.toByteArray());

        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(0x16);
        u16(record, TLS_1_0);
        u16(record, body.size() + 4);
        record.write(0x01);
        record.write(0);
        u16(record, body.size());
        record.writeBytes(body.toByteArray());
        return record.toByteArray();
    }

    /**
     * Reads records until the ServerHello's version and suite, a fatal alert or the end of the stream. A
     * server choosing a version {@code version} does not cover did not take it, so that is a refusal too.
     */
    static Answer read(InputStream in, Version version) throws IOException {
        return firstServerHello(in, bytes -> serverHello(bytes, version), Answer.REFUSED, Answer.NOT_TLS);
    }

    /**
     * Reads records until {@code parse}, given the handshake bytes so far, returns an answer, or until a fatal
     * alert or the end of the stream ({@code refused}). {@code parse} returns null while it needs more bytes.
     */
    static <T> T firstServerHello(InputStream in, Function<byte[], T> parse, T refused, T notTls) throws IOException {
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        while (true) {
            byte[] header = in.readNBytes(5);
            if (header.length < 5) {
                return refused;
            }
            int type = header[0] & 0xFF;
            int length = ((header[3] & 0xFF) << 8) | (header[4] & 0xFF);
            if (type < 20 || type > 23 || header[1] != 3 || length > MAX_RECORD) {
                return notTls;
            }
            byte[] fragment = in.readNBytes(length);
            if (fragment.length < length) {
                return refused;
            }
            if (type == 21) {
                // A warning other than close_notify, such as unrecognized_name, comes before the ServerHello.
                boolean warning = fragment.length == 2 && fragment[0] == 1 && fragment[1] != 0;
                if (warning) {
                    continue;
                }
                return refused;
            }
            if (type != 22) {
                return notTls;
            }
            handshake.writeBytes(fragment);
            if (handshake.size() == 0) {
                continue;
            }
            if (handshake.size() > 4 + MAX_SERVER_HELLO || declaredLength(handshake.toByteArray()) > MAX_SERVER_HELLO) {
                return notTls;
            }
            T answer = parse.apply(handshake.toByteArray());
            if (answer != null) {
                return answer;
            }
        }
    }

    /** The answer a ServerHello gives, or null while more bytes are needed. */
    private static Answer serverHello(byte[] bytes, Version version) {
        if (bytes[0] != 0x02) {
            return Answer.NOT_TLS;
        }
        int sessionIdAt = 4 + 2 + 32;
        if (bytes.length <= sessionIdAt) {
            return null;
        }
        int suiteAt = sessionIdAt + 1 + (bytes[sessionIdAt] & 0xFF);
        if (bytes.length < suiteAt + 2) {
            return null;
        }
        int chosen = ((bytes[4] & 0xFF) << 8) | (bytes[5] & 0xFF);
        if (!version.accepts(chosen)) {
            return Answer.REFUSED;
        }
        int suite = ((bytes[suiteAt] & 0xFF) << 8) | (bytes[suiteAt + 1] & 0xFF);
        return new Answer(Acceptance.ACCEPTED, suites(version).getOrDefault(suite, String.format("0x%04X", suite)));
    }

    /** A handshake message's declared body length, or 0 while its header is incomplete. */
    static int declaredLength(byte[] message) {
        if (message.length < 4) {
            return 0;
        }
        return ((message[1] & 0xFF) << 16) | ((message[2] & 0xFF) << 8) | (message[3] & 0xFF);
    }

    private static Map<Integer, String> suites(Version version) {
        return version == Version.LEGACY ? SUITES : TLS_12_SUITES;
    }

    private static void u16(ByteArrayOutputStream out, int value) {
        out.write(value >>> 8);
        out.write(value);
    }
}
