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

/**
 * Asks a server whether it accepts TLS 1.0 or 1.1 with a hand-built ClientHello and reads only its first
 * answer. JSSE cannot do this: jdk.tls.disabledAlgorithms disables both versions for every socket of the
 * JVM, and changing that Security property would weaken the agent's other connections. A ServerHello
 * choosing TLS 1.1 or older is acceptance; nothing is sent after it.
 */
final class LegacyTlsHello {

    /** Every TLS 1.0 and 1.1 suite browsers ever offered, insecure ones included, so the server chooses. */
    static final Map<Integer, String> SUITES = new LinkedHashMap<>();

    static {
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
    }

    private static final int TLS_1_0 = 0x0301;
    private static final int TLS_1_1 = 0x0302;
    private static final int MAX_RECORD = 16384 + 2048;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** The server's answer: {@code cipherSuite} is set when it accepted. */
    record Answer(Acceptance acceptance, String cipherSuite) {
        static final Answer REFUSED = new Answer(Acceptance.REFUSED, null);
        static final Answer NOT_TLS = new Answer(Acceptance.NOT_TESTED, null);
    }

    private LegacyTlsHello() {
    }

    /** A TLS record carrying a ClientHello for TLS 1.0 to 1.1; {@code serverName} is null for an IP host. */
    static byte[] clientHello(String serverName) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        u16(body, TLS_1_1);
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        body.writeBytes(random);
        body.write(0); // no session id
        u16(body, (SUITES.size() + 1) * 2);
        SUITES.keySet().forEach(suite -> u16(body, suite));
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
     * Reads records until the ServerHello's version and suite, an alert or the end of the stream. A server
     * answering with TLS 1.2 or newer did not take the legacy versions offered, so that is a refusal too.
     */
    static Answer read(InputStream in) throws IOException {
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        while (true) {
            byte[] header = in.readNBytes(5);
            if (header.length < 5) {
                return Answer.REFUSED;
            }
            int type = header[0] & 0xFF;
            int length = ((header[3] & 0xFF) << 8) | (header[4] & 0xFF);
            if (type < 20 || type > 23 || header[1] != 3 || length > MAX_RECORD) {
                return Answer.NOT_TLS;
            }
            byte[] fragment = in.readNBytes(length);
            if (fragment.length < length) {
                return Answer.REFUSED;
            }
            if (type == 21) {
                return Answer.REFUSED;
            }
            if (type != 22) {
                return Answer.NOT_TLS;
            }
            handshake.writeBytes(fragment);
            Answer answer = serverHello(handshake.toByteArray());
            if (answer != null) {
                return answer;
            }
        }
    }

    /** The answer a ServerHello gives, or null while more bytes are needed. */
    private static Answer serverHello(byte[] bytes) {
        if (bytes.length < 1) {
            return null;
        }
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
        int version = ((bytes[4] & 0xFF) << 8) | (bytes[5] & 0xFF);
        if (version > TLS_1_1) {
            return Answer.REFUSED;
        }
        int suite = ((bytes[suiteAt] & 0xFF) << 8) | (bytes[suiteAt + 1] & 0xFF);
        return new Answer(Acceptance.ACCEPTED, SUITES.getOrDefault(suite, String.format("0x%04X", suite)));
    }

    private static void u16(ByteArrayOutputStream out, int value) {
        out.write(value >>> 8);
        out.write(value);
    }
}
