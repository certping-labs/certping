// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import java.io.IOException;
import java.io.InputStream;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Set;

/**
 * The key exchange group a server chose, read from its plaintext handshake messages: the ServerHello's
 * key_share in TLS 1.3, the ServerKeyExchange's named curve in TLS 1.2.
 */
record NegotiatedGroup(String name, boolean postQuantum) {

    /** No group was used, or none could be read. */
    private static final NegotiatedGroup NONE = new NegotiatedGroup(null, false);
    private static final Map<Integer, String> NAMES = Map.of(
            0x0017, "secp256r1", 0x0018, "secp384r1", 0x0019, "secp521r1", 0x001D, "x25519", 0x001E, "x448",
            0x11EB, "SecP256r1MLKEM768", 0x11EC, "X25519MLKEM768", 0x11ED, "SecP384r1MLKEM1024");
    private static final Set<Integer> HYBRIDS = Set.of(0x11EB, 0x11EC, 0x11ED);
    private static final int NAMED_CURVE = 3;

    /** Null when the group cannot be read from {@code handshake}, the bytes the server sent so far. */
    static NegotiatedGroup read(InputStream handshake, String protocol, String cipherSuite) {
        try {
            NegotiatedGroup group = RawTlsHello.firstServerHello(handshake,
                    "TLSv1.3".equals(protocol) ? NegotiatedGroup::fromServerHello
                            : bytes -> fromServerKeyExchange(bytes, cipherSuite), NONE, NONE);
            return group == NONE ? null : group;
        } catch (IOException | BufferUnderflowException | IllegalArgumentException e) {
            return null;
        }
    }

    private static NegotiatedGroup fromServerHello(byte[] bytes) {
        if (bytes[0] != 0x02) {
            return NONE;
        }
        if (bytes.length < 4 || bytes.length < 4 + RawTlsHello.declaredLength(bytes)) {
            return null;
        }
        // A HelloRetryRequest names the group the handshake then uses.
        Integer group = RawHybridHello.ServerHello.parse(ByteBuffer.wrap(bytes, 4, RawTlsHello.declaredLength(bytes))).group();
        return group == null ? NONE : of(group);
    }

    /** RSA key transport ends the server's messages without a ServerKeyExchange, and DHE names no group. */
    private static NegotiatedGroup fromServerKeyExchange(byte[] bytes, String cipherSuite) {
        if (!cipherSuite.contains("_ECDHE_")) {
            return NONE;
        }
        ByteBuffer messages = ByteBuffer.wrap(bytes);
        while (messages.remaining() >= 4) {
            int header = messages.getInt();
            int type = header >>> 24;
            int length = header & 0xFFFFFF;
            if (type == 14) {
                return NONE;
            }
            if (messages.remaining() < length) {
                return null;
            }
            if (type == 12) {
                return messages.get() == NAMED_CURVE ? of(messages.getShort() & 0xFFFF) : NONE;
            }
            messages.position(messages.position() + length);
        }
        return null;
    }

    private static NegotiatedGroup of(int code) {
        return new NegotiatedGroup(NAMES.getOrDefault(code, String.format("0x%04X", code)), HYBRIDS.contains(code));
    }
}
