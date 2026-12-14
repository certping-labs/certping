// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import java.nio.ByteBuffer;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Whether this runtime's JSSE really offers a named group. SSLParameters.setNamedGroups silently drops a
 * name the runtime does not implement, and a handshake offering nothing would then fail on our side, so
 * the group is looked for in a ClientHello the runtime builds, without any network.
 */
final class NamedGroupSupport {

    /** IANA TLS Supported Groups code points (draft-ietf-tls-ecdhe-mlkem). */
    private static final Map<String, Integer> CODES = Map.of(
            "X25519MLKEM768", 0x11EC,
            "SecP256r1MLKEM768", 0x11EB,
            "SecP384r1MLKEM1024", 0x11ED);

    private static final Map<String, Boolean> OFFERED = new ConcurrentHashMap<>();

    private NamedGroupSupport() {
    }

    static boolean offers(String group) {
        return OFFERED.computeIfAbsent(group, NamedGroupSupport::check);
    }

    private static boolean check(String group) {
        Integer code = CODES.get(group);
        if (code == null) {
            return false;
        }
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, null, null);
            SSLEngine engine = context.createSSLEngine();
            engine.setUseClientMode(true);
            SSLParameters parameters = engine.getSSLParameters();
            parameters.setProtocols(new String[] {"TLSv1.3"});
            parameters.setNamedGroups(new String[] {group});
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            engine.setSSLParameters(parameters);
            ByteBuffer out = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
            engine.wrap(ByteBuffer.allocate(0), out);
            out.flip();
            return supportedGroups(out).contains(code);
        } catch (Exception e) {
            return false;
        }
    }

    /** The supported_groups extension of a ClientHello record. */
    static Set<Integer> supportedGroups(ByteBuffer record) {
        Set<Integer> groups = new HashSet<>();
        if (record.remaining() < 9 || record.get() != 0x16) {
            return groups;
        }
        record.position(record.position() + 4); // record version and length
        if (record.get() != 0x01) {
            return groups;
        }
        record.position(record.position() + 3 + 2 + 32); // handshake length, client_version, random
        skip(record, record.get() & 0xFF); // session id
        skip(record, record.getShort() & 0xFFFF); // cipher suites
        skip(record, record.get() & 0xFF); // compression methods
        int end = record.position() + (record.getShort() & 0xFFFF);
        while (record.position() + 4 <= end) {
            int type = record.getShort() & 0xFFFF;
            int length = record.getShort() & 0xFFFF;
            if (type != 0x000A) {
                skip(record, length);
                continue;
            }
            int listEnd = record.position() + 2 + (record.getShort() & 0xFFFF);
            while (record.position() + 2 <= listEnd) {
                groups.add(record.getShort() & 0xFFFF);
            }
            break;
        }
        return groups;
    }

    private static void skip(ByteBuffer buffer, int bytes) {
        buffer.position(buffer.position() + bytes);
    }
}
