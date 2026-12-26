// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * The plaintext exchange that switches a mail connection to TLS (RFC 3207 for SMTP, RFC 3501 6.2.1 for
 * IMAP). Every reply is untrusted: it is read a byte at a time so nothing of the handshake is taken with it,
 * at most {@value #MAX_REPLY_BYTES} bytes in all, and its text never appears in an error.
 */
public enum StartTls {
    SMTP {
        @Override
        void negotiate(InputStream in, OutputStream out) throws IOException {
            Replies replies = new Replies(in);
            smtpReply(replies, "220");
            send(out, "EHLO certping.invalid");
            if (!smtpReply(replies, "250")) {
                throw new RefusedException("The server does not offer STARTTLS");
            }
            send(out, "STARTTLS");
            smtpReply(replies, "220");
        }
    },
    IMAP {
        @Override
        void negotiate(InputStream in, OutputStream out) throws IOException {
            Replies replies = new Replies(in);
            if (!replies.next().toUpperCase(Locale.ROOT).startsWith("* OK")) {
                throw new RefusedException("The server did not greet as an IMAP server that is waiting for a login");
            }
            send(out, "a1 STARTTLS");
            String reply = replies.next();
            while (!reply.startsWith("a1 ")) {
                reply = replies.next();
            }
            if (!reply.toUpperCase(Locale.ROOT).startsWith("A1 OK")) {
                throw new RefusedException("The server refused STARTTLS");
            }
        }
    };

    static final int MAX_REPLY_BYTES = 16 * 1024;

    /** Returns once the server expects a ClientHello. */
    abstract void negotiate(InputStream in, OutputStream out) throws IOException;

    /** The server spoke, but not to the point of starting TLS. */
    static final class RefusedException extends IOException {
        RefusedException(String message) {
            super(message);
        }
    }

    /** Reads one reply, all its lines, and says whether one of them names STARTTLS. */
    private static boolean smtpReply(Replies replies, String expected) throws IOException {
        boolean startTls = false;
        while (true) {
            String line = replies.next();
            if (!line.startsWith(expected)) {
                throw new RefusedException("The server did not answer with SMTP code " + expected);
            }
            startTls |= line.length() > 4 && line.substring(4).strip().equalsIgnoreCase("STARTTLS");
            if (line.length() == 3 || line.charAt(3) != '-') {
                return startTls;
            }
        }
    }

    private static void send(OutputStream out, String command) throws IOException {
        out.write((command + "\r\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    private static final class Replies {
        private final InputStream in;
        private int read;

        Replies(InputStream in) {
            this.in = in;
        }

        String next() throws IOException {
            StringBuilder line = new StringBuilder();
            while (true) {
                int b = in.read();
                if (b < 0) {
                    throw new RefusedException("The server closed the connection before STARTTLS");
                }
                if (++read > MAX_REPLY_BYTES) {
                    throw new RefusedException("The server's replies before STARTTLS are too long");
                }
                if (b == '\n') {
                    return line.toString().stripTrailing();
                }
                line.append((char) b);
            }
        }
    }
}
