// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.util.Arrays;

/**
 * A socket that can keep the first bytes it receives, so the key exchange group, which JSSE does not report,
 * can be read from the server's own handshake messages. At most {@value #MAX_RECORDED} bytes are kept.
 */
final class RecordingSocket extends Socket {

    static final int MAX_RECORDED = 128 * 1024;

    private Recorder recorder;

    @Override
    public synchronized InputStream getInputStream() throws IOException {
        if (recorder == null) {
            recorder = new Recorder(super.getInputStream());
        }
        return recorder;
    }

    /** Keeps what arrives from here on. */
    void startRecording() throws IOException {
        ((Recorder) getInputStream()).recording = true;
    }

    /**
     * What arrived since {@link #startRecording()}, from its first byte. Reading past what the socket's own
     * reader has taken waits for more, which that reader still gets afterwards. Not for use from another thread.
     */
    InputStream recorded() throws IOException {
        Recorder from = (Recorder) getInputStream();
        return new InputStream() {
            private int position;

            @Override
            public int read() throws IOException {
                if (position == from.count && !from.fill()) {
                    return -1;
                }
                return from.buffer[position++] & 0xFF;
            }
        };
    }

    private static final class Recorder extends FilterInputStream {
        private byte[] buffer = new byte[0];
        private int count;
        private int taken;
        private boolean recording;

        Recorder(InputStream in) {
            super(in);
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xFF;
        }

        @Override
        public int read(byte[] bytes, int offset, int length) throws IOException {
            if (taken < count) {
                int copied = Math.min(length, count - taken);
                System.arraycopy(buffer, taken, bytes, offset, copied);
                taken += copied;
                return copied;
            }
            int read = in.read(bytes, offset, length);
            if (read > 0 && recording) {
                if (append(bytes, offset, read)) {
                    taken = count;
                } else {
                    recording = false;
                }
            }
            return read;
        }

        /** Takes more from the socket without handing it to the reader yet; false at the end or the cap. */
        private boolean fill() throws IOException {
            if (!recording || count == MAX_RECORDED) {
                return false;
            }
            byte[] more = new byte[Math.min(4096, MAX_RECORDED - count)];
            int read = in.read(more, 0, more.length);
            return read > 0 && append(more, 0, read);
        }

        private boolean append(byte[] bytes, int offset, int length) {
            if (length > MAX_RECORDED - count) {
                return false;
            }
            if (count + length > buffer.length) {
                buffer = Arrays.copyOf(buffer, Math.min(MAX_RECORDED, Math.max(count + length, buffer.length * 2)));
            }
            System.arraycopy(bytes, offset, buffer, count, length);
            count += length;
            return true;
        }

        @Override
        public int available() throws IOException {
            return count - taken + in.available();
        }

        @Override
        public long skip(long bytes) throws IOException {
            return bytes > 0 && read() >= 0 ? 1 : 0;
        }

        @Override
        public boolean markSupported() {
            return false;
        }
    }
}
