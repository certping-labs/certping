// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/** Keys, certificates and local servers for the probe tests. */
final class TestTls {

    private static final char[] PASSWORD = "test".toCharArray();
    private static final AtomicLong SERIAL = new AtomicLong(1000);

    private TestTls() {
    }

    record Identity(KeyPair keys, X509Certificate[] chain) {
    }

    static KeyPair p384() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        return generator.generateKeyPair();
    }

    static KeyPair rsa() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    static Identity ca(String name) throws Exception {
        return ca(name, p384());
    }

    static Identity ca(String name, KeyPair keys) throws Exception {
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name("CN=" + name),
                BigInteger.valueOf(SERIAL.incrementAndGet()), Date.from(now.minus(Duration.ofDays(1))),
                Date.from(now.plus(Duration.ofDays(30))), new X500Name("CN=" + name), keys.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        return new Identity(keys, new X509Certificate[] {sign(builder, keys)});
    }

    /** A leaf for {@code names} (DNS names or IP literals), issued by {@code issuer} or self-signed when null. */
    static Identity leaf(Identity issuer, Instant notAfter, String... names) throws Exception {
        return leaf(issuer, p384(), notAfter, names);
    }

    static Identity leaf(Identity issuer, KeyPair keys, Instant notAfter, String... names) throws Exception {
        X500Name subject = new X500Name("CN=" + names[0]);
        X500Name issuerName = issuer == null ? subject : new X500Name(issuer.chain()[0].getSubjectX500Principal().getName());
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuerName,
                BigInteger.valueOf(SERIAL.incrementAndGet()), Date.from(notAfter.minus(Duration.ofDays(10))),
                Date.from(notAfter), subject, keys.getPublic());
        GeneralName[] sans = new GeneralName[names.length];
        for (int i = 0; i < names.length; i++) {
            boolean ip = ChainInspector.ipLiteral(names[i]) != null;
            sans[i] = new GeneralName(ip ? GeneralName.iPAddress : GeneralName.dNSName, names[i]);
        }
        builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(sans));
        X509Certificate certificate = sign(builder, issuer == null ? keys : issuer.keys());
        return issuer == null
                ? new Identity(keys, new X509Certificate[] {certificate})
                : new Identity(keys, new X509Certificate[] {certificate, issuer.chain()[0]});
    }

    static Identity leaf(Identity issuer, String... names) throws Exception {
        return leaf(issuer, Instant.now().plus(Duration.ofDays(5)), names);
    }

    /** A leaf for {@code name} whose extended key usage allows client authentication only. */
    static X509Certificate clientAuthLeaf(Identity issuer, String name) throws Exception {
        KeyPair keys = p384();
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                new X500Name(issuer.chain()[0].getSubjectX500Principal().getName()),
                BigInteger.valueOf(SERIAL.incrementAndGet()), Date.from(now.minus(Duration.ofDays(1))),
                Date.from(now.plus(Duration.ofDays(5))), new X500Name("CN=" + name), keys.getPublic());
        builder.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, name)));
        builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth));
        return sign(builder, issuer.keys());
    }

    private static X509Certificate sign(JcaX509v3CertificateBuilder builder, KeyPair signer) throws Exception {
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder(
                        "RSA".equals(signer.getPrivate().getAlgorithm()) ? "SHA256withRSA" : "SHA384withECDSA").build(signer.getPrivate())));
    }

    /** A server context that serves {@code identity}'s chain. */
    static SSLContext context(Identity identity) throws Exception {
        return context(List.of(identity));
    }

    /** A server context that holds every identity and serves the one that fits what the client offers. */
    static SSLContext context(List<Identity> identities) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        for (int i = 0; i < identities.size(); i++) {
            store.setKeyEntry("server" + i, identities.get(i).keys().getPrivate(), PASSWORD, identities.get(i).chain());
        }
        // SunX509 serves the key it has even when expired, as a misconfigured server would.
        KeyManagerFactory keyManagers = KeyManagerFactory.getInstance("SunX509");
        keyManagers.init(store, PASSWORD);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keyManagers.getKeyManagers(), null, null);
        return context;
    }

    /** A TLS server on loopback that completes handshakes with {@code protocols} and {@code groups}, then waits for the client to close. */
    static final class TlsServer implements AutoCloseable {
        private final SSLServerSocket socket;

        TlsServer(Identity identity, String[] protocols, String... groups) throws Exception {
            this(identity, protocols, false, groups);
        }

        TlsServer(Identity identity, String[] protocols, boolean needClientAuth, String... groups) throws Exception {
            this(List.of(identity), protocols, needClientAuth, groups);
        }

        /** Holds every identity and serves the one that fits what the client offers. */
        TlsServer(List<Identity> identities, String[] protocols, boolean needClientAuth, String... groups) throws Exception {
            SSLContext context = context(identities);
            socket = (SSLServerSocket) context.getServerSocketFactory()
                    .createServerSocket(0, 50, InetAddress.getLoopbackAddress());
            SSLParameters parameters = socket.getSSLParameters();
            parameters.setProtocols(protocols);
            parameters.setNeedClientAuth(needClientAuth);
            if (groups.length > 0) {
                parameters.setNamedGroups(groups);
            }
            socket.setSSLParameters(parameters);
            Thread.ofVirtual().start(this::serve);
        }

        int port() {
            return socket.getLocalPort();
        }

        private void serve() {
            while (!socket.isClosed()) {
                try {
                    SSLSocket accepted = (SSLSocket) socket.accept();
                    Thread.ofVirtual().start(() -> {
                        try (accepted) {
                            accepted.setSoTimeout(5_000);
                            accepted.startHandshake();
                            accepted.getInputStream().read();
                        } catch (IOException e) {
                            // The client's refusal or close ends the connection.
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    /** A plain TCP server on loopback that hands every connection to {@code handler}. */
    static final class RawServer implements AutoCloseable {
        private final ServerSocket socket;

        RawServer(Consumer<Socket> handler) throws IOException {
            socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread.ofVirtual().start(() -> {
                while (!socket.isClosed()) {
                    try {
                        Socket accepted = socket.accept();
                        Thread.ofVirtual().start(() -> {
                            try (accepted) {
                                handler.accept(accepted);
                            } catch (IOException e) {
                                // Closed by the client.
                            }
                        });
                    } catch (IOException e) {
                        return;
                    }
                }
            });
        }

        int port() {
            return socket.getLocalPort();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    static void drain(InputStream in) {
        try {
            in.readNBytes(5);
        } catch (IOException e) {
            // Nothing to read.
        }
    }
}
