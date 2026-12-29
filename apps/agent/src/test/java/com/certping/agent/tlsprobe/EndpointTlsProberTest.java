// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import com.certping.agent.model.message.EndpointTlsProbeResult;
import com.certping.agent.model.message.EndpointTlsProbeResult.Acceptance;
import com.certping.agent.model.message.EndpointTlsProbeResult.AddressResult;
import com.certping.agent.model.message.EndpointTlsProbeResult.ChainTrust;
import com.certping.agent.model.message.EndpointTlsProbeResult.KeyAlgorithm;
import com.certping.agent.model.message.EndpointTlsProbeResult.Outcome;
import com.certping.agent.model.message.EndpointTlsProbeResult.PresentedCertificate;
import com.certping.agent.tlsprobe.TestTls.Identity;
import com.certping.agent.tlsprobe.TestTls.RawServer;
import com.certping.agent.tlsprobe.TestTls.TlsServer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import java.io.IOException;
import java.io.InputStream;
import java.net.BindException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;
import java.util.function.IntPredicate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class EndpointTlsProberTest {

    private static final String[] TLS_13 = {"TLSv1.3"};
    private static final String[] TLS_12 = {"TLSv1.2"};
    private static final String[] TLS_12_13 = {"TLSv1.3", "TLSv1.2"};

    private static Identity ca;
    private static Identity localhost;

    @BeforeAll
    static void identities() throws Exception {
        ca = TestTls.ca("Probe Test CA");
        localhost = TestTls.leaf(ca, "localhost");
    }

    /** Resolves every name to loopback and lets the tests dial it. */
    private static EndpointTlsProber prober(Set<TrustAnchor> anchors) {
        return new EndpointTlsProber(Clock.systemUTC(), host -> new InetAddress[] {InetAddress.getLoopbackAddress()},
                EndpointTlsProber::connectSocket, address -> true, () -> ChainInspector.Anchors.only(anchors),
                EndpointTlsProber.Budgets.DEFAULT);
    }

    private static EndpointTlsProber trustingTheTestCa() {
        return prober(Set.of(new TrustAnchor(ca.chain()[0], null)));
    }

    private static boolean runtimeOffersTheHybrid() {
        return NamedGroupSupport.offers(EndpointTlsProber.HYBRID);
    }

    @Test
    void aServerAcceptingX25519MLKEM768IsAccepted() throws Exception {
        assumeTrue(runtimeOffersTheHybrid(), "this runtime's JSSE does not offer X25519MLKEM768");
        try (TlsServer server = new TlsServer(localhost, TLS_12_13, "X25519MLKEM768", "x25519", "secp256r1", "secp384r1")) {
            EndpointTlsProbeResult result = trustingTheTestCa().probe("ept_1", "localhost", server.port());

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
            assertThat(result.getTlsVersion()).isEqualTo("TLS 1.3");
            assertThat(result.getCipherSuite()).startsWith("TLS_");
            assertThat(result.getPqKeyExchange()).isEqualTo(Acceptance.ACCEPTED);
            assertThat(result.getTls12().getAcceptance()).isEqualTo(Acceptance.ACCEPTED);
            assertThat(result.getLegacyTls().getAcceptance()).isEqualTo(Acceptance.REFUSED);
            assertThat(result.getChainTrust()).isEqualTo(ChainTrust.TRUSTED);
            assertThat(result.getErrorCode()).isNull();
        }
    }

    @Test
    void aServerWithoutTheHybridGroupRefusesIt() throws Exception {
        assumeTrue(runtimeOffersTheHybrid(), "this runtime's JSSE does not offer X25519MLKEM768");
        try (TlsServer server = new TlsServer(localhost, TLS_12_13, "x25519", "secp256r1", "secp384r1")) {
            EndpointTlsProbeResult result = trustingTheTestCa().probe("ept_1", "localhost", server.port());

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
            assertThat(result.getTlsVersion()).isEqualTo("TLS 1.3");
            assertThat(result.getPqKeyExchange()).isEqualTo(Acceptance.REFUSED);
            assertThat(result.getOtherPqGroups()).isEqualTo(Acceptance.REFUSED);
            assertThat(result.getOtherPqGroup()).isNull();
        }
    }

    @Test
    void aRuntimeWithoutTheHybridGroupLeavesItNotTested() throws Exception {
        assumeFalse(runtimeOffersTheHybrid(), "this runtime's JSSE offers X25519MLKEM768");
        try (TlsServer server = new TlsServer(localhost, TLS_12_13)) {
            EndpointTlsProbeResult result = trustingTheTestCa().probe("ept_1", "localhost", server.port());

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
            assertThat(result.getPqKeyExchange()).isEqualTo(Acceptance.NOT_TESTED);
        }
    }

    @Test
    void aTls12OnlyServerIsReportedAsTls12() throws Exception {
        try (TlsServer server = new TlsServer(localhost, TLS_12)) {
            EndpointTlsProbeResult result = trustingTheTestCa().probe("ept_1", "localhost", server.port());

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
            assertThat(result.getTlsVersion()).isEqualTo("TLS 1.2");
            assertThat(result.getCipherSuite()).contains("ECDHE_ECDSA");
            assertThat(result.getTls12().getAcceptance()).isEqualTo(Acceptance.ACCEPTED);
            assertThat(result.getTls12().getCipherSuite()).contains("ECDHE_ECDSA");
            assertThat(result.getLegacyTls().getAcceptance()).isEqualTo(Acceptance.REFUSED);
            if (runtimeOffersTheHybrid()) {
                assertThat(result.getPqKeyExchange()).isEqualTo(Acceptance.REFUSED);
            }
        }
    }

    @Test
    void aTls13OnlyServerRefusesTls12() throws Exception {
        try (TlsServer server = new TlsServer(localhost, TLS_13)) {
            EndpointTlsProbeResult result = trustingTheTestCa().probe("ept_1", "localhost", server.port());

            assertThat(result.getTlsVersion()).isEqualTo("TLS 1.3");
            assertThat(result.getTls12().getAcceptance()).isEqualTo(Acceptance.REFUSED);
            assertThat(result.getTls12().getCipherSuite()).isNull();
            assertThat(result.getLegacyTls().getAcceptance()).isEqualTo(Acceptance.REFUSED);
        }
    }

    @Test
    void anUntrustedSelfSignedCertificateIsStillReported() throws Exception {
        Identity selfSigned = TestTls.leaf(null, "localhost");
        try (TlsServer server = new TlsServer(selfSigned, TLS_12_13)) {
            EndpointTlsProbeResult result = prober(Set.of()).probe("ept_1", "localhost", server.port());

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
            assertThat(result.getChainTrust()).isEqualTo(ChainTrust.UNKNOWN_ISSUER);
            assertThat(result.getChainTruncated()).isFalse();
            assertThat(result.getCertificates()).hasSize(1);
            PresentedCertificate leaf = result.getCertificates().getFirst();
            assertThat(leaf.getSubject()).isEqualTo("CN=localhost");
            assertThat(leaf.getIssuer()).isEqualTo("CN=localhost");
            assertThat(leaf.getKeyAlgorithm()).isEqualTo(KeyAlgorithm.ECDSA);
            assertThat(leaf.getKeyBits()).isEqualTo(384);
            assertThat(leaf.getCurve()).isEqualTo("P-384");
            assertThat(leaf.getSignatureAlgorithm()).isEqualTo("SHA384withECDSA");
            assertThat(leaf.isSelfSigned()).isTrue();
            assertThat(leaf.getSerialHex()).isEqualTo(selfSigned.chain()[0].getSerialNumber().toString(16));
            assertThat(leaf.getSha256Fingerprint()).matches("[0-9a-f]{64}");
            assertThat(Instant.parse(leaf.getNotAfter())).isEqualTo(selfSigned.chain()[0].getNotAfter().toInstant());
        }
    }

    @Test
    void aTrustedChainIsReportedLeafFirst() throws Exception {
        try (TlsServer server = new TlsServer(localhost, TLS_12_13)) {
            EndpointTlsProbeResult result = trustingTheTestCa().probe("ept_1", "localhost", server.port());

            assertThat(result.getChainTrust()).isEqualTo(ChainTrust.TRUSTED);
            assertThat(result.getCertificates()).extracting(PresentedCertificate::getSubject)
                    .containsExactly("CN=localhost", "CN=Probe Test CA");
            assertThat(result.getCertificates().getFirst().isSelfSigned()).isFalse();
            assertThat(result.getCertificates().get(1).isSelfSigned()).isTrue();
        }
    }

    @Test
    void aCertificateForAnotherNameIsANameMismatch() throws Exception {
        try (TlsServer server = new TlsServer(TestTls.leaf(ca, "other.example"), TLS_12_13)) {
            EndpointTlsProbeResult result = trustingTheTestCa().probe("ept_1", "localhost", server.port());

            assertThat(result.getChainTrust()).isEqualTo(ChainTrust.NAME_MISMATCH);
        }
    }

    @Test
    void aCertificateProbeDialsTheHostButAsksForTheServerName() throws Exception {
        List<String> resolved = new java.util.concurrent.CopyOnWriteArrayList<>();
        AtomicInteger connections = new AtomicInteger();
        EndpointTlsProber prober = new EndpointTlsProber(Clock.systemUTC(), host -> {
            resolved.add(host);
            return new InetAddress[] {InetAddress.getLoopbackAddress()};
        }, (address, timeout) -> {
            connections.incrementAndGet();
            return EndpointTlsProber.connectSocket(address, timeout);
        }, address -> true, () -> ChainInspector.Anchors.only(Set.of(new TrustAnchor(ca.chain()[0], null))),
                EndpointTlsProber.Budgets.DEFAULT);
        Identity app = TestTls.leaf(ca, "app.example");
        try (TlsServer server = new TlsServer(app, TLS_12_13)) {
            EndpointTlsProbeResult result = prober.probeCertificate("ept_1", "10.0.0.5", server.port(), "app.example", null);

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
            assertThat(result.getChainTrust()).isEqualTo(ChainTrust.TRUSTED);
            assertThat(result.getHost()).isEqualTo("10.0.0.5");
            assertThat(result.getServerName()).isEqualTo("app.example");
            assertThat(result.getPqKeyExchange()).isNull();
            assertThat(resolved).containsExactly("10.0.0.5");
            assertThat(connections).hasValue(1);
        }
    }

    @Test
    void aCertificateProbeKeepsTheAddressRules() {
        EndpointTlsProbeResult result = new EndpointTlsProber(Clock.systemUTC())
                .probeCertificate("ept_1", "127.0.0.1", 443, "app.example", null);

        assertThat(result.getOutcome()).isEqualTo(Outcome.NOT_ALLOWED);
    }

    @Test
    void aServerWithBothKeyTypesShowsTheOneOfTheDeployedKey() throws Exception {
        Instant expiry = Instant.now().plus(Duration.ofDays(5));
        Identity rsaCa = TestTls.ca("Probe RSA CA", TestTls.rsa());
        Identity rsa = TestTls.leaf(rsaCa, TestTls.rsa(), expiry, "localhost");
        Identity ecdsaFromRsaCa = TestTls.leaf(rsaCa, expiry, "localhost");
        for (String[] protocols : List.of(TLS_13, TLS_12, TLS_12_13)) {
            assertEachDeployedKeyIsShown(List.of(rsa, localhost), protocols);
            assertEachDeployedKeyIsShown(List.of(rsa, ecdsaFromRsaCa), protocols);
        }
        // Over TLS 1.3 alone an RSA certificate from an ECDSA CA cannot be told apart this way.
        Identity rsaFromEcdsaCa = TestTls.leaf(ca, TestTls.rsa(), expiry, "localhost");
        for (String[] protocols : List.of(TLS_12, TLS_12_13)) {
            assertEachDeployedKeyIsShown(List.of(rsaFromEcdsaCa, localhost), protocols);
        }
    }

    private static void assertEachDeployedKeyIsShown(List<Identity> held, String[] protocols) throws Exception {
        try (TlsServer server = new TlsServer(held, protocols, false)) {
            for (KeyAlgorithm deployed : List.of(KeyAlgorithm.RSA, KeyAlgorithm.ECDSA)) {
                EndpointTlsProbeResult result = trustingTheTestCa()
                        .probeCertificate("0", "localhost", server.port(), null, deployed.name());

                assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
                assertThat(result.getCertificates().getFirst().getKeyAlgorithm())
                        .as("%s over %s", deployed, String.join(",", protocols)).isEqualTo(deployed);
            }
        }
    }

    @Test
    void aServerWithOnlyTheOtherKeyTypeStillShowsItsCertificate() throws Exception {
        for (String[] protocols : List.of(TLS_13, TLS_12)) {
            try (TlsServer server = new TlsServer(localhost, protocols)) {
                EndpointTlsProbeResult result = trustingTheTestCa()
                        .probeCertificate("0", "localhost", server.port(), null, "RSA");

                assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
                assertThat(result.getCertificates().getFirst().getKeyAlgorithm()).isEqualTo(KeyAlgorithm.ECDSA);
            }
        }
    }

    @Test
    void aCertificateProbeLooksAtEveryAddressOfTheName() throws Exception {
        Identity old = TestTls.leaf(ca, "localhost");
        InetAddress first = InetAddress.getByName("192.0.2.1");
        InetAddress stale = InetAddress.getByName("192.0.2.2");
        InetAddress down = InetAddress.getByName("192.0.2.3");
        InetAddress refused = InetAddress.getByName("169.254.169.254");
        try (TlsServer current = new TlsServer(localhost, TLS_12_13); TlsServer other = new TlsServer(old, TLS_12_13)) {
            List<InetAddress> dialed = new java.util.concurrent.CopyOnWriteArrayList<>();
            EndpointTlsProbeResult result = resolvingTo((address, timeout) -> {
                dialed.add(address.getAddress());
                if (address.getAddress().equals(down)) {
                    throw new ConnectException("Connection refused");
                }
                return EndpointTlsProber.connectSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                        address.getAddress().equals(stale) ? other.port() : current.port()), timeout);
            }, first, refused, stale, down, first).probeCertificate("0", "www.example.com", 443, null, null);

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
            assertThat(result.getAddresses()).extracting(AddressResult::getAddress, AddressResult::getOutcome,
                    AddressResult::getErrorCode, AddressResult::getSha256Fingerprint).containsExactly(
                    tuple("192.0.2.1", Outcome.HANDSHAKE_COMPLETED, null, ChainInspector.fingerprint(localhost.chain()[0])),
                    tuple("192.0.2.2", Outcome.HANDSHAKE_COMPLETED, null, ChainInspector.fingerprint(old.chain()[0])),
                    tuple("192.0.2.3", Outcome.UNREACHABLE, "CONNECTION_REFUSED", null));
            assertThat(result.getAddressesSkipped()).isEqualTo(1);
            assertThat(dialed).containsExactlyInAnyOrder(first, stale, down);
        }
    }

    @Test
    void aCertificateProbeStopsAtTheAddressCapAndSaysSo() throws Exception {
        InetAddress[] many = new InetAddress[EndpointTlsProber.MAX_ADDRESSES + 3];
        for (int i = 0; i < many.length; i++) {
            many[i] = InetAddress.getByName("192.0.2." + (i + 1));
        }
        try (TlsServer server = new TlsServer(localhost, TLS_12_13)) {
            EndpointTlsProbeResult result = resolvingTo(toLoopback(server.port()), many)
                    .probeCertificate("0", "www.example.com", 443, null, null);

            assertThat(result.getAddresses()).hasSize(EndpointTlsProber.MAX_ADDRESSES);
            assertThat(result.getAddressesSkipped()).isEqualTo(3);
        }
    }

    @Test
    void anIpv6AddressTheAgentHasNoNetworkForIsLeftOutUnlessItIsTheOnlyOne() throws Exception {
        InetAddress ipv4 = InetAddress.getByName("192.0.2.1");
        InetAddress ipv6 = InetAddress.getByName("2001:db8::1");
        for (IOException noNetwork : List.of(new SocketException("Network is unreachable"),
                new SocketException("Network unreachable"), new BindException("Cannot assign requested address"))) {
            try (TlsServer server = new TlsServer(localhost, TLS_12_13)) {
                EndpointTlsProber.Connector ipv4Only = (address, timeout) -> {
                    if (address.getAddress().equals(ipv6)) {
                        throw noNetwork;
                    }
                    return toLoopback(server.port()).connect(address, timeout);
                };
                EndpointTlsProbeResult both = resolvingTo(ipv4Only, ipv6, ipv4)
                        .probeCertificate("0", "www.example.com", 443, null, null);
                assertThat(both.getAddresses()).extracting(AddressResult::getAddress).containsExactly("192.0.2.1");
                assertThat(both.getAddressesSkipped()).isEqualTo(1);

                EndpointTlsProbeResult alone = resolvingTo(ipv4Only, ipv6)
                        .probeCertificate("0", "www.example.com", 443, null, null);
                assertThat(alone.getOutcome()).isEqualTo(Outcome.UNREACHABLE);
                assertThat(alone.getAddresses()).extracting(AddressResult::getOutcome).containsExactly(Outcome.UNREACHABLE);
            }
        }
    }

    @Test
    void theFullProbeStillLooksAtTheFirstAddressThatAnswers() throws Exception {
        try (TlsServer server = new TlsServer(localhost, TLS_12_13)) {
            List<InetAddress> dialed = new java.util.concurrent.CopyOnWriteArrayList<>();
            EndpointTlsProbeResult result = resolvingTo((address, timeout) -> {
                dialed.add(address.getAddress());
                return toLoopback(server.port()).connect(address, timeout);
            }, InetAddress.getByName("192.0.2.1"), InetAddress.getByName("192.0.2.2")).probe("ept_1", "www.example.com", 443);

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
            assertThat(result.getAddresses()).isNull();
            assertThat(result.getAddressesSkipped()).isNull();
            assertThat(dialed).containsOnly(InetAddress.getByName("192.0.2.1"));
        }
    }

    private static EndpointTlsProber.Connector toLoopback(int port) {
        return (address, timeout) -> EndpointTlsProber.connectSocket(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), port), timeout);
    }

    /** The default address rules over a name with these addresses. */
    private static EndpointTlsProber resolvingTo(EndpointTlsProber.Connector connector, InetAddress... addresses) {
        return new EndpointTlsProber(Clock.systemUTC(), host -> addresses, connector, EndpointTlsProber::dialable,
                () -> ChainInspector.Anchors.only(Set.of()), EndpointTlsProber.Budgets.DEFAULT);
    }

    @Test
    void aWildcardCoversOneLabel() throws Exception {
        try (TlsServer server = new TlsServer(TestTls.leaf(ca, "*.corp.example"), TLS_12_13)) {
            assertThat(trustingTheTestCa().probe("ept_1", "intranet.corp.example", server.port()).getChainTrust())
                    .isEqualTo(ChainTrust.TRUSTED);
            assertThat(trustingTheTestCa().probe("ept_1", "a.b.corp.example", server.port()).getChainTrust())
                    .isEqualTo(ChainTrust.NAME_MISMATCH);
        }
    }

    @Test
    void anIpHostIsMatchedAgainstIpSans() throws Exception {
        try (TlsServer server = new TlsServer(TestTls.leaf(ca, "127.0.0.1"), TLS_12_13)) {
            EndpointTlsProber prober = new EndpointTlsProber(Clock.systemUTC(), InetAddress::getAllByName,
                    EndpointTlsProber::connectSocket, address -> true,
                    () -> ChainInspector.Anchors.only(Set.of(new TrustAnchor(ca.chain()[0], null))),
                    EndpointTlsProber.Budgets.DEFAULT);

            assertThat(prober.probe("ept_1", "127.0.0.1", server.port()).getChainTrust()).isEqualTo(ChainTrust.TRUSTED);
        }
    }

    @Test
    void anExpiredLeafIsExpired() throws Exception {
        Identity expired = TestTls.leaf(ca, Instant.now().minus(Duration.ofDays(1)), "localhost");
        try (TlsServer server = new TlsServer(expired, TLS_12_13)) {
            EndpointTlsProbeResult result = trustingTheTestCa().probe("ept_1", "localhost", server.port());

            assertThat(result.getChainTrust()).isEqualTo(ChainTrust.EXPIRED);
        }
    }

    @Test
    void loopbackIsNotDialedUnderTheDefaultPolicy() throws Exception {
        try (TlsServer server = new TlsServer(localhost, TLS_12_13)) {
            EndpointTlsProbeResult result = new EndpointTlsProber(Clock.systemUTC())
                    .probe("ept_1", "127.0.0.1", server.port());

            assertThat(result.getOutcome()).isEqualTo(Outcome.NOT_ALLOWED);
            assertThat(result.getErrorCode()).isEqualTo("ADDRESS_NOT_ALLOWED");
            assertThat(result.getTlsVersion()).isNull();
            assertThat(result.getCertificates()).isNull();
        }
    }

    @Test
    void privateAddressesAreDialableAndLocalOnesAreNot() throws Exception {
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("10.1.2.3"))).isTrue();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("192.168.0.10"))).isTrue();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("172.16.0.1"))).isTrue();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("fd00::1"))).isTrue();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("127.0.0.1"))).isFalse();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("::1"))).isFalse();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("169.254.169.254"))).isFalse();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("fe80::1"))).isFalse();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("0.0.0.0"))).isFalse();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("224.0.0.1"))).isFalse();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("64:ff9b::a9fe:a9fe"))).isFalse();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("64:ff9b::7f00:1"))).isFalse();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("64:ff9b::a01:203"))).isTrue();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("64:ff9b:1::a01:203"))).isFalse();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("0.1.2.3"))).isFalse();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("100.100.100.200"))).isFalse();
        assertThat(EndpointTlsProber.dialable(InetAddress.getByName("fd00:ec2::254"))).isFalse();
    }

    @Test
    void aClosedPortIsUnreachable() throws Exception {
        int port;
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            port = socket.getLocalPort();
        }
        EndpointTlsProbeResult result = prober(Set.of()).probe("ept_1", "localhost", port);

        assertThat(result.getOutcome()).isEqualTo(Outcome.UNREACHABLE);
        assertThat(result.getErrorCode()).isEqualTo("CONNECTION_REFUSED");
        assertThat(result.getPqKeyExchange()).isNull();
    }

    @Test
    void aNameThatDoesNotResolveHasNoAddress() {
        EndpointTlsProber prober = new EndpointTlsProber(Clock.systemUTC(), host -> {
            throw new UnknownHostException(host);
        }, EndpointTlsProber::connectSocket, address -> true, () -> ChainInspector.Anchors.only(Set.of()), EndpointTlsProber.Budgets.DEFAULT);

        EndpointTlsProbeResult result = prober.probe("ept_1", "nowhere.invalid", 443);

        assertThat(result.getOutcome()).isEqualTo(Outcome.NO_ADDRESS);
        assertThat(result.getErrorCode()).isEqualTo("NAME_NOT_RESOLVED");
    }

    @Test
    void aServerThatIsNotTlsFailsTheHandshake() throws Exception {
        try (RawServer server = new RawServer(socket -> {
            try {
                TestTls.drain(socket.getInputStream());
                socket.getOutputStream().write("HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                socket.getOutputStream().flush();
            } catch (Exception e) {
                // The client went away.
            }
        })) {
            EndpointTlsProbeResult result = prober(Set.of()).probe("ept_1", "localhost", server.port());

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_FAILED);
            assertThat(result.getErrorMessage()).isNotBlank().hasSizeLessThanOrEqualTo(EndpointTlsProber.MAX_ERROR_MESSAGE);
        }
    }

    @Test
    void aServerThatNeverAnswersFailsTheHandshakeWithinItsBudget() throws Exception {
        try (RawServer server = new RawServer(socket -> LockSupport.parkNanos(Duration.ofSeconds(5).toNanos()))) {
            EndpointTlsProber prober = new EndpointTlsProber(Clock.systemUTC(),
                    host -> new InetAddress[] {InetAddress.getLoopbackAddress()}, EndpointTlsProber::connectSocket,
                    address -> true, () -> ChainInspector.Anchors.only(Set.of()),
                    new EndpointTlsProber.Budgets(Duration.ofMillis(500), Duration.ofMillis(300), Duration.ofSeconds(2)));
            long started = System.nanoTime();

            EndpointTlsProbeResult result = prober.probe("ept_1", "localhost", server.port());

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_FAILED);
            assertThat(result.getErrorCode()).isEqualTo("HANDSHAKE_TIMEOUT");
            assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(2));
        }
    }

    @Test
    void anInvalidPortIsNotDialed() {
        EndpointTlsProbeResult result = prober(Set.of()).probe("ept_1", "localhost", 0);

        assertThat(result.getOutcome()).isEqualTo(Outcome.NOT_ALLOWED);
        assertThat(result.getErrorCode()).isEqualTo("INVALID_PORT");
    }

    @Test
    void aServerOnlyRefusingWhatJsseOffersIsToldApartByTheRawHellos() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        try (RawServer server = answering(connections, 0x0303, 0x009C)) {
            EndpointTlsProbeResult result = prober(Set.of()).probe("ept_1", "localhost", server.port());

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_FAILED);
            assertThat(result.getErrorCode()).isEqualTo("CLIENT_SUITES_DISABLED");
            assertThat(result.getTls12().getAcceptance()).isEqualTo(Acceptance.ACCEPTED);
            assertThat(result.getTls12().getCipherSuite()).isEqualTo("TLS_RSA_WITH_AES_128_GCM_SHA256");
        }
    }

    @Test
    void aLegacyOnlyServerIsReportedAsSuch() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        try (RawServer server = answering(connections, 0x0301, 0x002F)) {
            EndpointTlsProbeResult result = prober(Set.of()).probe("ept_1", "localhost", server.port());

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_FAILED);
            assertThat(result.getErrorCode()).isEqualTo("LEGACY_TLS_ONLY");
            assertThat(result.getTls12().getAcceptance()).isEqualTo(Acceptance.REFUSED);
            assertThat(result.getLegacyTls().getAcceptance()).isEqualTo(Acceptance.ACCEPTED);
        }
    }

    /**
     * Sends a handshake_failure alert to every hello except one whose version field is {@code version},
     * which gets a ServerHello for it. JSSE's own hellos say TLS 1.2 there, so the TLS 1.2 case skips the
     * first connection, JSSE's.
     */
    private static RawServer answering(AtomicInteger connections, int version, int suite)
            throws IOException {
        return answering(connections, version, suite, n -> false);
    }

    /** As above, but resets the connections {@code reset} picks, after reading their hello. */
    private static RawServer answering(AtomicInteger connections, int version, int suite, IntPredicate reset)
            throws IOException {
        return new RawServer(socket -> {
            try {
                int n = connections.incrementAndGet();
                InputStream in = socket.getInputStream();
                byte[] header = in.readNBytes(5);
                byte[] body = in.readNBytes(((header[3] & 0xFF) << 8) | (header[4] & 0xFF));
                if (reset.test(n)) {
                    socket.setSoLinger(true, 0);
                    socket.close();
                    return;
                }
                int offered = body.length > 6 ? ((body[4] & 0xFF) << 8) | (body[5] & 0xFF) : 0;
                boolean answer = offered == version || (version <= 0x0302 && offered == 0x0302);
                if (version == 0x0303) {
                    answer = n >= 2 && offered == 0x0303;
                }
                socket.getOutputStream().write(answer ? RawTlsHelloTest.serverHello(version, suite)
                        : new byte[] {0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28});
                socket.getOutputStream().flush();
                in.read();
            } catch (IOException e) {
                // The client went away.
            }
        });
    }

    @Test
    void aLookupThatTakesTooLongHasNoAddress() {
        EndpointTlsProber prober = new EndpointTlsProber(Clock.systemUTC(), host -> {
            LockSupport.parkNanos(Duration.ofSeconds(3).toNanos());
            return new InetAddress[] {InetAddress.getLoopbackAddress()};
        }, EndpointTlsProber::connectSocket, address -> true, () -> ChainInspector.Anchors.only(Set.of()),
                new EndpointTlsProber.Budgets(Duration.ofMillis(200), Duration.ofMillis(200), Duration.ofSeconds(2)));

        EndpointTlsProbeResult result = prober.probe("ept_1", "slow.example.com", 443);

        assertThat(result.getOutcome()).isEqualTo(Outcome.NO_ADDRESS);
        assertThat(result.getErrorCode()).isEqualTo("RESOLUTION_TIMEOUT");
    }

    @Test
    void aLookupThatFailsHasNoAddress() {
        EndpointTlsProber prober = new EndpointTlsProber(Clock.systemUTC(), host -> {
            throw new IOException("resolver down");
        }, EndpointTlsProber::connectSocket, address -> true, () -> ChainInspector.Anchors.only(Set.of()), EndpointTlsProber.Budgets.DEFAULT);

        EndpointTlsProbeResult result = prober.probe("ept_1", "example.com", 443);

        assertThat(result.getOutcome()).isEqualTo(Outcome.NO_ADDRESS);
        assertThat(result.getErrorCode()).isEqualTo("RESOLUTION_FAILED");
        assertThat(result.getErrorMessage()).contains("resolver down");
    }

    @Test
    void aHostTheJobNeverReachedIsNotProbed() {
        EndpointTlsProbeResult result = prober(Set.of()).notProbed("ept_1", "example.com", 443, "PROBE_TIMEOUT", "late");

        assertThat(result.getOutcome()).isEqualTo(Outcome.NOT_PROBED);
        assertThat(result.getCheckedAt()).isNotBlank();
    }

    @Test
    void aLeafForClientsOnlyIsInvalid() throws Exception {
        var leaf = TestTls.clientAuthLeaf(ca, "client.example.com");

        assertThat(ChainInspector.judge(List.of(leaf, ca.chain()[0]), "client.example.com", Instant.now(),
                ChainInspector.Anchors.only(Set.of(new TrustAnchor(ca.chain()[0], null))))).isEqualTo(ChainTrust.INVALID);
    }

    @Test
    void aChainReachingOnlyAnAddedRootIsAPrivateCa() throws Exception {
        List<X509Certificate> chain = List.of(localhost.chain());
        Set<TrustAnchor> added = Set.of(new TrustAnchor(ca.chain()[0], null));
        Identity publicRoot = TestTls.ca("Public Root");

        assertThat(ChainInspector.judge(chain, "localhost", Instant.now(),
                new ChainInspector.Anchors(Set.of(new TrustAnchor(publicRoot.chain()[0], null)), added)))
                .isEqualTo(ChainTrust.PRIVATE_CA);
        assertThat(ChainInspector.judge(chain, "localhost", Instant.now(), ChainInspector.Anchors.only(added)))
                .isEqualTo(ChainTrust.TRUSTED);
        assertThat(ChainInspector.judge(chain, "localhost", Instant.now(),
                ChainInspector.Anchors.only(Set.of(new TrustAnchor(publicRoot.chain()[0], null)))))
                .isEqualTo(ChainTrust.UNKNOWN_ISSUER);
    }

    @Test
    void theJdksOwnRootsAreReadApartFromTheEffectiveStore() {
        ChainInspector.Anchors anchors = new EndpointTlsProber.JvmTrustAnchors().get();

        assertThat(anchors.builtIn()).isNotEmpty();
        assertThat(anchors.effective()).extracting(TrustAnchor::getTrustedCert)
                .containsAll(anchors.builtIn().stream().map(TrustAnchor::getTrustedCert).toList());
    }

    @Test
    void anUnreadableBuiltInStoreDoesNotMakeAPublicChainAPrivateCa() {
        Set<TrustAnchor> effective = Set.of(new TrustAnchor(ca.chain()[0], null));
        ChainInspector.Anchors anchors = new EndpointTlsProber.JvmTrustAnchors(
                Path.of("does-not-exist", "cacerts"), () -> effective).get();

        assertThat(ChainInspector.judge(List.of(localhost.chain()), "localhost", Instant.now(), anchors))
                .isEqualTo(ChainTrust.TRUSTED);
    }

    @Test
    void aTls12ServerRequiringAClientCertificateStillShowsItsHandshake() throws Exception {
        try (TlsServer server = new TlsServer(localhost, TLS_12, true)) {
            EndpointTlsProbeResult result = trustingTheTestCa().probe("ept_1", "localhost", server.port());

            assertThat(result.getOutcome()).isEqualTo(Outcome.HANDSHAKE_COMPLETED);
            assertThat(result.getTlsVersion()).isEqualTo("TLS 1.2");
            assertThat(result.getTls12().getAcceptance()).isEqualTo(Acceptance.ACCEPTED);
        }
    }

    @Test
    void aFollowUpTheServerResetIsTriedAgainAlone() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        try (RawServer server = answering(connections, 0x0301, 0x002F, n -> n == 2 || n == 3)) {
            EndpointTlsProbeResult result = prober(Set.of()).probe("ept_1", "localhost", server.port());

            assertThat(result.getErrorCode()).isEqualTo("LEGACY_TLS_ONLY");
            assertThat(result.getTls12().getAcceptance()).isEqualTo(Acceptance.REFUSED);
            assertThat(result.getLegacyTls().getAcceptance()).isEqualTo(Acceptance.ACCEPTED);
            assertThat(connections).hasValue(5);
        }
    }

    @Test
    void theAgentsOwnAddressesAreNotDialed() throws Exception {
        InetAddress own = Collections.list(NetworkInterface.getNetworkInterfaces()).stream()
                .flatMap(i -> Collections.list(i.getInetAddresses()).stream())
                .filter(a -> !a.isLoopbackAddress() && !a.isLinkLocalAddress())
                .findFirst().orElse(null);
        assumeTrue(own != null, "no non-loopback interface address");

        assertThat(EndpointTlsProber.dialable(own)).isFalse();
    }

    @Test
    void anAlertIsToldFromAReset() {
        assertThat(EndpointTlsProber.alertReceived(new IOException("wrapped",
                new SSLException("Received fatal alert: handshake_failure")))).isTrue();
        assertThat(EndpointTlsProber.alertReceived(new SocketException("Connection reset"))).isFalse();
        assertThat(EndpointTlsProber.connectionReset(new SSLException("closed", new SocketException("Connection reset"))))
                .isTrue();
        assertThat(EndpointTlsProber.connectionReset(new SSLHandshakeException("Received fatal alert: handshake_failure")))
                .isFalse();
    }
}
