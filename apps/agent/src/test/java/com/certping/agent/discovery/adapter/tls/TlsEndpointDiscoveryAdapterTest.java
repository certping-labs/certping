// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.discovery.adapter.tls;

import com.certping.agent.discovery.DiscoveryResult;
import com.certping.agent.config.AgentProperties;
import com.certping.agent.exception.PermanentAgentException;
import com.certping.agent.exception.RetryableAgentException;
import com.certping.agent.listener.RetryPolicy;
import com.certping.agent.model.enums.TargetType;
import com.certping.agent.model.message.CertDiscoveryMessage;
import com.certping.agent.model.message.DiscoveredCertEntry;
import com.certping.agent.model.message.DiscoveryFailedScope;
import com.certping.agent.model.message.DiscoveryFailedScope.ScopeType;
import com.certping.agent.model.message.EndpointTlsProbeResult;
import com.certping.agent.model.message.EndpointTlsProbeResult.ChainTrust;
import com.certping.agent.model.message.EndpointTlsProbeResult.Outcome;
import com.certping.agent.model.message.EndpointTlsProbeResult.PresentedCertificate;
import com.certping.agent.model.message.TlsEndpointData;
import com.certping.agent.ssl.TestCertificates;
import com.certping.agent.tlsprobe.StartTls;
import com.certping.agent.tlsprobe.TlsEndpointScan;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

class TlsEndpointDiscoveryAdapterTest {

    private static final ObjectMapper JSON = JsonMapper.builder().build();

    private static TlsEndpointDiscoveryAdapter adapter(TlsEndpointDiscoveryAdapter.Scanner scanner) {
        return new TlsEndpointDiscoveryAdapter(JSON, Clock.systemUTC(), scanner, Duration.ZERO);
    }

    private static CertDiscoveryMessage message(String scope) {
        CertDiscoveryMessage message = new CertDiscoveryMessage();
        message.setTargetType(TargetType.TLS_ENDPOINTS);
        message.setOrganizationId("org-1");
        message.setCredentialScopeJson(scope);
        message.setRequestedAt(Instant.now().toString());
        return message;
    }

    private static String scope(String targets, String ports) {
        return "{\"targets\":[" + targets + "]," + ports + ",\"activeScanApproved\":true}";
    }

    private static X509Certificate certificate(String commonName, BigInteger serial, Instant notAfter, String... names) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keys = generator.generateKeyPair();
        var subject = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, new DERUTF8String(commonName)).build();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(subject, serial,
                Date.from(notAfter.minus(Duration.ofDays(30))), Date.from(notAfter), subject, keys.getPublic());
        if (names.length > 0) {
            builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(
                    java.util.Arrays.stream(names).map(name -> new GeneralName(GeneralName.dNSName, name)).toArray(GeneralName[]::new)));
        }
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keys.getPrivate())));
    }

    private static TlsEndpointScan served(String host, int port, X509Certificate leaf) {
        PresentedCertificate presented = PresentedCertificate.builder()
                .subject(leaf.getSubjectX500Principal().getName()).issuer(leaf.getIssuerX500Principal().getName())
                .serialHex(leaf.getSerialNumber().toString(16)).sha256Fingerprint("ab").selfSigned(true).build();
        return new TlsEndpointScan(EndpointTlsProbeResult.builder().host(host).port(port).outcome(Outcome.HANDSHAKE_COMPLETED)
                .tlsVersion("TLS 1.3").cipherSuite("TLS_AES_256_GCM_SHA384").chainTrust(ChainTrust.UNKNOWN_ISSUER)
                .certificates(List.of(presented)).build(), leaf, "X25519MLKEM768", true);
    }

    private static TlsEndpointScan failed(String host, int port, Outcome outcome, String code) {
        return new TlsEndpointScan(EndpointTlsProbeResult.builder().host(host).port(port).outcome(outcome)
                .errorCode(code).errorMessage("why").build(), null, null, null);
    }

    @Test
    void reportsTheCertificateWithTheEndpointAndTheHandshake() throws Exception {
        X509Certificate leaf = certificate("one.example.test", BigInteger.valueOf(0xABCD), Instant.now().plus(Duration.ofDays(9)),
                "WWW.example.test", "one.example.test");
        Map<Integer, String> startTls = new ConcurrentHashMap<>();

        DiscoveryResult result = adapter((host, port, mode) -> {
            startTls.put(port, String.valueOf(mode));
            return served(host, port, leaf);
        }).discoverWithFailedScopes(message(scope("\"one.example.test\"", "\"tlsPorts\":[443],\"smtpPorts\":[25],\"imapPorts\":[143]")));

        assertThat(startTls).containsExactlyInAnyOrderEntriesOf(
                Map.of(443, "null", 25, StartTls.SMTP.name(), 143, StartTls.IMAP.name()));
        assertThat(result.failedScopes()).isEmpty();
        assertThat(result.certificates()).extracting(DiscoveredCertEntry::getResourceId).containsExactly(
                "tls://one.example.test:443", "tls://one.example.test:25", "tls://one.example.test:143");
        DiscoveredCertEntry entry = result.certificates().getFirst();
        assertThat(entry.getDomain()).isEqualTo("www.example.test");
        assertThat(entry.getSanDomains()).containsExactly("www.example.test", "one.example.test");
        assertThat(entry.getSerialNumber()).isEqualTo("AB:CD");
        assertThat(entry.getKeyAlgorithm()).isEqualTo("EC-256");
        assertThat(entry.getCurveName()).isEqualTo("secp256r1");
        assertThat(entry.getCertStatus()).isEqualTo("ISSUED");
        assertThat(entry.getNotAfter()).isEqualTo(leaf.getNotAfter().toInstant().toString());
        TlsEndpointData data = entry.getTlsEndpointData();
        assertThat(data.getHost()).isEqualTo("one.example.test");
        assertThat(data.getPort()).isEqualTo(443);
        assertThat(data.getProtocol()).isEqualTo(TlsEndpointData.Protocol.TLS);
        assertThat(data.getTlsVersion()).isEqualTo("TLS 1.3");
        assertThat(data.getKeyExchangeGroup()).isEqualTo("X25519MLKEM768");
        assertThat(data.getPostQuantumKeyExchange()).isTrue();
        assertThat(data.getChainTrust()).isEqualTo(ChainTrust.UNKNOWN_ISSUER);
        assertThat(data.getChain()).hasSize(1);
    }

    @Test
    void anEcCertificateSignedWithRsaCarriesTheIssuersKeySize() {
        X509Certificate leaf = TestCertificates.ecP256SignedByRsa(2048, "SHA256withRSA");

        assertThat(adapter((host, port, mode) -> served(host, port, leaf)).discover(message(scope("\"192.0.2.1\"", "\"tlsPorts\":[443]"))))
                .singleElement().satisfies(entry -> {
                    assertThat(entry.getKeySize()).isEqualTo(256);
                    assertThat(entry.getSignatureKeySize()).isEqualTo(2048);
                });
    }

    @Test
    void anExpiredCertificateIsReportedAsExpired() throws Exception {
        X509Certificate leaf = certificate("old.example.test", BigInteger.TWO, Instant.now().minus(Duration.ofDays(1)));

        assertThat(adapter((host, port, mode) -> served(host, port, leaf)).discover(message(scope("\"192.0.2.1\"", "\"tlsPorts\":[443]"))))
                .singleElement().satisfies(entry -> {
                    assertThat(entry.getCertStatus()).isEqualTo("EXPIRED");
                    assertThat(entry.getDomain()).isEqualTo("old.example.test");
                });
    }

    /** The endpoint writes the certificate: what it can put in a name or a serial number is bounded and cleaned. */
    @Test
    void aHostileCertificateIsBoundedAndCleaned() throws Exception {
        String[] names = IntStream.range(0, 500).mapToObj(i -> i == 0 ? "bad\u0000name" : "n" + i + ".example.test").toArray(String[]::new);
        X509Certificate leaf = certificate("evil\u0000\u202E" + "x".repeat(5000), BigInteger.ONE.shiftLeft(4000),
                Instant.now().plus(Duration.ofDays(9)), names);

        DiscoveredCertEntry entry = adapter((host, port, mode) -> served(host, port, leaf))
                .discover(message(scope("\"192.0.2.1\"", "\"tlsPorts\":[443]"))).getFirst();

        assertThat(entry.getSanDomains()).hasSize(100).doesNotContain("bad\u0000name");
        assertThat(entry.getDomain()).isEqualTo("n1.example.test");
        assertThat(entry.getSerialNumber()).isNull();
        assertThat(entry.getSubjectDn()).hasSizeLessThanOrEqualTo(256).doesNotContain("\u0000", "\u202E");
        assertThat(entry.getTlsEndpointData().getChain().getFirst().getSubject())
                .hasSizeLessThanOrEqualTo(256).doesNotContain("\u0000", "\u202E");
        assertThat(entry.getTlsEndpointData().getChain().getFirst().getSerialHex()).isNull();
        assertThat(JSON.writeValueAsString(entry)).doesNotContain("\\u0000");
    }

    /** A certificate without a usable name is listed under the host that serves it. */
    @Test
    void aCertificateWithoutANameIsListedUnderItsHost() throws Exception {
        X509Certificate leaf = certificate("Some Appliance", BigInteger.ONE, Instant.now().plus(Duration.ofDays(9)));

        assertThat(adapter((host, port, mode) -> served(host, port, leaf)).discover(message(scope("\"192.0.2.1\"", "\"tlsPorts\":[443]"))))
                .singleElement().extracting(DiscoveredCertEntry::getDomain).isEqualTo("192.0.2.1");
    }

    /** A host the scope names must answer; an address of a range need not have anything listening. */
    @Test
    void aNamedEndpointThatFailsIsAFailedScopeAndARangeMemberIsSkipped() {
        DiscoveryResult result = adapter((host, port, mode) -> failed(host, port, Outcome.UNREACHABLE, "CONNECTION_REFUSED"))
                .discoverWithFailedScopes(message(scope("\"one.example.test\",\"192.0.2.0/30\"", "\"tlsPorts\":[443]")));

        assertThat(result.certificates()).isEmpty();
        assertThat(result.failedScopes()).containsExactly(DiscoveryFailedScope.of(
                ScopeType.TLS_ENDPOINT, "one.example.test:443", "CONNECTION_REFUSED", "why"));
    }

    @Test
    void manyFailuresBecomeOneScopeThatCoversTheScan() {
        String targets = String.join(",", IntStream.range(0, 101).mapToObj(i -> "\"h" + i + ".example.test\"").toList());

        assertThat(adapter((host, port, mode) -> failed(host, port, Outcome.UNREACHABLE, "CONNECT_TIMEOUT"))
                .discoverWithFailedScopes(message(scope(targets, "\"tlsPorts\":[443]"))).failedScopes())
                .singleElement().satisfies(scope -> {
                    assertThat(scope.getScopeType()).isEqualTo(ScopeType.TLS_ENDPOINT);
                    assertThat(scope.getScopeId()).isNull();
                    assertThat(scope.getMessage()).contains("101");
                });
    }

    @Test
    void aScannerThatThrowsFailsOnlyItsEndpoint() throws Exception {
        X509Certificate leaf = certificate("ok.example.test", BigInteger.ONE, Instant.now().plus(Duration.ofDays(9)));

        DiscoveryResult result = adapter((host, port, mode) -> {
            if (host.startsWith("bad")) {
                throw new IllegalStateException("boom");
            }
            return served(host, port, leaf);
        }).discoverWithFailedScopes(message(scope("\"bad.example.test\",\"ok.example.test\"", "\"tlsPorts\":[443]")));

        assertThat(result.certificates()).hasSize(1);
        assertThat(result.failedScopes()).singleElement().extracting(DiscoveryFailedScope::getErrorCode).isEqualTo("SCAN_ERROR");
    }

    @Test
    void connectionsAreBoundedAndPaced() {
        AtomicInteger open = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        TlsEndpointDiscoveryAdapter paced = new TlsEndpointDiscoveryAdapter(JSON, Clock.systemUTC(), (host, port, mode) -> {
            most.accumulateAndGet(open.incrementAndGet(), Math::max);
            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            open.decrementAndGet();
            return failed(host, port, Outcome.UNREACHABLE, "CONNECT_TIMEOUT");
        }, Duration.ofMillis(5));
        long started = System.nanoTime();

        paced.discoverWithFailedScopes(message(scope("\"192.0.2.0/25\"", "\"tlsPorts\":[443]")));

        assertThat(most.get()).isBetween(2, TlsEndpointDiscoveryAdapter.PARALLEL);
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isGreaterThanOrEqualTo(Duration.ofMillis(127 * 5));
    }

    /**
     * The limits hold for the agent, not for each job: a second scan opens nothing while one runs. It is put back on
     * the queue rather than kept waiting, so scans take one job slot at most.
     */
    @Test
    void aSecondScanWaitsOnTheQueueUntilTheFirstIsDone() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch finish = new CountDownLatch(1);
        Set<String> scanned = ConcurrentHashMap.newKeySet();
        TlsEndpointDiscoveryAdapter adapter = adapter((host, port, mode) -> {
            scanned.add(host);
            started.countDown();
            try {
                finish.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return failed(host, port, Outcome.UNREACHABLE, "CONNECT_TIMEOUT");
        });
        CertDiscoveryMessage second = message(scope("\"second.example.test\"", "\"tlsPorts\":[443]"));
        try (ExecutorService jobs = Executors.newFixedThreadPool(2)) {
            Future<DiscoveryResult> first = jobs.submit(() -> adapter.discoverWithFailedScopes(
                    message(scope("\"first.example.test\"", "\"tlsPorts\":[443]"))));
            assertThat(started.await(10, TimeUnit.SECONDS)).isTrue();
            Future<DiscoveryResult> refused = jobs.submit(() -> adapter.discoverWithFailedScopes(second));
            try {
                assertThatThrownBy(() -> refused.get(5, TimeUnit.SECONDS)).cause()
                        .isInstanceOfSatisfying(RetryableAgentException.class, e -> {
                            assertThat(e.getErrorCode()).isEqualTo("DISCOVERY_TLS_BUSY");
                            assertThat(e.getRetryAfter()).isEqualTo(Duration.ofSeconds(30));
                        });
                assertThat(scanned).containsExactly("first.example.test");
            } finally {
                finish.countDown();
            }
            first.get(10, TimeUnit.SECONDS);
        }

        assertThat(adapter.discoverWithFailedScopes(second).failedScopes()).hasSize(1);
        assertThat(scanned).containsExactlyInAnyOrder("first.example.test", "second.example.test");
    }

    /**
     * A postponed copy outlives the hour the command had, so an agent that was away could scan targets that were
     * since removed. A time that is missing, unreadable or an hour ahead does not show how old the command is.
     */
    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "yesterday", "-PT61M", "-P1D", "PT61M"})
    void aScanThatIsNotKnownToBeRecentOpensNoConnection(String requested) {
        AtomicInteger connections = new AtomicInteger();
        CertDiscoveryMessage message = message(scope("\"one.example.test\"", "\"tlsPorts\":[443]"));
        message.setRequestedAt(requested != null && requested.contains("P")
                ? Instant.now().plus(Duration.parse(requested)).toString() : requested);
        TlsEndpointDiscoveryAdapter adapter = adapter((host, port, mode) -> {
            connections.incrementAndGet();
            return failed(host, port, Outcome.UNREACHABLE, "CONNECT_TIMEOUT");
        });

        assertThatThrownBy(() -> adapter.discoverWithFailedScopes(message))
                .isInstanceOfSatisfying(PermanentAgentException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo("DISCOVERY_TLS_EXPIRED"));
        assertThat(connections).hasValue(0);
    }

    /** 100 waits of 30 s with 10% jitter are 55 minutes. */
    @ParameterizedTest
    @ValueSource(strings = {"PT0S", "-PT58M", "PT5M"})
    void aScanThatWaitedItsFullTimeStillRuns(String requested) {
        CertDiscoveryMessage message = message(scope("\"one.example.test\"", "\"tlsPorts\":[443]"));
        message.setRequestedAt(Instant.now().plus(Duration.parse(requested)).toString());

        assertThat(adapter((host, port, mode) -> failed(host, port, Outcome.UNREACHABLE, "CONNECT_TIMEOUT"))
                .discoverWithFailedScopes(message).failedScopes()).hasSize(1);
    }

    /** The wait must outlast a queue of scans, yet end before the server gives the scan up after 75 minutes. */
    @Test
    void aWaitingScanIsRetriedForAboutFiftyMinutes() {
        RetryPolicy policy = RetryPolicy.from(new AgentProperties.RetryProperties());

        assertThat(policy.exhausted("DISCOVERY_TLS_BUSY", 99, 99)).isFalse();
        assertThat(policy.exhausted("DISCOVERY_TLS_BUSY", 100, 100)).isTrue();
    }

    /** When the agent itself fails, nothing is known about the address, so its row must stay as it was. */
    @Test
    void anAgentSideErrorIsAFailedScopeForARangeMemberToo() {
        DiscoveryResult result = adapter((host, port, mode) -> switch (host) {
            case "192.0.2.0" -> throw new IllegalStateException("boom");
            case "192.0.2.1" -> failed(host, port, Outcome.UNREACHABLE, "CONNECT_FAILED");
            case "192.0.2.2" -> failed(host, port, Outcome.UNREACHABLE, "NO_ROUTE");
            default -> failed(host, port, Outcome.UNREACHABLE, "CONNECT_TIMEOUT");
        }).discoverWithFailedScopes(message(scope("\"192.0.2.0/30\"", "\"tlsPorts\":[443]")));

        assertThat(result.failedScopes()).extracting(DiscoveryFailedScope::getScopeId, DiscoveryFailedScope::getErrorCode)
                .containsExactly(tuple("192.0.2.0:443", "SCAN_ERROR"), tuple("192.0.2.1:443", "CONNECT_FAILED"));
    }

    @Test
    void aScopeThatIsMissingUnreadableOrNotApprovedIsRefusedBeforeAnyConnection() {
        AtomicInteger scans = new AtomicInteger();
        TlsEndpointDiscoveryAdapter adapter = adapter((host, port, mode) -> {
            scans.incrementAndGet();
            return failed(host, port, Outcome.UNREACHABLE, "x");
        });

        for (String scope : new String[] {null, "", "not json", "null", "{\"targets\":[\"one.example.test\"],\"tlsPorts\":[443]}"}) {
            assertThatThrownBy(() -> adapter.discoverWithFailedScopes(message(scope))).isInstanceOf(PermanentAgentException.class)
                    .extracting(e -> ((PermanentAgentException) e).getErrorCode()).isEqualTo("DISCOVERY_TLS_SCOPE_INVALID");
        }
        assertThat(scans).hasValue(0);
    }
}
