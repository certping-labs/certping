// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.pqc;

import com.certmanagement.dto.pqc.PqcScoring.Check;
import com.certmanagement.dto.pqc.PqcScoring.CheckId;
import com.certmanagement.dto.pqc.PqcScoring.CheckStatus;
import com.certmanagement.dto.pqc.PqcScoring.Grade;
import com.certmanagement.dto.pqc.PqcScoring.GradeCap;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Certificate;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Handshake;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Result;
import com.certmanagement.service.pqc.PqcScore.Scored;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/**
 * pqc-score-v1, ported from the hosted check's tests: every check, every band and every cap at its boundary, with
 * the agent's result as input.
 */
class PqcScoreTest {

    private static final Instant NOW = Instant.parse("2026-12-07T12:00:00Z");
    private static final Duration DAY = Duration.ofDays(1);

    private static Certificate cert(String subject, String algorithm, int bits, String curve, String signature) {
        return Certificate.builder().subject(subject).keyAlgorithm(algorithm).keyBits(bits).curve(curve)
                .signatureAlgorithm(signature).selfSigned(false).build();
    }

    private static final Certificate LEAF = cert("certping.com", "ECDSA", 384, "P-384", "SHA384withECDSA")
            .toBuilder().notBefore(NOW.minus(DAY.multipliedBy(10)).toString())
            .notAfter(NOW.plus(DAY.multipliedBy(80)).minusSeconds(1).toString()).build();
    private static final Certificate INTERMEDIATE = cert("E8", "ECDSA", 384, "P-384", "SHA384withECDSA");
    private static final Certificate ROOT = cert("ISRG Root X2", "ECDSA", 384, "P-384", "SHA384withECDSA")
            .toBuilder().selfSigned(true).build();

    private static Handshake handshake(String acceptance, String suite) {
        return new Handshake(acceptance, suite);
    }

    private static Handshake answered(String acceptance) {
        return new Handshake(acceptance, null);
    }

    /** Everything pqc-score-v1 rewards: 100 points, A+. */
    private static Result.ResultBuilder perfect() {
        return Result.builder()
                .outcome("HANDSHAKE_COMPLETED")
                .tlsVersion("TLS 1.3").pqKeyExchange("ACCEPTED")
                .cipherSuite("TLS_AES_256_GCM_SHA384")
                .chainTrust("TRUSTED").chainTruncated(false)
                .certificates(List.of(LEAF, INTERMEDIATE, ROOT))
                .otherPqGroups("ACCEPTED")
                .tls12(answered("REFUSED"))
                .legacyTls(answered("REFUSED"));
    }

    /** {@code change} applied to the leaf, the rest of the chain kept. */
    private static Result.ResultBuilder withLeaf(Result.ResultBuilder probed, UnaryOperator<Certificate> change) {
        List<Certificate> chain = new ArrayList<>(probed.build().getCertificates());
        chain.set(0, change.apply(chain.get(0)));
        return probed.certificates(chain);
    }

    /** A chain whose leaf keeps the perfect leaf's validity. */
    private static Result.ResultBuilder withChain(Certificate... chain) {
        List<Certificate> certificates = new ArrayList<>(Arrays.asList(chain));
        certificates.set(0, certificates.get(0).toBuilder().notBefore(LEAF.getNotBefore())
                .notAfter(LEAF.getNotAfter()).build());
        return perfect().certificates(certificates);
    }

    private static Result.ResultBuilder withValidity(Instant notBefore, Instant notAfter) {
        return withLeaf(perfect(), c -> c.toBuilder().notBefore(notBefore.toString()).notAfter(notAfter.toString())
                .build());
    }

    private static Check check(Scored scored, CheckId id) {
        return scored.checks().stream().filter(c -> c.id() == id).findFirst().orElseThrow();
    }

    @Test
    void everythingRewarded_is100_APlus_withEveryCheckInTheMethodsOrder() {
        Scored scored = PqcScore.score(perfect().build(), NOW);

        assertThat(scored.score()).isEqualTo(100);
        assertThat(scored.grade()).isEqualTo(Grade.A_PLUS);
        assertThat(scored.gradeCap()).isNull();
        assertThat(scored.checks()).extracting(Check::id).containsExactly(CheckId.values());
        assertThat(scored.checks()).extracting(Check::maxPoints).containsExactly(25, 5, 15, 5, 5, 10, 15, 0, 0, 0,
                10, 0, 10, 0);
        assertThat(scored.checks()).extracting(Check::status).doesNotContain(CheckStatus.FAIL, CheckStatus.WARN,
                CheckStatus.NOT_TESTED);
        assertThat(scored.checks()).allSatisfy(c -> assertThat(c.detail()).isNotBlank().endsWith("."));
        assertThat(scored.checks().stream().mapToInt(Check::maxPoints).sum()).isEqualTo(100);
        assertThat(check(scored, CheckId.PQ_KEY_EXCHANGE).detail()).contains("accepted X25519MLKEM768")
                .doesNotContain("negotiated");
    }

    static Stream<Arguments> checks() {
        return Stream.of(
                arguments("hybrid refused", perfect().pqKeyExchange("REFUSED").otherPqGroups("REFUSED"),
                        CheckId.PQ_KEY_EXCHANGE, CheckStatus.FAIL, 0, "none"),
                arguments("hybrid not tested", perfect().pqKeyExchange("NOT_TESTED").otherPqGroups("NOT_TESTED"),
                        CheckId.PQ_KEY_EXCHANGE, CheckStatus.NOT_TESTED, 0, null),
                arguments("hybrid not reported", perfect().pqKeyExchange(null).otherPqGroups(null),
                        CheckId.PQ_KEY_EXCHANGE, CheckStatus.NOT_TESTED, 0, null),
                arguments("hybrid key exchange", perfect(), CheckId.PQ_KEY_EXCHANGE, CheckStatus.PASS, 25,
                        "X25519MLKEM768"),
                arguments("only a SecP hybrid", perfect().pqKeyExchange("REFUSED").otherPqGroup("SecP384r1MLKEM1024"),
                        CheckId.PQ_KEY_EXCHANGE, CheckStatus.PASS, 25, "SecP384r1MLKEM1024"),
                arguments("a SecP hybrid, X25519MLKEM768 not tested",
                        perfect().pqKeyExchange("NOT_TESTED").otherPqGroup("SecP256r1MLKEM768"),
                        CheckId.PQ_KEY_EXCHANGE, CheckStatus.PASS, 25, "SecP256r1MLKEM768"),
                arguments("hybrid accepted but TLS 1.2 to a browser", perfect().tlsVersion("TLS 1.2"),
                        CheckId.PQ_KEY_EXCHANGE, CheckStatus.FAIL, 0, "none"),
                arguments("other hybrids accepted", perfect(), CheckId.PQ_GROUPS, CheckStatus.PASS, 5,
                        "SecP256r1MLKEM768 or SecP384r1MLKEM1024"),
                arguments("the other hybrid named", perfect().otherPqGroup("SecP256r1MLKEM768"), CheckId.PQ_GROUPS,
                        CheckStatus.PASS, 5, "SecP256r1MLKEM768"),
                arguments("only X25519MLKEM768", perfect().otherPqGroups("REFUSED"), CheckId.PQ_GROUPS,
                        CheckStatus.WARN, 0, "none"),
                arguments("no hybrid at all", perfect().pqKeyExchange("REFUSED").otherPqGroups("REFUSED"),
                        CheckId.PQ_GROUPS, CheckStatus.FAIL, 0, "none"),
                arguments("other hybrids not tested", perfect().otherPqGroups("NOT_TESTED"), CheckId.PQ_GROUPS,
                        CheckStatus.NOT_TESTED, 0, null),
                arguments("TLS 1.3", perfect(), CheckId.TLS13, CheckStatus.PASS, 15, "TLS 1.3"),
                arguments("TLS 1.2 negotiated", perfect().tlsVersion("TLS 1.2"), CheckId.TLS13, CheckStatus.FAIL,
                        0, "TLS 1.2"),
                arguments("AES-256", perfect(), CheckId.CIPHER, CheckStatus.PASS, 5, "TLS_AES_256_GCM_SHA384"),
                arguments("ChaCha20", perfect().cipherSuite("TLS_CHACHA20_POLY1305_SHA256"), CheckId.CIPHER,
                        CheckStatus.PASS, 5, "TLS_CHACHA20_POLY1305_SHA256"),
                arguments("AES-128", perfect().cipherSuite("TLS_AES_128_GCM_SHA256"), CheckId.CIPHER,
                        CheckStatus.WARN, 3, "TLS_AES_128_GCM_SHA256"),
                arguments("TLS 1.2 AES-256", perfect().cipherSuite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
                        CheckId.CIPHER, CheckStatus.PASS, 5, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
                arguments("CBC", perfect().cipherSuite("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"), CheckId.CIPHER,
                        CheckStatus.FAIL, 0, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
                arguments("TLS 1.2 off", perfect(), CheckId.TLS12_FALLBACK, CheckStatus.PASS, 5, "off"),
                arguments("TLS 1.2 on", perfect().tls12(handshake("ACCEPTED",
                                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")), CheckId.TLS12_FALLBACK,
                        CheckStatus.WARN, 3, "on"),
                arguments("TLS 1.2 the best", perfect().tlsVersion("TLS 1.2").tls12(answered("NOT_TESTED")),
                        CheckId.TLS12_FALLBACK, CheckStatus.WARN, 3, "on"),
                arguments("TLS 1.2 not tested", perfect().tls12(answered("NOT_TESTED")),
                        CheckId.TLS12_FALLBACK, CheckStatus.NOT_TESTED, 0, null),
                arguments("forward secrecy, TLS 1.2 off", perfect(), CheckId.TLS12_FORWARD_SECRECY, CheckStatus.PASS,
                        10, "TLS 1.2 off"),
                arguments("ECDHE", perfect().tls12(handshake("ACCEPTED", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")),
                        CheckId.TLS12_FORWARD_SECRECY, CheckStatus.PASS, 10,
                        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
                arguments("RSA key exchange", perfect().tls12(handshake("ACCEPTED", "TLS_RSA_WITH_AES_256_GCM_SHA384")),
                        CheckId.TLS12_FORWARD_SECRECY, CheckStatus.FAIL, 0, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
                arguments("TLS 1.2 the best, its suite", perfect().tlsVersion("TLS 1.2")
                                .cipherSuite("TLS_RSA_WITH_AES_128_GCM_SHA256").tls12(answered("NOT_TESTED")),
                        CheckId.TLS12_FORWARD_SECRECY, CheckStatus.FAIL, 0, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
                arguments("forward secrecy not tested", perfect().tls12(answered("NOT_TESTED")),
                        CheckId.TLS12_FORWARD_SECRECY, CheckStatus.NOT_TESTED, 0, null),
                arguments("legacy refused", perfect(), CheckId.NO_LEGACY_TLS, CheckStatus.PASS, 15, "refused"),
                arguments("TLS 1.0 accepted", perfect().legacyTls(handshake("ACCEPTED",
                                "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")), CheckId.NO_LEGACY_TLS,
                        CheckStatus.FAIL, 0, "TLS 1.0 or 1.1"),
                arguments("legacy not tested", perfect().legacyTls(answered("NOT_TESTED")),
                        CheckId.NO_LEGACY_TLS, CheckStatus.NOT_TESTED, 0, null),
                arguments("legacy not reported", perfect().legacyTls(null),
                        CheckId.NO_LEGACY_TLS, CheckStatus.NOT_TESTED, 0, null),
                arguments("name covered", perfect(), CheckId.CERT_NAME, CheckStatus.INFO, 0, "certping.com"),
                arguments("name not covered", perfect().chainTrust("NAME_MISMATCH"), CheckId.CERT_NAME,
                        CheckStatus.FAIL, 0, "certping.com"),
                arguments("name with an untrusted chain", perfect().chainTrust("UNKNOWN_ISSUER"), CheckId.CERT_NAME,
                        CheckStatus.NOT_TESTED, 0, null),
                arguments("chain trusted", perfect(), CheckId.CERT_CHAIN, CheckStatus.INFO, 0, "3 certificates"),
                arguments("chain from an added root", perfect().chainTrust("PRIVATE_CA")
                        .certificates(List.of(LEAF)), CheckId.CERT_CHAIN, CheckStatus.WARN, 0, "1 certificate, private CA"),
                arguments("chain to no known root", perfect().chainTrust("UNKNOWN_ISSUER")
                        .certificates(List.of(LEAF)), CheckId.CERT_CHAIN, CheckStatus.FAIL, 0, "1 certificate"),
                arguments("expired chain", perfect().chainTrust("EXPIRED"), CheckId.CERT_CHAIN,
                        CheckStatus.FAIL, 0, "3 certificates"),
                arguments("chain of a name mismatch", perfect().chainTrust("NAME_MISMATCH"), CheckId.CERT_CHAIN,
                        CheckStatus.NOT_TESTED, 0, null),
                arguments("leaf signature", perfect(), CheckId.CERT_SIGNATURE, CheckStatus.INFO, 0,
                        "SHA384withECDSA"),
                arguments("SHA-1 leaf signature, capped by LEGACY_ALGORITHMS instead", withChain(LEAF.toBuilder()
                        .signatureAlgorithm("SHA1withRSA").build(), INTERMEDIATE, ROOT), CheckId.CERT_SIGNATURE,
                        CheckStatus.INFO, 0, "SHA1withRSA"),
                arguments("P-384 throughout", perfect(), CheckId.CERT_KEY_STRENGTH, CheckStatus.PASS, 10, "ECDSA P-384"),
                arguments("RSA 3072 throughout", withChain(cert("a", "RSA", 3072, null, "SHA256withRSA")),
                        CheckId.CERT_KEY_STRENGTH, CheckStatus.PASS, 10, "RSA 3072"),
                arguments("an RSA 2048 intermediate", withChain(LEAF, cert("R11", "RSA", 2048, null,
                        "SHA256withRSA"), ROOT), CheckId.CERT_KEY_STRENGTH, CheckStatus.WARN, 5, "RSA 2048"),
                arguments("a P-256 leaf", withChain(cert("a", "ECDSA", 256, "P-256", "SHA384withECDSA"),
                        INTERMEDIATE, ROOT), CheckId.CERT_KEY_STRENGTH, CheckStatus.WARN, 5, "ECDSA P-256"),
                arguments("an Ed25519 leaf", withChain(cert("a", "ED25519", 256, null, "Ed25519"),
                        INTERMEDIATE, ROOT), CheckId.CERT_KEY_STRENGTH, CheckStatus.WARN, 5, "Ed25519"),
                arguments("an RSA 1024 root", withChain(LEAF, INTERMEDIATE, cert("Old", "RSA", 1024, null,
                        "SHA1withRSA").toBuilder().selfSigned(true).build()), CheckId.CERT_KEY_STRENGTH,
                        CheckStatus.FAIL, 0, "RSA 1024"),
                arguments("an unknown key", withChain(cert("a", "OTHER", 0, null, "")),
                        CheckId.CERT_KEY_STRENGTH, CheckStatus.NOT_TESTED, 0, null),
                arguments("no certificate", perfect().certificates(List.of()),
                        CheckId.CERT_KEY_STRENGTH, CheckStatus.NOT_TESTED, 0, null),
                arguments("CA keys", perfect(), CheckId.CA_KEY, CheckStatus.INFO, 0, "ECDSA P-384"),
                arguments("mixed CA keys", withChain(LEAF, cert("R11", "RSA", 2048, null, "SHA256withRSA"),
                                cert("ISRG Root X1", "RSA", 4096, null, "SHA256withRSA")),
                        CheckId.CA_KEY, CheckStatus.INFO, 0, "RSA 2048, RSA 4096"),
                arguments("a P-256 CA before Chrome's date", withChain(LEAF, cert("E", "ECDSA", 256, "P-256",
                        "SHA384withECDSA"), ROOT), CheckId.CA_KEY, CheckStatus.WARN, 0, "ECDSA P-256, ECDSA P-384"),
                arguments("no CA certificate", withChain(LEAF), CheckId.CA_KEY, CheckStatus.NOT_TESTED, 0, null),
                arguments("90-day certificate", perfect(), CheckId.CERT_LIFETIME, CheckStatus.PASS, 10,
                        "90 days, 79 left"),
                arguments("no validity", withLeaf(perfect(), c -> c.toBuilder().notAfter(null).build()),
                        CheckId.CERT_LIFETIME, CheckStatus.NOT_TESTED, 0, null),
                arguments("no legacy algorithms", perfect(), CheckId.LEGACY_ALGORITHMS, CheckStatus.INFO, 0, "none"),
                arguments("a SHA-1 intermediate", withChain(LEAF, INTERMEDIATE.toBuilder()
                                .signatureAlgorithm("SHA1withRSA").build(), ROOT), CheckId.LEGACY_ALGORITHMS,
                        CheckStatus.FAIL, 0, "SHA1withRSA"),
                arguments("an MD5 leaf", withChain(LEAF.toBuilder().signatureAlgorithm("MD5withRSA").build(),
                        INTERMEDIATE, ROOT), CheckId.LEGACY_ALGORITHMS, CheckStatus.FAIL, 0, "MD5withRSA"),
                arguments("an RSA 1024 key", withChain(LEAF, INTERMEDIATE, cert("Old", "RSA", 1024, null,
                        "SHA256withRSA")), CheckId.LEGACY_ALGORITHMS, CheckStatus.FAIL, 0, "RSA 1024"),
                arguments("a self-signed SHA-1 root", withChain(LEAF, INTERMEDIATE, ROOT.toBuilder()
                                .signatureAlgorithm("SHA1withRSA").build()), CheckId.LEGACY_ALGORITHMS,
                        CheckStatus.INFO, 0, "none"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("checks")
    void eachCheck(String name, Result.ResultBuilder probed, CheckId id, CheckStatus status, int points,
                   String value) {
        Check check = check(PqcScore.score(probed.build(), NOW), id);

        assertThat(check.status()).isEqualTo(status);
        assertThat(check.points()).isEqualTo(points);
        assertThat(check.value()).isEqualTo(value);
        assertThat(check.detail()).isNotBlank().endsWith(".");
    }

    @ParameterizedTest
    @CsvSource({
            // notBefore,           lifetime seconds past whole days, status, points
            "2026-03-14T23:59:59Z, 398, -1, PASS, 10",
            "2026-03-15T00:00:00Z, 398, -1, FAIL, 0",
            "2026-03-15T00:00:00Z, 200, -1, PASS, 10",
            "2026-03-15T00:00:00Z, 200,  0, FAIL, 0",
            "2026-12-01T00:00:00Z, 200, -1, PASS, 10",
            "2027-03-14T23:59:59Z, 200, -1, PASS, 10",
            "2027-03-15T00:00:00Z, 200, -1, FAIL, 0",
            "2027-03-15T00:00:00Z, 100, -1, PASS, 10",
            "2027-03-15T00:00:00Z, 100,  0, FAIL, 0",
            "2029-03-15T00:00:00Z, 100, -1, FAIL, 0",
            "2029-03-15T00:00:00Z,  47, -1, PASS, 10",
            "2029-03-15T00:00:00Z,  47,  0, FAIL, 0",
    })
    void theLifetime_isHeldToTheCabForumLimitInForceWhenTheCertificateWasIssued(Instant notBefore, long days,
                                                                                long extraSeconds, CheckStatus status,
                                                                                int points) {
        Instant notAfter = notBefore.plus(DAY.multipliedBy(days)).plusSeconds(extraSeconds);
        Instant checked = notBefore.plus(DAY);

        Check check = check(PqcScore.score(withValidity(notBefore, notAfter).build(), checked), CheckId.CERT_LIFETIME);

        assertThat(check.status()).isEqualTo(status);
        assertThat(check.points()).isEqualTo(points);
    }

    @ParameterizedTest
    @CsvSource({
            // seconds from the check to notAfter, status, points, value
            "1209601, PASS, 10, '30 days, 14 left'",
            "1209600, WARN, 0, '30 days, 14 left'",
            "0,       WARN, 0, '30 days, 0 left'",
            "-1,      FAIL, 0, '30 days, expired'",
    })
    void theDaysLeft_warnAtFourteenAndFailOnceExpired(long secondsLeft, CheckStatus status, int points, String value) {
        Instant notAfter = NOW.plusSeconds(secondsLeft);
        Instant notBefore = notAfter.minus(DAY.multipliedBy(30)).plusSeconds(1);

        Check check = check(PqcScore.score(withValidity(notBefore, notAfter).build(), NOW), CheckId.CERT_LIFETIME);

        assertThat(check.status()).isEqualTo(status);
        assertThat(check.points()).isEqualTo(points);
        assertThat(check.value()).isEqualTo(value);
    }

    @Test
    void aCertificateNotValidYet_failsItsLifetime() {
        Check check = check(PqcScore.score(withValidity(NOW.plusSeconds(1), NOW.plus(DAY.multipliedBy(30))).build(),
                NOW), CheckId.CERT_LIFETIME);

        assertThat(check.status()).isEqualTo(CheckStatus.FAIL);
        assertThat(check.points()).isZero();
    }

    @ParameterizedTest
    @CsvSource({
            "100, true,  A_PLUS", "95, true, A_PLUS", "94, true, A", "100, false, A", "95, false, A",
            "90,  true,  A", "89, true, B", "80, true, B", "79, true, C", "70, true, C", "69, true, D",
            "60,  true,  D", "59, true, F", "0, true, F",
    })
    void theScoresBand(int score, boolean postQuantum, Grade grade) {
        assertThat(PqcScore.band(score, postQuantum)).isEqualTo(grade);
    }

    @ParameterizedTest
    @CsvSource({
            "A_PLUS, NO_PQ_KEY_EXCHANGE,                  C, NO_PQ_KEY_EXCHANGE",
            "C,      NO_PQ_KEY_EXCHANGE,                  C, ",
            "D,      NO_PQ_KEY_EXCHANGE,                  D, ",
            "A,      LEGACY_ALGORITHMS,                   D, LEGACY_ALGORITHMS",
            "A,      LEGACY_ALGORITHMS UNTRUSTED_CHAIN,   F, UNTRUSTED_CHAIN",
            "A,      NAME_MISMATCH UNTRUSTED_CHAIN,       F, UNTRUSTED_CHAIN",
            "B,      NO_PQ_KEY_EXCHANGE LEGACY_ALGORITHMS, D, LEGACY_ALGORITHMS",
            "F,      UNTRUSTED_CHAIN,                     F, ",
            "A_PLUS, CHAIN_TRUNCATED,                     A, CHAIN_TRUNCATED",
            "A_PLUS, CHAIN_TRUNCATED LEGACY_ALGORITHMS,   D, LEGACY_ALGORITHMS",
    })
    void theLowestCeiling_capsTheGrade_andIsNamedOnlyWhenItLoweredIt(Grade band, String caps, Grade grade,
                                                                       GradeCap named) {
        List<GradeCap> triggered = Arrays.stream(caps.split(" ")).map(GradeCap::valueOf).toList();

        PqcScore.Capped capped = PqcScore.cap(band, triggered);

        assertThat(capped.grade()).isEqualTo(grade);
        assertThat(capped.cap()).isEqualTo(named);
    }

    @Test
    void aNameTheCertificateDoesNotCover_isF() {
        Scored scored = PqcScore.score(perfect().chainTrust("NAME_MISMATCH").build(), NOW);

        assertThat(scored.score()).isEqualTo(100);
        assertThat(scored.grade()).isEqualTo(Grade.F);
        assertThat(scored.gradeCap()).isEqualTo(GradeCap.NAME_MISMATCH);
    }

    @Test
    void aPrivateCaChain_isNotCappedNorHeldToBrowserRules() {
        Scored scored = PqcScore.score(withValidity(Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2028-01-01T00:00:00Z")).chainTrust("PRIVATE_CA").build(), NOW);

        assertThat(scored.gradeCap()).isNull();
        assertThat(scored.grade()).isNotEqualTo(Grade.F);
        assertThat(scored.checks()).filteredOn(c -> c.id() == CheckId.CERT_LIFETIME)
                .singleElement().satisfies(c -> assertThat(c.status()).isEqualTo(CheckStatus.PASS));
    }

    @Test
    void aChainToNoKnownRoot_isF_andHeldToBrowserRules() {
        Scored scored = PqcScore.score(withValidity(Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2028-01-01T00:00:00Z")).chainTrust("UNKNOWN_ISSUER").build(), NOW);

        assertThat(scored.grade()).isEqualTo(Grade.F);
        assertThat(scored.gradeCap()).isEqualTo(GradeCap.UNTRUSTED_CHAIN);
        assertThat(scored.checks()).filteredOn(c -> c.id() == CheckId.CERT_LIFETIME)
                .singleElement().satisfies(c -> assertThat(c.status()).isEqualTo(CheckStatus.FAIL));
    }

    @Test
    void anExpiredChain_isF_whateverTheScore() {
        Scored scored = PqcScore.score(perfect().chainTrust("EXPIRED").build(), NOW);

        assertThat(scored.grade()).isEqualTo(Grade.F);
        assertThat(scored.gradeCap()).isEqualTo(GradeCap.UNTRUSTED_CHAIN);
    }

    @Test
    void aLegacyAlgorithm_capsTheGradeAtD() {
        Scored scored = PqcScore.score(withChain(LEAF, INTERMEDIATE.toBuilder().signatureAlgorithm("SHA1withRSA")
                .build(), ROOT).build(), NOW);

        assertThat(scored.grade()).isEqualTo(Grade.D);
        assertThat(scored.gradeCap()).isEqualTo(GradeCap.LEGACY_ALGORITHMS);
    }

    @ParameterizedTest
    @CsvSource({"2027-03-14T23:59:59Z, WARN, A_PLUS, ", "2027-03-15T00:00:00Z, FAIL, F, CA_KEY_DISTRUSTED"})
    void aP256CaKey_warnsUntilChromeStopsTrustingIt_thenFails(Instant checked, CheckStatus status, Grade grade,
                                                             GradeCap cap) {
        Result probed = withLeaf(withChain(LEAF, cert("E", "ECDSA", 256, "P-256", "SHA384withECDSA"), ROOT),
                c -> c.toBuilder().notBefore(checked.minus(DAY).toString())
                        .notAfter(checked.plus(DAY.multipliedBy(60)).toString()).build()).build();

        Scored scored = PqcScore.score(probed, checked);

        assertThat(check(scored, CheckId.CA_KEY).status()).isEqualTo(status);
        assertThat(scored.grade()).isEqualTo(grade);
        assertThat(scored.gradeCap()).isEqualTo(cap);
    }

    @ParameterizedTest
    @CsvSource({"PRIVATE_CA, INFO", "UNKNOWN_ISSUER, FAIL"})
    void aP256CaKeyAfterChromesDate_isHeldToBrowserRulesOnlyOffAPrivateCa(String trust, CheckStatus status) {
        Instant checked = Instant.parse("2027-04-01T00:00:00Z");
        Result probed = withLeaf(withChain(LEAF, cert("E", "ECDSA", 256, "P-256", "SHA384withECDSA"), ROOT),
                c -> c.toBuilder().notBefore(checked.minus(DAY).toString())
                        .notAfter(checked.plus(DAY.multipliedBy(60)).toString()).build()).chainTrust(trust).build();

        Scored scored = PqcScore.score(probed, checked);

        assertThat(check(scored, CheckId.CA_KEY).status()).isEqualTo(status);
        if (status == CheckStatus.FAIL) {
            assertThat(scored.grade()).isEqualTo(Grade.F);
        } else {
            assertThat(scored.gradeCap()).isNull();
        }
    }

    @Test
    void aClassicalButOtherwisePerfectServer_is70_C() {
        Scored scored = PqcScore.score(perfect().pqKeyExchange("REFUSED").otherPqGroups("REFUSED").build(), NOW);

        assertThat(scored.score()).isEqualTo(70);
        assertThat(scored.grade()).isEqualTo(Grade.C);
        assertThat(scored.gradeCap()).isNull();
    }

    @Test
    void anUntestedHybrid_earnsNothing_neverAPlus_andCapsNothing() {
        Scored scored = PqcScore.score(perfect().pqKeyExchange("NOT_TESTED").otherPqGroups("NOT_TESTED").build(), NOW);

        assertThat(scored.score()).isEqualTo(70);
        assertThat(scored.grade()).isEqualTo(Grade.C);
        assertThat(scored.gradeCap()).isNull();
    }

    @Test
    void aServerWithOnlyASecPHybrid_isPostQuantum() {
        Result probed = perfect().pqKeyExchange("REFUSED").otherPqGroup("SecP256r1MLKEM768").build();
        Scored scored = PqcScore.score(probed, NOW);

        assertThat(PqcScore.postQuantum(probed)).isTrue();
        assertThat(PqcScore.keyExchangeGroup(probed)).isEqualTo("SecP256r1MLKEM768");
        assertThat(scored.score()).isEqualTo(95);
        assertThat(scored.gradeCap()).isNull();
        assertThat(check(scored, CheckId.PQ_KEY_EXCHANGE).detail()).contains("refused X25519MLKEM768");
        assertThat(check(scored, CheckId.PQ_GROUPS)).extracting(Check::status, Check::points)
                .containsExactly(CheckStatus.WARN, 0);
        assertThat(check(scored, CheckId.PQ_GROUPS).detail()).contains("refused X25519MLKEM768")
                .doesNotContain("protected too");
    }

    @Test
    void aSecPOnlyServer_scoresTheSameAsAnX25519OnlyServer() {
        Scored secpOnly = PqcScore.score(perfect().pqKeyExchange("REFUSED").otherPqGroup("SecP384r1MLKEM1024").build(), NOW);
        Scored x25519Only = PqcScore.score(perfect().otherPqGroups("REFUSED").build(), NOW);

        assertThat(secpOnly.score()).isEqualTo(x25519Only.score()).isEqualTo(95);
        assertThat(secpOnly.grade()).isEqualTo(x25519Only.grade());
    }

    @Test
    void theWeights_sumTo100() {
        assertThat(PqcScore.WEIGHTS.values().stream().mapToInt(Integer::intValue).sum()).isEqualTo(100);
    }

    @Test
    void aCutChainWhoseVisibleCertificatesAreStrong_leavesTheChainChecksNotTested_andMissesAPlus() {
        Scored scored = PqcScore.score(perfect().chainTruncated(true).build(), NOW);

        assertThat(scored.checks()).filteredOn(c -> c.status() == CheckStatus.NOT_TESTED).extracting(Check::id)
                .containsExactly(CheckId.CERT_KEY_STRENGTH, CheckId.CA_KEY, CheckId.LEGACY_ALGORITHMS);
        assertThat(scored.score()).isEqualTo(90);
        assertThat(scored.grade()).isEqualTo(Grade.A);
    }

    @Test
    void aCutChainOfAPerfectPostQuantumHost_isCappedAtA() {
        Certificate rsa2048 = cert("R11", "RSA", 2048, null, "SHA256withRSA");
        Scored scored = PqcScore.score(withChain(LEAF, rsa2048, ROOT).chainTruncated(true).build(), NOW);

        assertThat(check(scored, CheckId.CERT_KEY_STRENGTH).points()).isEqualTo(5);
        assertThat(scored.score()).isEqualTo(95);
        assertThat(scored.grade()).isEqualTo(Grade.A);
        assertThat(scored.gradeCap()).isEqualTo(GradeCap.CHAIN_TRUNCATED);
        assertThat(check(scored, CheckId.CERT_CHAIN)).extracting(Check::status, Check::value)
                .containsExactly(CheckStatus.WARN, "3 certificates, more not shown");
    }

    @Test
    void aCutChainStillShowsWhatItsVisibleCertificatesFail() {
        Certificate p256 = cert("E", "ECDSA", 256, "P-256", "SHA384withECDSA");
        Certificate sha1 = INTERMEDIATE.toBuilder().signatureAlgorithm("SHA1withRSA").build();
        Scored scored = PqcScore.score(withChain(LEAF, p256, sha1, ROOT).chainTruncated(true).build(), NOW);

        assertThat(check(scored, CheckId.CERT_KEY_STRENGTH)).extracting(Check::status, Check::points)
                .containsExactly(CheckStatus.WARN, 5);
        assertThat(check(scored, CheckId.CA_KEY).status()).isEqualTo(CheckStatus.WARN);
        assertThat(check(scored, CheckId.LEGACY_ALGORITHMS).status()).isEqualTo(CheckStatus.FAIL);
    }

    @Test
    void anMd5SelfSignedCertificate_isStillALegacyAlgorithm_unlikeASha1Root() {
        Scored md5 = PqcScore.score(withChain(LEAF, INTERMEDIATE, ROOT.toBuilder().signatureAlgorithm("MD5withRSA")
                .build()).build(), NOW);

        assertThat(check(md5, CheckId.LEGACY_ALGORITHMS)).extracting(Check::status, Check::value)
                .containsExactly(CheckStatus.FAIL, "MD5withRSA");
    }

    @Test
    void aTls12ResultWithoutFollowUps_knowsTls12IsOn_butNotItsKeyExchange() {
        Result probed = Result.builder().outcome("HANDSHAKE_COMPLETED").tlsVersion("TLS 1.2")
                .pqKeyExchange("NOT_TESTED").chainTrust("TRUSTED")
                .certificates(List.of(cert("a", "ECDSA", 384, "P-384", null))).build();

        Scored scored = PqcScore.score(probed, NOW);

        assertThat(check(scored, CheckId.TLS12_FALLBACK)).extracting(Check::status, Check::points)
                .containsExactly(CheckStatus.WARN, 3);
        assertThat(check(scored, CheckId.TLS12_FORWARD_SECRECY)).extracting(Check::status, Check::points)
                .containsExactly(CheckStatus.NOT_TESTED, 0);
        assertThat(check(scored, CheckId.PQ_KEY_EXCHANGE).status()).isEqualTo(CheckStatus.FAIL);
    }

    @Test
    void aSha1LeafSignature_capsOnceThroughLegacyAlgorithms() {
        Scored scored = PqcScore.score(withChain(LEAF.toBuilder().signatureAlgorithm("SHA1withRSA").build(),
                INTERMEDIATE, ROOT).build(), NOW);

        assertThat(check(scored, CheckId.LEGACY_ALGORITHMS).status()).isEqualTo(CheckStatus.FAIL);
        assertThat(scored.grade()).isEqualTo(Grade.D);
        assertThat(scored.gradeCap()).isEqualTo(GradeCap.LEGACY_ALGORITHMS);
    }

    @ParameterizedTest
    @CsvSource({"TLS12_FALLBACK", "TLS12_FORWARD_SECRECY", "NO_LEGACY_TLS"})
    void aFollowUpTheAgentCouldNotSettle_isNeverAPass(CheckId id) {
        Scored scored = PqcScore.score(perfect().tls12(answered("NOT_TESTED")).legacyTls(answered("NOT_TESTED"))
                .build(), NOW);

        assertThat(check(scored, id)).extracting(Check::status, Check::points)
                .containsExactly(CheckStatus.NOT_TESTED, 0);
        assertThat(scored.score()).isEqualTo(100 - 5 - 10 - 15);
    }

    @Test
    void aResultWithOnlyTheFirstHandshake_scoresOnlyWhatItShows() {
        Result probed = Result.builder().outcome("HANDSHAKE_COMPLETED").tlsVersion("TLS 1.3")
                .pqKeyExchange("ACCEPTED").chainTrust("TRUSTED")
                .certificates(List.of(cert("certping.com", "ECDSA", 384, "P-384", null))).build();

        Scored scored = PqcScore.score(probed, NOW);

        assertThat(scored.score()).isEqualTo(50);
        assertThat(scored.checks()).filteredOn(c -> c.status() == CheckStatus.NOT_TESTED).extracting(Check::id)
                .containsExactly(CheckId.PQ_GROUPS, CheckId.CIPHER, CheckId.TLS12_FALLBACK,
                        CheckId.TLS12_FORWARD_SECRECY, CheckId.NO_LEGACY_TLS, CheckId.CA_KEY, CheckId.CERT_LIFETIME);
        assertThat(check(scored, CheckId.CERT_NAME).status()).isEqualTo(CheckStatus.INFO);
        assertThat(check(scored, CheckId.CERT_CHAIN).status()).isEqualTo(CheckStatus.INFO);
        assertThat(check(scored, CheckId.CERT_KEY_STRENGTH).points()).isEqualTo(10);
        assertThat(check(scored, CheckId.CERT_SIGNATURE).value()).isEqualTo("unknown");
    }
}
