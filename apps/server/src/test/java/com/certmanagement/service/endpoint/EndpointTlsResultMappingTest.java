// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.endpoint;

import com.certmanagement.dto.pqc.EndpointTls.LastCheck;
import com.certmanagement.dto.pqc.EndpointTls.Summary;
import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.entity.EndpointTlsCheckEntity;
import com.certmanagement.entity.EndpointTlsTargetEntity;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Certificate;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Handshake;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Result;
import com.certmanagement.service.cbom.PqcReadinessService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** The agent's result as stored and shown: the score inputs, tls13Only, the key exchange and the leaf. */
class EndpointTlsResultMappingTest {

    private static final Instant NOW = Instant.parse("2026-12-10T10:00:05Z");

    private final ObjectMapper json = JsonMapper.builder().build();
    private final EndpointTlsViews views = new EndpointTlsViews(new PqcReadinessService(null, null, null, null), json);
    private final EndpointTlsService service = new EndpointTlsService(null, null, null, views, null,
            new EndpointTlsProperties(), null, null, null, null, null, null, json, Clock.fixed(NOW, ZoneOffset.UTC));
    private final EndpointTlsTargetEntity target = EndpointTlsTargetEntity.builder().id(7L)
            .endpointXref("ept_9a1b2c3d4e5f60718293a4b5").organizationId(42L).host("example.com").port(443)
            .source("MANAGED").build();

    private static Result.ResultBuilder completed() {
        return Result.builder()
                .endpointXref("ept_9a1b2c3d4e5f60718293a4b5").host("example.com").port(443)
                .checkedAt("2026-12-10T10:00:03Z").outcome("HANDSHAKE_COMPLETED")
                .tlsVersion("TLS 1.3").cipherSuite("TLS_AES_256_GCM_SHA384")
                .pqKeyExchange("ACCEPTED").otherPqGroups("NOT_TESTED")
                .tls12(new Handshake("REFUSED", null)).legacyTls(new Handshake("REFUSED", null))
                .chainTrust("TRUSTED").chainTruncated(false)
                .certificates(List.of(Certificate.builder().subject("CN=example.com").keyAlgorithm("ECDSA")
                        .keyBits(384).curve("P-384").signatureAlgorithm("SHA384withECDSA")
                        .notBefore("2026-11-01T00:00:00Z").notAfter("2027-01-30T00:00:00Z").selfSigned(false)
                        .build()));
    }

    private EndpointTlsCheckEntity stored(Result result) {
        return service.toCheck(target, 42L, "etp_3f2c00000000000000000000", result, json.valueToTree(result));
    }

    private LastCheck shown(Result result) {
        return views.lastCheck(stored(result));
    }

    @Test
    void aCompletedResultIsScoredOnceAndStoredWithItsCheckTime() {
        EndpointTlsCheckEntity check = stored(completed().build());

        assertThat(check.getCheckedAt().toInstant()).isEqualTo(Instant.parse("2026-12-10T10:00:03Z"));
        assertThat(check.getMethod()).isEqualTo("pqc-score-v1");
        assertThat(check.getScore()).isEqualTo(95);
        assertThat(check.getGrade()).isEqualTo("A+");
        assertThat(check.getGradeCap()).isNull();
        assertThat(check.getChecksJson().size()).isEqualTo(14);
        assertThat(check.getChecksJson().get(0).path("id").asString()).isEqualTo("PQ_KEY_EXCHANGE");
        assertThat(check.getChecksJson().get(0).path("status").asString()).isEqualTo("PASS");
        assertThat(check.getResultJson().path("host").asString()).isEqualTo("example.com");
    }

    @Test
    void aCheckTimeAheadOfTheArrivalIsReplacedByTheArrival() {
        EndpointTlsCheckEntity check = stored(completed().checkedAt("2030-01-01T00:00:00Z").build());

        assertThat(check.getCheckedAt().toInstant()).isEqualTo(NOW);
    }

    @Test
    void aRefusedHandshakeShowsTheAgentsReason() {
        LastCheck shown = shown(Result.builder().endpointXref(target.getEndpointXref())
                .checkedAt("2026-12-10T10:00:03Z").outcome("HANDSHAKE_FAILED").errorCode("LEGACY_TLS_ONLY")
                .errorMessage("The server accepts only TLS 1.0 or 1.1; it chose TLS_RSA_WITH_AES_128_CBC_SHA").build());

        assertThat(shown.errorCode()).isEqualTo("LEGACY_TLS_ONLY");
        assertThat(shown.errorMessage()).startsWith("The server accepts only TLS 1.0 or 1.1");
        assertThat(shown(completed().build()).errorCode()).isNull();
    }

    @Test
    void anUnfinishedHandshakeIsStoredUnscored() {
        EndpointTlsCheckEntity check = stored(Result.builder().endpointXref(target.getEndpointXref())
                .checkedAt("not a time").outcome("UNREACHABLE").errorCode("TIMEOUT").build());

        assertThat(check.getScore()).isNull();
        assertThat(check.getGrade()).isNull();
        assertThat(check.getMethod()).isNull();
        assertThat(check.getChecksJson()).isNull();
        assertThat(check.getPostQuantumKeyExchange()).isNull();
        assertThat(check.getCheckedAt().toInstant()).isEqualTo(NOW);
        LastCheck shown = views.lastCheck(check);
        assertThat(shown.outcome()).isEqualTo("UNREACHABLE");
        assertThat(shown.tls13Only()).isNull();
        assertThat(shown.certificate()).isNull();
        assertThat(shown.keyExchange()).isNull();
    }

    @ParameterizedTest
    @CsvSource(nullValues = "null", value = {
            "ACCEPTED,   NOT_TESTED, null,               X25519MLKEM768,     true",
            "ACCEPTED,   ACCEPTED,   SecP256r1MLKEM768,  X25519MLKEM768,     true",
            "REFUSED,    ACCEPTED,   SecP384r1MLKEM1024, SecP384r1MLKEM1024, false",
            "NOT_TESTED, ACCEPTED,   SecP256r1MLKEM768,  SecP256r1MLKEM768,  null",
            "REFUSED,    REFUSED,    null,               null,               false",
            "REFUSED,    NOT_TESTED, null,               null,               false",
            "NOT_TESTED, NOT_TESTED, null,               null,               null",
    })
    void theKeyExchangeIsNamedOnlyWhenAHybridWasAccepted(String pq, String other, String otherGroup, String keyExchange,
                                                        Boolean postQuantum) {
        EndpointTlsCheckEntity check = stored(completed().pqKeyExchange(pq).otherPqGroups(other)
                .otherPqGroup(otherGroup).build());
        LastCheck shown = views.lastCheck(check);

        assertThat(check.getPostQuantumKeyExchange()).isEqualTo(postQuantum);
        assertThat(shown.keyExchange()).isEqualTo(keyExchange);
        assertThat(shown.postQuantumKeyExchange()).isEqualTo(postQuantum);
    }

    @Test
    void aHybridAcceptedOnlyBesideATls12HandshakeIsNeitherStoredNorNamed() {
        EndpointTlsCheckEntity check = stored(completed().tlsVersion("TLS 1.2").pqKeyExchange("REFUSED")
                .otherPqGroups("ACCEPTED").otherPqGroup("SecP256r1MLKEM768").build());
        LastCheck shown = views.lastCheck(check);

        assertThat(check.getPostQuantumKeyExchange()).isFalse();
        assertThat(shown.keyExchange()).isNull();
        assertThat(shown.postQuantumKeyExchange()).isFalse();
    }

    @ParameterizedTest
    @CsvSource(nullValues = "null", value = {
            "TLS 1.3, REFUSED,    REFUSED,    true",
            "TLS 1.3, ACCEPTED,   REFUSED,    false",
            "TLS 1.3, REFUSED,    ACCEPTED,   false",
            "TLS 1.3, NOT_TESTED, REFUSED,    null",
            "TLS 1.3, REFUSED,    NOT_TESTED, null",
            "TLS 1.3, ACCEPTED,   NOT_TESTED, false",
            "TLS 1.2, REFUSED,    REFUSED,    false",
    })
    void tls13Only(String version, String tls12, String legacy, Boolean expected) {
        LastCheck shown = shown(completed().tlsVersion(version).tls12(new Handshake(tls12, null))
                .legacyTls(new Handshake(legacy, null)).build());

        assertThat(shown.tls13Only()).isEqualTo(expected);
    }

    @Test
    void theLeafKeepsItsNistStatusAndCarriesTheCnsaNote() {
        LastCheck shown = shown(completed().build());

        assertThat(shown.certificate().keyAlgorithm()).isEqualTo("ECDSA");
        assertThat(shown.certificate().curve()).isEqualTo("P-384");
        assertThat(shown.certificate().trust()).isEqualTo("TRUSTED");
        // Final NIST IR 8547 Table 2 deprecates ECDSA of every strength after 2030, P-384 included.
        assertThat(shown.certificate().quantumStatus()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        assertThat(shown.certificate().quantumVulnerable()).isTrue();
        assertThat(shown.certificate().cnsa10Interim()).isTrue();
        assertThat(shown.certificate().note())
                .isEqualTo("Approved for now under NSA's interim CNSA 1.0 (classical, not post-quantum)");
    }

    @ParameterizedTest
    @CsvSource(nullValues = "null", value = {
            "ECDSA, 384,  P-384, true",
            "ECDSA, 384,  null,  true",
            "ECDSA, 256,  P-256, false",
            "ECDSA, 521,  P-521, false",
            "RSA,   3072, null,  true",
            "RSA,   4096, null,  true",
            "RSA,   2048, null,  false",
            "ED25519, 256, null, false",
    })
    void cnsa10Interim(String algorithm, Integer bits, String curve, boolean expected) {
        assertThat(EndpointTlsViews.cnsa10Interim(algorithm, bits, curve)).isEqualTo(expected);
    }

    @Test
    void anRsa2048LeafHasNoNoteAndIsDeprecatedIn2030() {
        LastCheck shown = shown(completed().certificates(List.of(Certificate.builder().keyAlgorithm("RSA")
                .keyBits(2048).build())).build());

        assertThat(shown.certificate().quantumStatus()).isEqualTo(QuantumStatus.DEPRECATED_2030);
        assertThat(shown.certificate().cnsa10Interim()).isFalse();
        assertThat(shown.certificate().note()).isNull();
    }

    @Test
    void theSummaryCountsOnlyWhatTheLastChecksShow() {
        var endpoints = Stream.of(
                        shown(completed().build()),
                        shown(completed().pqKeyExchange("NOT_TESTED").tls12(new Handshake("ACCEPTED", null)).build()),
                        null)
                .map(last -> new com.certmanagement.dto.pqc.EndpointTls.Endpoint("ept_x", "h", 443, "MANUAL",
                        false, last, null))
                .toList();

        Summary summary = EndpointTlsViews.summary(endpoints);

        assertThat(summary.total()).isEqualTo(3);
        assertThat(summary.checked()).isEqualTo(2);
        assertThat(summary.postQuantumKeyExchange()).isEqualTo(1);
        assertThat(summary.tls13Only()).isEqualTo(1);
        assertThat(summary.averageScore()).isNotNull();
    }

    @Test
    void theNewXrefsHaveTheirPrefixAnd24Hex() {
        assertThat(EndpointTlsService.newXref("ept_")).matches("^ept_[0-9a-f]{24}$");
        assertThat(EndpointTlsService.newXref("etp_")).matches("^etp_[0-9a-f]{24}$");
    }
}
