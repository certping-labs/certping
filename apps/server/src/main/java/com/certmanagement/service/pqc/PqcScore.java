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

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * pqc-score-v1, ported from the hosted public post-quantum check: the same 14 checks, points, caps and grade
 * bands. Pure, so one result always scores the same.
 *
 * <p>Only the input differs. The agent cannot read the negotiated group from JSSE, so the post-quantum key
 * exchange is what a separate TLS 1.3 handshake offering only X25519MLKEM768 showed ({@code pqKeyExchange}), and
 * the other hybrids are one handshake offering both ({@code otherPqGroups}), naming the one the server chose
 * ({@code otherPqGroup}). Certificates come leaf first as the server sent them, with one {@code chainTrust} for
 * name and chain.
 *
 * <p>Two grading differences. A chain the agent reports as {@code PRIVATE_CA} (it reaches only a root the operator
 * added) is warned about but not capped, and the browser rules for CA keys and lifetimes are not applied; the
 * hosted check sees only public hosts, so it has no such state. And a server that accepts SecP256r1MLKEM768 or
 * SecP384r1MLKEM1024 but refuses X25519MLKEM768 is credited with a post-quantum key exchange, though not with
 * the other-hybrids points, so it never outscores one that accepts only X25519MLKEM768.
 */
public final class PqcScore {

    public static final String METHOD = "pqc-score-v1";
    public static final String HYBRID = "X25519MLKEM768";
    static final String OTHER_HYBRIDS = "SecP256r1MLKEM768 or SecP384r1MLKEM1024";

    public static final String ACCEPTED = "ACCEPTED";
    public static final String REFUSED = "REFUSED";
    public static final String NOT_TESTED = "NOT_TESTED";
    public static final String TLS_13 = "TLS 1.3";
    static final String TLS_12 = "TLS 1.2";

    /** Chrome stops trusting ECDSA P-256 CA keys from here (Chrome Security Team, 3 December 2026). */
    static final Instant CHROME_DISTRUSTS_P256_CA_KEYS = Instant.parse("2027-03-15T00:00:00Z");

    private static final String CUT_CHAIN = "The chain was too long to report in full, and the certificates shown "
            + "do not settle this.";

    /** A certificate this close to expiry has missed its renewal. */
    static final long EXPIRY_WARNING_SECONDS = 14 * 86_400L;

    /** CA/Browser Forum Baseline Requirements 6.3.2 (ballot SC-081): the longest validity by issue date. */
    private static final List<LifetimeLimit> LIFETIME_LIMITS = List.of(
            new LifetimeLimit(Instant.parse("2029-03-15T00:00:00Z"), 47),
            new LifetimeLimit(Instant.parse("2027-03-15T00:00:00Z"), 100),
            new LifetimeLimit(Instant.parse("2026-03-15T00:00:00Z"), 200),
            new LifetimeLimit(Instant.MIN, 398));

    private record LifetimeLimit(Instant issuedFrom, int days) {
    }

    public record Scored(int score, Grade grade, GradeCap gradeCap, List<Check> checks) {
    }

    record Capped(Grade grade, GradeCap cap) {
    }

    /** Each check's points; the ones not listed only report, or only cap the grade. They sum to 100. */
    static final Map<CheckId, Integer> WEIGHTS = Collections.unmodifiableMap(new EnumMap<>(Map.of(
            CheckId.PQ_KEY_EXCHANGE, 25, CheckId.PQ_GROUPS, 5, CheckId.TLS13, 15, CheckId.CIPHER, 5,
            CheckId.TLS12_FALLBACK, 5, CheckId.TLS12_FORWARD_SECRECY, 10, CheckId.NO_LEGACY_TLS, 15,
            CheckId.CERT_KEY_STRENGTH, 10, CheckId.CERT_LIFETIME, 10)));

    private record Rated(Check check, GradeCap cap) {
        static Rated of(CheckId id, CheckStatus status, int points, String detail, String value) {
            return new Rated(new Check(id, status, points, WEIGHTS.getOrDefault(id, 0), detail, value), null);
        }

        static Rated full(CheckId id, String detail, String value) {
            return of(id, CheckStatus.PASS, WEIGHTS.getOrDefault(id, 0), detail, value);
        }

        static Rated notTested(CheckId id, String detail) {
            return of(id, CheckStatus.NOT_TESTED, 0, detail, null);
        }

        Rated capping(GradeCap cap) {
            return new Rated(check, cap);
        }
    }

    private PqcScore() {
    }

    /** Whether the result shows the server accepting a hybrid post-quantum key exchange. */
    public static boolean postQuantum(Result p) {
        return keyExchangeGroup(p) != null;
    }

    /**
     * The hybrid the server accepted: X25519MLKEM768, the one browsers offer, when it did, otherwise the other
     * hybrid it chose; null when it accepted none.
     */
    public static String keyExchangeGroup(Result p) {
        if (!TLS_13.equals(p.getTlsVersion())) {
            return null;
        }
        if (ACCEPTED.equals(p.getPqKeyExchange())) {
            return HYBRID;
        }
        return ACCEPTED.equals(p.getOtherPqGroups()) ? otherGroup(p) : null;
    }

    private static String otherGroup(Result p) {
        return isEmpty(p.getOtherPqGroup()) ? OTHER_HYBRIDS : p.getOtherPqGroup();
    }

    /** Scores a completed handshake's result as of {@code now}, the time of the check. */
    public static Scored score(Result probed, Instant now) {
        List<Rated> rated = List.of(
                Protocol.pqKeyExchange(probed), Protocol.pqGroups(probed), Protocol.tls13(probed),
                Protocol.cipher(probed), Protocol.tls12Fallback(probed), Protocol.tls12ForwardSecrecy(probed),
                Protocol.noLegacyTls(probed), Certificates.name(probed), Certificates.chain(probed),
                Certificates.signature(probed), Certificates.keyStrength(probed), Certificates.caKey(probed, now),
                Certificates.lifetime(probed, now), Certificates.legacyAlgorithms(probed));
        int score = rated.stream().mapToInt(r -> r.check().points()).sum();
        List<GradeCap> caps = rated.stream().map(Rated::cap).filter(c -> c != null).toList();
        Capped capped = cap(band(score, postQuantum(probed)), caps);
        return new Scored(score, capped.grade(), capped.cap(), rated.stream().map(Rated::check).toList());
    }

    static Grade band(int score, boolean postQuantum) {
        if (score >= 95 && postQuantum) {
            return Grade.A_PLUS;
        }
        if (score >= 90) {
            return Grade.A;
        }
        if (score >= 80) {
            return Grade.B;
        }
        if (score >= 70) {
            return Grade.C;
        }
        return score >= 60 ? Grade.D : Grade.F;
    }

    /** The lowest ceiling among caps, named only when it lowered band; a tie goes to the cap declared first. */
    static Capped cap(Grade band, List<GradeCap> caps) {
        Optional<GradeCap> lowest = caps.stream()
                .max(Comparator.comparing((GradeCap c) -> c.ceiling().ordinal())
                        .thenComparing(Comparator.reverseOrder()));
        if (lowest.isEmpty() || lowest.get().ceiling().ordinal() <= band.ordinal()) {
            return new Capped(band, null);
        }
        return new Capped(lowest.get().ceiling(), lowest.get());
    }

    private static boolean accepted(Handshake handshake) {
        return handshake != null && ACCEPTED.equals(handshake.getAcceptance());
    }

    private static boolean refused(Handshake handshake) {
        return handshake != null && REFUSED.equals(handshake.getAcceptance());
    }

    private static boolean isEmpty(String value) {
        return value == null || value.isEmpty();
    }

    private static final class Protocol {

        static Rated pqKeyExchange(Result p) {
            String group = keyExchangeGroup(p);
            if (HYBRID.equals(group)) {
                return Rated.full(CheckId.PQ_KEY_EXCHANGE, "The server accepted " + HYBRID + ", a hybrid "
                        + "post-quantum key exchange, in a TLS 1.3 handshake that offered only that group.", HYBRID);
            }
            if (group != null) {
                String browsers = REFUSED.equals(p.getPqKeyExchange())
                        ? " It refused " + HYBRID + ", the hybrid browsers offer." : "";
                return Rated.full(CheckId.PQ_KEY_EXCHANGE, "The server accepted " + group + ", a hybrid "
                        + "post-quantum key exchange, in a TLS 1.3 handshake that offered only SecP256r1MLKEM768 "
                        + "and SecP384r1MLKEM1024." + browsers, group);
            }
            if (TLS_12.equals(p.getTlsVersion())) {
                return Rated.of(CheckId.PQ_KEY_EXCHANGE, CheckStatus.FAIL, 0, "The server answered with TLS 1.2, "
                        + "which has no post-quantum key exchange, so traffic recorded today could be decrypted by a "
                        + "future quantum computer.", "none").capping(GradeCap.NO_PQ_KEY_EXCHANGE);
            }
            if (!REFUSED.equals(p.getPqKeyExchange())) {
                return Rated.notTested(CheckId.PQ_KEY_EXCHANGE, "Whether the server accepts " + HYBRID
                        + " was not tested.");
            }
            return Rated.of(CheckId.PQ_KEY_EXCHANGE, CheckStatus.FAIL, 0, "The server refused " + HYBRID
                    + ", so it uses a classical key exchange and traffic recorded today could be decrypted by a "
                    + "future quantum computer.", "none").capping(GradeCap.NO_PQ_KEY_EXCHANGE);
        }

        static Rated pqGroups(Result p) {
            if (ACCEPTED.equals(p.getOtherPqGroups()) && REFUSED.equals(p.getPqKeyExchange())) {
                return Rated.of(CheckId.PQ_GROUPS, CheckStatus.WARN, 0, "The server accepts " + otherGroup(p)
                        + " but refused " + HYBRID + ", the hybrid browsers offer.", otherGroup(p));
            }
            if (ACCEPTED.equals(p.getOtherPqGroups())) {
                return Rated.full(CheckId.PQ_GROUPS, "The server accepts " + otherGroup(p)
                        + ", so clients that prefer another ML-KEM hybrid are protected too.", otherGroup(p));
            }
            if (REFUSED.equals(p.getOtherPqGroups())) {
                CheckStatus status = postQuantum(p) ? CheckStatus.WARN : CheckStatus.FAIL;
                return Rated.of(CheckId.PQ_GROUPS, status, 0, "The server accepts neither SecP256r1MLKEM768 nor "
                        + "SecP384r1MLKEM1024, the other ML-KEM hybrids clients offer.", "none");
            }
            return Rated.notTested(CheckId.PQ_GROUPS,
                    "Whether the server accepts other ML-KEM hybrids was not tested.");
        }

        static Rated tls13(Result p) {
            if (TLS_13.equals(p.getTlsVersion())) {
                return Rated.full(CheckId.TLS13, "The server speaks TLS 1.3, the only "
                        + "version with a post-quantum key exchange.", TLS_13);
            }
            if (isEmpty(p.getTlsVersion())) {
                return Rated.notTested(CheckId.TLS13, "The TLS version was not reported.");
            }
            return Rated.of(CheckId.TLS13, CheckStatus.FAIL, 0, "The server's best version is "
                    + p.getTlsVersion() + "; post-quantum key exchange needs TLS 1.3.", p.getTlsVersion());
        }

        static Rated cipher(Result p) {
            String suite = p.getCipherSuite();
            if (isEmpty(suite)) {
                return Rated.notTested(CheckId.CIPHER, "The cipher suite was not reported.");
            }
            if (suite.contains("AES_256_GCM") || suite.contains("CHACHA20_POLY1305")) {
                return Rated.full(CheckId.CIPHER, "The server encrypts with a 256-bit cipher, "
                        + "which keeps a wide margin against quantum search (Grover's algorithm).", suite);
            }
            if (suite.contains("AES_128_GCM") || suite.contains("AES_128_CCM")) {
                return Rated.of(CheckId.CIPHER, CheckStatus.WARN, 3, "The server encrypts with AES-128, still "
                        + "approved, but AES-256 keeps a wider margin against quantum search.", suite);
            }
            return Rated.of(CheckId.CIPHER, CheckStatus.FAIL, 0, "The server chose a cipher without "
                    + "authenticated encryption (AEAD).", suite);
        }

        static Rated tls12Fallback(Result p) {
            if (tls12On(p)) {
                return Rated.of(CheckId.TLS12_FALLBACK, CheckStatus.WARN, 3, "TLS 1.2 is on, so a client "
                        + "without TLS 1.3 gets a classical key exchange.", "on");
            }
            if (refused(p.getTls12())) {
                return Rated.full(CheckId.TLS12_FALLBACK, "TLS 1.2 is off, so every client "
                        + "uses TLS 1.3.", "off");
            }
            return Rated.notTested(CheckId.TLS12_FALLBACK, "Whether the server still accepts TLS 1.2 was not tested.");
        }

        static Rated tls12ForwardSecrecy(Result p) {
            if (!tls12On(p)) {
                if (refused(p.getTls12())) {
                    return Rated.full(CheckId.TLS12_FORWARD_SECRECY, "TLS 1.2 is off, so no "
                            + "client can fall back to a key exchange without forward secrecy.", "TLS 1.2 off");
                }
                return Rated.notTested(CheckId.TLS12_FORWARD_SECRECY, "The TLS 1.2 key exchange was not tested.");
            }
            String suite = accepted(p.getTls12()) ? p.getTls12().getCipherSuite() : p.getCipherSuite();
            if (isEmpty(suite)) {
                return Rated.notTested(CheckId.TLS12_FORWARD_SECRECY, "TLS 1.2 is on, but its cipher suite was "
                        + "not reported.");
            }
            if (suite.startsWith("TLS_ECDHE_") || suite.startsWith("TLS_DHE_")) {
                return Rated.full(CheckId.TLS12_FORWARD_SECRECY, "Over TLS 1.2 the server "
                        + "uses an ephemeral key exchange, so a stolen server key cannot decrypt past sessions.",
                        suite);
            }
            return Rated.of(CheckId.TLS12_FORWARD_SECRECY, CheckStatus.FAIL, 0, "Over TLS 1.2 the server uses "
                    + "RSA key exchange, so anyone who later gets its key can decrypt recorded sessions.", suite);
        }

        private static boolean tls12On(Result p) {
            return accepted(p.getTls12()) || TLS_12.equals(p.getTlsVersion());
        }

        static Rated noLegacyTls(Result p) {
            if (refused(p.getLegacyTls())) {
                return Rated.full(CheckId.NO_LEGACY_TLS, "The server refuses TLS 1.0 and 1.1.", "refused");
            }
            if (accepted(p.getLegacyTls())) {
                return Rated.of(CheckId.NO_LEGACY_TLS, CheckStatus.FAIL, 0, "The server still accepts "
                        + "TLS 1.0 or 1.1, which browsers dropped in 2020.", "TLS 1.0 or 1.1");
            }
            return Rated.notTested(CheckId.NO_LEGACY_TLS, "Whether the server accepts TLS 1.0 or 1.1 was not tested.");
        }
    }

    private static final class Certificates {

        static Rated name(Result p) {
            List<Certificate> chain = certificates(p);
            String subject = chain.isEmpty() ? null : chain.get(0).getSubject();
            Boolean matches = switch (String.valueOf(p.getChainTrust())) {
                case "TRUSTED", "PRIVATE_CA" -> true;
                case "NAME_MISMATCH" -> false;
                default -> null;
            };
            if (matches == null) {
                return Rated.notTested(CheckId.CERT_NAME, "Whether the certificate covers this host was not tested.");
            }
            if (matches) {
                return Rated.of(CheckId.CERT_NAME, CheckStatus.INFO, 0, "The certificate covers this host.", subject);
            }
            return Rated.of(CheckId.CERT_NAME, CheckStatus.FAIL, 0, "The certificate does not cover this host, "
                    + "so browsers show an error.", subject).capping(GradeCap.NAME_MISMATCH);
        }

        static Rated chain(Result p) {
            boolean truncated = truncated(p);
            List<Certificate> chain = certificates(p);
            String value = chain.isEmpty() ? null
                    : chain.size() + (chain.size() == 1 ? " certificate" : " certificates");
            // Trusted by the operator's own clients, not by browsers: shown, but not capped.
            if (privateCa(p)) {
                return Rated.of(CheckId.CERT_CHAIN, CheckStatus.WARN, 0, "The chain leads to a root added to the "
                        + "agent, not one browsers trust, so it is from a private CA. Browser rules for CA keys and "
                        + "lifetimes are not applied.", value == null ? "private CA" : value + ", private CA");
            }
            String detail = switch (String.valueOf(p.getChainTrust())) {
                case "TRUSTED" -> null;
                case "UNKNOWN_ISSUER" -> "The chain does not lead to a trusted root: an intermediate is missing, "
                        + "or the issuer is self-signed or private. If this is your private CA, add its root to the "
                        + "agent to grade it as one.";
                case "EXPIRED" -> "A certificate in the chain has expired or is not valid yet.";
                case "INVALID" -> "Browsers would refuse the chain, for example for a SHA-1 "
                        + "signature or a wrong key usage.";
                default -> "";
            };
            if (detail == null && truncated) {
                return Rated.of(CheckId.CERT_CHAIN, CheckStatus.WARN, 0, "The chain leads to a trusted root, "
                        + "but is too long to report in full, so its hidden certificates are unknown.", value + ", more "
                        + "not shown").capping(GradeCap.CHAIN_TRUNCATED);
            }
            if (detail == null) {
                return Rated.of(CheckId.CERT_CHAIN, CheckStatus.INFO, 0, "The chain leads to a trusted root"
                        + path(chain) + ".", value);
            }
            if (detail.isEmpty()) {
                return Rated.notTested(CheckId.CERT_CHAIN, "The chain was not judged on its own.");
            }
            return Rated.of(CheckId.CERT_CHAIN, CheckStatus.FAIL, 0, detail, value)
                    .capping(GradeCap.UNTRUSTED_CHAIN);
        }

        private static String path(List<Certificate> chain) {
            if (chain.isEmpty()) {
                return "";
            }
            return ": " + chain.stream().map(Certificate::getSubject).collect(Collectors.joining(", issued by "));
        }

        static Rated signature(Result p) {
            List<Certificate> chain = certificates(p);
            if (chain.isEmpty()) {
                return Rated.notTested(CheckId.CERT_SIGNATURE, "The certificate's signature was not reported.");
            }
            String algorithm = chain.get(0).getSignatureAlgorithm();
            String value = isEmpty(algorithm) ? "unknown" : algorithm;
            return Rated.of(CheckId.CERT_SIGNATURE, CheckStatus.INFO, 0, "The certificate is signed with " + value
                    + ", a classical signature; browsers accept no post-quantum certificate yet, so this does not "
                    + "count.", value);
        }

        static Rated keyStrength(Result p) {
            Optional<Key> weakest = certificates(p).stream().map(Key::of).filter(k -> k.points() >= 0)
                    .min(Comparator.comparingInt(Key::points));
            if (weakest.isEmpty()) {
                return Rated.notTested(CheckId.CERT_KEY_STRENGTH, "The certificate's key is of a kind this check "
                        + "does not rate.");
            }
            Key key = weakest.get();
            CheckStatus status = key.points() == WEIGHTS.get(CheckId.CERT_KEY_STRENGTH) ? CheckStatus.PASS
                    : key.points() > 0 ? CheckStatus.WARN : CheckStatus.FAIL;
            if (status == CheckStatus.PASS && truncated(p)) {
                return Rated.notTested(CheckId.CERT_KEY_STRENGTH, CUT_CHAIN);
            }
            String detail = key.points() == 0
                    ? "The weakest key in the chain is " + key + ", too short even before quantum computers."
                    : "The weakest key in the chain is " + key + "; every RSA and elliptic-curve key falls to a large "
                    + "quantum computer, so this rates only its classical strength.";
            return Rated.of(CheckId.CERT_KEY_STRENGTH, status, key.points(), detail, key.toString());
        }

        static Rated caKey(Result p, Instant now) {
            List<Certificate> chain = certificates(p);
            if (privateCa(p)) {
                return Rated.of(CheckId.CA_KEY, CheckStatus.INFO, 0, "Browser rules for CA keys do not apply to a "
                        + "private CA.", null);
            }
            if (chain.size() < 2) {
                return Rated.notTested(CheckId.CA_KEY, "No CA certificate was sent, and the chain could not be "
                        + "completed.");
            }
            List<Key> caKeys = chain.subList(1, chain.size()).stream().map(Key::of).toList();
            String value = caKeys.stream().map(Key::toString).distinct().collect(Collectors.joining(", "));
            if (caKeys.stream().noneMatch(Key::isP256) && truncated(p)) {
                return Rated.notTested(CheckId.CA_KEY, CUT_CHAIN);
            }
            if (caKeys.stream().noneMatch(Key::isP256)) {
                return Rated.of(CheckId.CA_KEY, CheckStatus.INFO, 0, "The CA keys are " + value + "; they are "
                        + "classical, like every CA's today.", value);
            }
            if (now.isBefore(CHROME_DISTRUSTS_P256_CA_KEYS)) {
                return Rated.of(CheckId.CA_KEY, CheckStatus.WARN, 0, "A CA in the chain uses an ECDSA P-256 key, "
                        + "which Chrome stops trusting on 15 March 2027.", value);
            }
            return Rated.of(CheckId.CA_KEY, CheckStatus.FAIL, 0, "A CA in the chain uses an ECDSA P-256 key, "
                    + "which Chrome no longer trusts since 15 March 2027.", value).capping(GradeCap.CA_KEY_DISTRUSTED);
        }

        static Rated lifetime(Result p, Instant now) {
            List<Certificate> chain = certificates(p);
            Instant notBefore = chain.isEmpty() ? null : instant(chain.get(0).getNotBefore());
            Instant notAfter = chain.isEmpty() ? null : instant(chain.get(0).getNotAfter());
            if (notBefore == null || notAfter == null) {
                return Rated.notTested(CheckId.CERT_LIFETIME, "The certificate's validity was not reported.");
            }
            // RFC 5280 counts notBefore through notAfter inclusive, and the CA/B Forum any part of a day as a day.
            long lifetimeDays = Math.ceilDiv(notAfter.getEpochSecond() - notBefore.getEpochSecond() + 1, 86_400L);
            long secondsLeft = notAfter.getEpochSecond() - now.getEpochSecond();
            String value = lifetimeDays + " days, " + (secondsLeft < 0 ? "expired" : secondsLeft / 86_400L + " left");
            int limit = LIFETIME_LIMITS.stream().filter(l -> !notBefore.isBefore(l.issuedFrom())).findFirst()
                    .orElseThrow().days();
            if (secondsLeft < 0) {
                return Rated.of(CheckId.CERT_LIFETIME, CheckStatus.FAIL, 0, "The certificate has expired.", value);
            }
            if (now.isBefore(notBefore)) {
                return Rated.of(CheckId.CERT_LIFETIME, CheckStatus.FAIL, 0, "The certificate is not valid yet.", value);
            }
            if (lifetimeDays > limit && !privateCa(p)) {
                return Rated.of(CheckId.CERT_LIFETIME, CheckStatus.FAIL, 0, "The certificate is valid for "
                        + lifetimeDays + " days, longer than the " + limit + " days the CA/Browser Forum allowed when "
                        + "it was issued.", value);
            }
            if (secondsLeft <= EXPIRY_WARNING_SECONDS) {
                return Rated.of(CheckId.CERT_LIFETIME, CheckStatus.WARN, 0, "The certificate expires within 14 "
                        + "days, so its renewal looks overdue.", value);
            }
            if (privateCa(p)) {
                return Rated.full(CheckId.CERT_LIFETIME, "The certificate is from a private CA, so the CA/Browser "
                        + "Forum's lifetime limit does not apply, and it has time left to renew.", value);
            }
            return Rated.full(CheckId.CERT_LIFETIME, "The certificate's " + lifetimeDays
                    + "-day lifetime is within the CA/Browser Forum's " + limit + "-day limit, with time left to "
                    + "renew.", value);
        }

        static Rated legacyAlgorithms(Result p) {
            List<Certificate> chain = certificates(p);
            if (chain.isEmpty()) {
                return Rated.notTested(CheckId.LEGACY_ALGORITHMS, "The chain's algorithms were not reported.");
            }
            List<String> found = new ArrayList<>();
            for (Certificate c : chain) {
                if (legacySignature(c.getSignatureAlgorithm(), Boolean.TRUE.equals(c.getSelfSigned()))) {
                    found.add(c.getSignatureAlgorithm());
                }
                Key key = Key.of(c);
                if ("RSA".equals(key.algorithm()) && key.bits() < 2048) {
                    found.add(key.toString());
                }
            }
            if (found.isEmpty() && truncated(p)) {
                return Rated.notTested(CheckId.LEGACY_ALGORITHMS, CUT_CHAIN);
            }
            if (found.isEmpty()) {
                return Rated.of(CheckId.LEGACY_ALGORITHMS, CheckStatus.INFO, 0, "No certificate in the chain uses "
                        + "MD5, SHA-1 or an RSA key under 2048 bits.", "none");
            }
            return Rated.of(CheckId.LEGACY_ALGORITHMS, CheckStatus.FAIL, 0, "The chain still uses an algorithm "
                    + "broken or retired today, before any quantum computer.",
                    found.stream().distinct().collect(Collectors.joining(", "))).capping(GradeCap.LEGACY_ALGORITHMS);
        }

        /**
         * MD5 and MD2 anywhere; SHA-1 only where a client relies on it, not on a root's own signature, as
         * long-trusted roots still sign themselves with SHA-1.
         */
        private static boolean legacySignature(String algorithm, boolean selfSigned) {
            if (algorithm == null) {
                return false;
            }
            String upper = algorithm.toUpperCase(Locale.ROOT);
            return upper.contains("MD5") || upper.contains("MD2") || upper.contains("SHA1") && !selfSigned;
        }

        private static List<Certificate> certificates(Result p) {
            return p.getCertificates() == null ? List.of() : p.getCertificates();
        }

        private static boolean privateCa(Result p) {
            return "PRIVATE_CA".equals(String.valueOf(p.getChainTrust()));
        }

        private static boolean truncated(Result p) {
            return Boolean.TRUE.equals(p.getChainTruncated());
        }

        private static Instant instant(String value) {
            if (isEmpty(value)) {
                return null;
            }
            try {
                return Instant.parse(value);
            } catch (DateTimeParseException e) {
                return null;
            }
        }
    }

    private record Key(String algorithm, int bits, String curve) {
        static Key of(Certificate c) {
            return new Key(c.getKeyAlgorithm() == null ? "OTHER" : c.getKeyAlgorithm(),
                    c.getKeyBits() == null ? 0 : c.getKeyBits(), c.getCurve() == null ? "" : c.getCurve());
        }

        boolean isP256() {
            return "ECDSA".equals(algorithm) && bits == 256;
        }

        /** Its classical strength: 10 for RSA 3072 or P-384 and up, 5 for RSA 2048, P-256 or Ed25519, -1 unrated. */
        int points() {
            return switch (algorithm) {
                case "RSA" -> bits >= 3072 ? 10 : bits >= 2048 ? 5 : 0;
                case "ECDSA" -> bits >= 384 ? 10 : bits >= 256 ? 5 : 0;
                case "ED25519" -> 5;
                default -> -1;
            };
        }

        @Override
        public String toString() {
            return switch (algorithm) {
                case "RSA" -> "RSA " + bits;
                case "ECDSA" -> "ECDSA " + (curve.isEmpty() ? bits + "-bit" : curve);
                case "ED25519" -> "Ed25519";
                default -> "an unknown key";
            };
        }
    }
}
