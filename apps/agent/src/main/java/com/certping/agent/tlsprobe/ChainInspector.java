// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.tlsprobe;

import com.certping.agent.model.message.EndpointTlsProbeResult.ChainTrust;
import com.certping.agent.model.message.EndpointTlsProbeResult.KeyAlgorithm;
import com.certping.agent.model.message.EndpointTlsProbeResult.PresentedCertificate;

import javax.security.auth.x500.X500Principal;
import java.net.InetAddress;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathBuilderException;
import java.security.cert.CertStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateParsingException;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Describes the certificates a server presented and judges their trust after the handshake. */
final class ChainInspector {

    static final int MAX_CHAIN = 8;
    /** Bounds a reported name; the server chooses it. */
    private static final int MAX_NAME = 256;

    private static final Map<String, ECParameterSpec> NIST_CURVES = nistCurves();

    private ChainInspector() {
    }

    static List<PresentedCertificate> describe(List<X509Certificate> chain) {
        List<PresentedCertificate> described = new ArrayList<>();
        for (X509Certificate certificate : chain.subList(0, Math.min(chain.size(), MAX_CHAIN))) {
            described.add(describe(certificate));
        }
        return described;
    }

    private static PresentedCertificate describe(X509Certificate certificate) {
        PresentedCertificate.PresentedCertificateBuilder builder = PresentedCertificate.builder()
                .subject(name(certificate.getSubjectX500Principal()))
                .issuer(name(certificate.getIssuerX500Principal()))
                .serialHex(certificate.getSerialNumber().toString(16))
                .notBefore(certificate.getNotBefore().toInstant().toString())
                .notAfter(certificate.getNotAfter().toInstant().toString())
                .signatureAlgorithm(certificate.getSigAlgName())
                .sha256Fingerprint(fingerprint(certificate))
                .selfSigned(selfSigned(certificate));
        PublicKey key = certificate.getPublicKey();
        switch (key) {
            case RSAPublicKey rsa -> builder.keyAlgorithm(KeyAlgorithm.RSA).keyBits(rsa.getModulus().bitLength());
            case ECPublicKey ec -> builder.keyAlgorithm(KeyAlgorithm.ECDSA)
                    .keyBits(ec.getParams().getOrder().bitLength())
                    .curve(nistCurve(ec.getParams()));
            case EdECPublicKey ed when "Ed25519".equalsIgnoreCase(ed.getParams().getName()) ->
                    builder.keyAlgorithm(KeyAlgorithm.ED25519).keyBits(256);
            case EdECPublicKey ed when "Ed448".equalsIgnoreCase(ed.getParams().getName()) ->
                    builder.keyAlgorithm(KeyAlgorithm.ED448).keyBits(448);
            default -> builder.keyAlgorithm(KeyAlgorithm.OTHER);
        }
        return builder.build();
    }

    /**
     * The JDK's own roots, and those plus the roots the operator added (CERTPING_EXTRA_CA_CERTS): a chain
     * that reaches only the added ones is from a private CA.
     */
    record Anchors(Set<TrustAnchor> builtIn, Set<TrustAnchor> effective) {
        static Anchors only(Set<TrustAnchor> anchors) {
            return new Anchors(anchors, anchors);
        }
    }

    /**
     * The leaf's trust for {@code host} at {@code now}. The name is judged first, then the leaf's validity,
     * then a path from the presented certificates to an anchor; revocation is not checked and no missing
     * intermediate is fetched, since that would dial a URL the server chose.
     */
    static ChainTrust judge(List<X509Certificate> chain, String host, Instant now, Anchors trust) {
        if (chain.isEmpty()) {
            return ChainTrust.INVALID;
        }
        X509Certificate leaf = chain.getFirst();
        if (!coversHost(leaf, host)) {
            return ChainTrust.NAME_MISMATCH;
        }
        if (!validAt(leaf, now)) {
            return ChainTrust.EXPIRED;
        }
        if (!forServerAuth(leaf)) {
            return ChainTrust.INVALID;
        }
        Set<TrustAnchor> anchors = trust.effective();
        if (anchors.isEmpty()) {
            return ChainTrust.UNKNOWN_ISSUER;
        }
        try {
            if (!trust.builtIn().isEmpty() && buildsAt(chain, Date.from(now), trust.builtIn())) {
                return ChainTrust.TRUSTED;
            }
            if (buildsAt(chain, Date.from(now), anchors)) {
                return ChainTrust.PRIVATE_CA;
            }
            // A path the builder finds once a lapsed intermediate was still valid is an expiry, not an unknown issuer.
            for (X509Certificate certificate : chain.subList(1, chain.size())) {
                if (!validAt(certificate, now)
                        && buildsAt(chain, new Date(certificate.getNotAfter().getTime() - 1000), anchors)) {
                    return ChainTrust.EXPIRED;
                }
            }
            // The JDK refuses paths signed with SHA-1 or MD5 (jdk.certpath.disabledAlgorithms): the issuer
            // may be known, but the chain is not acceptable.
            boolean weakSignature = chain.stream()
                    .filter(certificate -> !selfSigned(certificate))
                    .map(certificate -> certificate.getSigAlgName().toUpperCase(Locale.ROOT))
                    .anyMatch(algorithm -> algorithm.startsWith("SHA1") || algorithm.startsWith("MD"));
            return weakSignature ? ChainTrust.INVALID : ChainTrust.UNKNOWN_ISSUER;
        } catch (GeneralSecurityException | RuntimeException e) {
            return ChainTrust.INVALID;
        }
    }

    private static boolean buildsAt(List<X509Certificate> chain, Date date, Set<TrustAnchor> anchors)
            throws GeneralSecurityException {
        X509CertSelector target = new X509CertSelector();
        target.setCertificate(chain.getFirst());
        PKIXBuilderParameters parameters = new PKIXBuilderParameters(anchors, target);
        parameters.setRevocationEnabled(false);
        parameters.setDate(date);
        parameters.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(chain)));
        try {
            CertPathBuilder.getInstance("PKIX").build(parameters);
            return true;
        } catch (CertPathBuilderException e) {
            return false;
        }
    }

    /** RFC 6125: DNS hosts against dNSName SANs, a wildcard only as the whole left-most label; IP hosts against iPAddress SANs. */
    static boolean coversHost(X509Certificate leaf, String host) {
        Collection<List<?>> names;
        try {
            names = leaf.getSubjectAlternativeNames();
        } catch (CertificateException e) {
            return false;
        }
        if (names == null) {
            return false;
        }
        InetAddress ip = ipLiteral(host);
        for (List<?> entry : names) {
            int type = (Integer) entry.get(0);
            if (ip != null && type == 7) {
                InetAddress san = ipLiteral(String.valueOf(entry.get(1)));
                if (ip.equals(san)) {
                    return true;
                }
            } else if (ip == null && type == 2 && dnsMatches(String.valueOf(entry.get(1)), host)) {
                return true;
            }
        }
        return false;
    }

    private static boolean dnsMatches(String pattern, String host) {
        String p = stripDot(pattern.toLowerCase(Locale.ROOT));
        String h = stripDot(host.toLowerCase(Locale.ROOT));
        if (!p.startsWith("*.")) {
            return !p.contains("*") && p.equals(h);
        }
        String suffix = p.substring(1);
        int firstDot = h.indexOf('.');
        return firstDot > 0 && !suffix.contains("*") && h.substring(firstDot).equals(suffix);
    }

    static InetAddress ipLiteral(String host) {
        try {
            return InetAddress.ofLiteral(host);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String stripDot(String name) {
        return name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
    }

    /** No extended key usage, or one naming serverAuth or any purpose. */
    private static boolean forServerAuth(X509Certificate leaf) {
        try {
            List<String> usages = leaf.getExtendedKeyUsage();
            return usages == null || usages.contains("1.3.6.1.5.5.7.3.1") || usages.contains("2.5.29.37.0");
        } catch (CertificateParsingException e) {
            return false;
        }
    }

    private static boolean validAt(X509Certificate certificate, Instant now) {
        try {
            certificate.checkValidity(Date.from(now));
            return true;
        } catch (CertificateException e) {
            return false;
        }
    }

    /** Issued by its own subject and signed with its own key. */
    static boolean selfSigned(X509Certificate certificate) {
        if (!certificate.getIssuerX500Principal().equals(certificate.getSubjectX500Principal())) {
            return false;
        }
        try {
            certificate.verify(certificate.getPublicKey());
            return true;
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    private static String name(X500Principal principal) {
        String name = principal.getName(X500Principal.RFC2253).replaceAll("[\\p{Cc}\\p{Cf}]", " ");
        return name.length() > MAX_NAME ? name.substring(0, MAX_NAME) : name;
    }

    private static String fingerprint(X509Certificate certificate) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    private static String nistCurve(ECParameterSpec params) {
        for (Map.Entry<String, ECParameterSpec> nist : NIST_CURVES.entrySet()) {
            ECParameterSpec spec = nist.getValue();
            if (spec.getCurve().equals(params.getCurve()) && spec.getGenerator().equals(params.getGenerator())
                    && spec.getOrder().equals(params.getOrder())) {
                return nist.getKey();
            }
        }
        return null;
    }

    private static Map<String, ECParameterSpec> nistCurves() {
        Map<String, ECParameterSpec> curves = new LinkedHashMap<>();
        for (String[] curve : Arrays.asList(
                new String[] {"P-256", "secp256r1"}, new String[] {"P-384", "secp384r1"}, new String[] {"P-521", "secp521r1"})) {
            try {
                AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
                parameters.init(new ECGenParameterSpec(curve[1]));
                curves.put(curve[0], parameters.getParameterSpec(ECParameterSpec.class));
            } catch (GeneralSecurityException e) {
                // A runtime without the curve reports it as no NIST curve.
            }
        }
        return curves;
    }
}
