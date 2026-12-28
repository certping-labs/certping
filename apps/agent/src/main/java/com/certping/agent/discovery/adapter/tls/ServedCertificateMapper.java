// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.discovery.adapter.tls;

import com.certping.agent.discovery.adapter.tls.TlsEndpointScope.Endpoint;
import com.certping.agent.model.message.DiscoveredCertEntry;
import com.certping.agent.model.message.EndpointTlsProbeResult;
import com.certping.agent.model.message.EndpointTlsProbeResult.PresentedCertificate;
import com.certping.agent.model.message.TlsEndpointData;
import com.certping.agent.ssl.CertificateKeyDetails;
import com.certping.agent.ssl.CertificateMetadata;
import com.certping.agent.ssl.CertificateMetadataExtractor;
import com.certping.agent.tlsprobe.TlsEndpointScan;

import java.math.BigInteger;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Turns a scan into a discovery entry. The scanned endpoint wrote every value of the certificate, so names are
 * cleaned of control characters and cut, a name that is not a host name is left out, and an identifier too
 * long to be real is left out rather than cut into a different one.
 */
final class ServedCertificateMapper {

    static final int MAX_NAMES = 100;
    private static final int MAX_TEXT = 256;
    private static final int MAX_IDENTIFIER = 100;
    /** RFC 5280 allows 20 bytes; some private CAs use more. */
    private static final int MAX_SERIAL_BYTES = 40;
    private static final int MAX_EXTENDED_KEY_USAGES = 20;
    private static final Pattern HOST_NAME = Pattern.compile("(\\*\\.)?[a-z0-9_]([a-z0-9_-]{0,62})(\\.[a-z0-9_]([a-z0-9_-]{0,62}))*");

    private ServedCertificateMapper() {
    }

    static DiscoveredCertEntry map(Endpoint endpoint, TlsEndpointScan scan, Instant now) {
        X509Certificate leaf = scan.leaf();
        CertificateMetadata metadata = CertificateMetadataExtractor.fromLeaf(leaf);
        CertificateKeyDetails key = metadata.keyDetails();
        List<String> names = names(leaf);
        return DiscoveredCertEntry.builder()
                .resourceId("tls://" + authority(endpoint))
                .domain(domain(names, metadata.commonName(), endpoint.host()))
                .keyAlgorithm(identifier(metadata.keySize() == null ? metadata.publicKeyAlgorithm()
                        : metadata.publicKeyAlgorithm() + "-" + metadata.keySize()))
                .publicKeyAlgorithmOid(identifier(key.publicKeyAlgorithmOid()))
                .publicKeyParameterSet(identifier(key.publicKeyParameterSet()))
                .curveName(identifier(key.curveName()))
                .keySize(key.keySize())
                .signatureHash(identifier(key.signatureHash()))
                .signatureKeySize(key.signatureKeySize())
                .signatureAlgorithm(identifier(metadata.signatureAlgorithm()))
                .notBefore(leaf.getNotBefore().toInstant().toString())
                .notAfter(leaf.getNotAfter().toInstant().toString())
                .issuer(text(leaf.getIssuerX500Principal().getName()))
                .serialNumber(serial(leaf.getSerialNumber()))
                .certStatus(status(leaf, now))
                .inUseBy(List.of(authority(endpoint)))
                .subjectDn(text(metadata.subjectDn()))
                .sanDomains(names)
                .keyUsage(metadata.keyUsage())
                .extendedKeyUsage(extendedKeyUsage(leaf))
                .tlsEndpointData(data(endpoint, scan))
                .build();
    }

    /** {@code host:port}, with brackets around an IPv6 address. */
    static String authority(Endpoint endpoint) {
        return (endpoint.host().contains(":") ? "[" + endpoint.host() + "]" : endpoint.host()) + ":" + endpoint.port();
    }

    private static TlsEndpointData data(Endpoint endpoint, TlsEndpointScan scan) {
        EndpointTlsProbeResult result = scan.result();
        return TlsEndpointData.builder()
                .host(endpoint.host())
                .port(endpoint.port())
                .protocol(endpoint.protocol())
                .tlsVersion(result.getTlsVersion())
                .cipherSuite(result.getCipherSuite())
                .keyExchangeGroup(scan.keyExchangeGroup())
                .postQuantumKeyExchange(scan.postQuantumKeyExchange())
                .chainTrust(result.getChainTrust())
                .chain(result.getCertificates().stream().map(ServedCertificateMapper::cleaned).toList())
                .build();
    }

    private static PresentedCertificate cleaned(PresentedCertificate certificate) {
        return PresentedCertificate.builder()
                .subject(text(certificate.getSubject()))
                .issuer(text(certificate.getIssuer()))
                .serialHex(identifier(certificate.getSerialHex()))
                .notBefore(certificate.getNotBefore())
                .notAfter(certificate.getNotAfter())
                .keyAlgorithm(certificate.getKeyAlgorithm())
                .keyBits(certificate.getKeyBits())
                .curve(certificate.getCurve())
                .signatureAlgorithm(identifier(certificate.getSignatureAlgorithm()))
                .sha256Fingerprint(certificate.getSha256Fingerprint())
                .selfSigned(certificate.isSelfSigned())
                .build();
    }

    private static List<String> names(X509Certificate leaf) {
        Collection<List<?>> names;
        try {
            names = leaf.getSubjectAlternativeNames();
        } catch (CertificateParsingException e) {
            return List.of();
        }
        if (names == null) {
            return List.of();
        }
        return names.stream()
                .filter(name -> Integer.valueOf(2).equals(name.getFirst()))
                .map(name -> hostName(String.valueOf(name.get(1))))
                .filter(Objects::nonNull)
                .distinct()
                .limit(MAX_NAMES)
                .toList();
    }

    private static String domain(List<String> names, String commonName, String host) {
        if (!names.isEmpty()) {
            return names.getFirst();
        }
        String name = commonName == null ? null : hostName(commonName);
        return name == null ? host : name;
    }

    private static String hostName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.length() <= 253 && HOST_NAME.matcher(lower).matches() ? lower : null;
    }

    private static String serial(BigInteger serial) {
        byte[] bytes = serial.toByteArray();
        if (serial.signum() < 0 || bytes.length > MAX_SERIAL_BYTES) {
            return null;
        }
        int from = bytes.length > 1 && bytes[0] == 0 ? 1 : 0;
        return HexFormat.ofDelimiter(":").withUpperCase().formatHex(bytes, from, bytes.length);
    }

    private static String status(X509Certificate leaf, Instant now) {
        if (leaf.getNotAfter().toInstant().isBefore(now)) {
            return "EXPIRED";
        }
        return leaf.getNotBefore().toInstant().isAfter(now) ? "NOT_YET_VALID" : "ISSUED";
    }

    private static String extendedKeyUsage(X509Certificate leaf) {
        try {
            List<String> usages = leaf.getExtendedKeyUsage();
            if (usages == null || usages.isEmpty()) {
                return null;
            }
            StringBuilder joined = new StringBuilder();
            for (String usage : usages.subList(0, Math.min(usages.size(), MAX_EXTENDED_KEY_USAGES))) {
                if (joined.length() + usage.length() + 1 <= MAX_TEXT - 1) {
                    joined.append(joined.isEmpty() ? "" : ",").append(usage);
                }
            }
            return joined.isEmpty() ? null : joined.toString();
        } catch (CertificateParsingException e) {
            return null;
        }
    }

    private static String text(String value) {
        if (value == null) {
            return null;
        }
        String clean = value.replaceAll("[\\p{Cc}\\p{Cf}]", " ").strip();
        return clean.length() > MAX_TEXT ? clean.substring(0, MAX_TEXT) : clean;
    }

    private static String identifier(String value) {
        return value == null || value.length() > MAX_IDENTIFIER ? null : value;
    }
}
