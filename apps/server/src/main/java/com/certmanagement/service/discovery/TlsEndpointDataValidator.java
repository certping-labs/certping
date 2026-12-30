// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.discovery;

import com.certmanagement.messaging.model.TlsEndpointData;
import com.certmanagement.service.endpoint.EndpointHosts;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.Set;
import java.util.regex.Pattern;

/**
 * Checks {@code tlsEndpointData} before it is stored. The agent bounds and cleans what an endpoint sent; this
 * refuses a result that did not go through that.
 */
final class TlsEndpointDataValidator {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final int MAX_CHAIN = 8;
    private static final int MAX_TEXT = 256;
    private static final Set<String> PROTOCOLS = Set.of("TLS", "SMTP_STARTTLS", "IMAP_STARTTLS");
    private static final Set<String> VERSIONS = Set.of("TLS 1.2", "TLS 1.3");
    private static final Set<String> TRUST = Set.of(
            "TRUSTED", "PRIVATE_CA", "UNKNOWN_ISSUER", "EXPIRED", "NAME_MISMATCH", "INVALID");
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z0-9_.-]{1,100}");
    private static final Pattern FINGERPRINT = Pattern.compile("[0-9a-f]{64}");

    private TlsEndpointDataValidator() {
    }

    static TlsEndpointData validateAndConvert(JsonNode node) {
        if (node == null || !node.isObject()) {
            throw invalid("it must be a JSON object");
        }
        TlsEndpointData data;
        try {
            data = JSON.treeToValue(node, TlsEndpointData.class);
        } catch (RuntimeException e) {
            throw invalid("it could not be parsed");
        }
        check(EndpointHosts.parse(data.host()).isPresent(), "host");
        check(data.port() != null && data.port() >= 1 && data.port() <= 65535, "port");
        check(data.protocol() != null && PROTOCOLS.contains(data.protocol()), "protocol");
        check(data.tlsVersion() != null && VERSIONS.contains(data.tlsVersion()), "tlsVersion");
        check(data.cipherSuite() != null && IDENTIFIER.matcher(data.cipherSuite()).matches(), "cipherSuite");
        check(data.keyExchangeGroup() == null || IDENTIFIER.matcher(data.keyExchangeGroup()).matches(), "keyExchangeGroup");
        check(data.chainTrust() != null && TRUST.contains(data.chainTrust()), "chainTrust");
        check(data.chain() != null && !data.chain().isEmpty() && data.chain().size() <= MAX_CHAIN, "chain");
        for (TlsEndpointData.Certificate certificate : data.chain()) {
            check(certificate != null && certificate.sha256Fingerprint() != null
                    && FINGERPRINT.matcher(certificate.sha256Fingerprint()).matches(), "chain[].sha256Fingerprint");
            for (String text : new String[] {certificate.subject(), certificate.issuer(), certificate.serialHex(),
                    certificate.notBefore(), certificate.notAfter(), certificate.keyAlgorithm(), certificate.curve(),
                    certificate.signatureAlgorithm()}) {
                check(text == null || (text.length() <= MAX_TEXT && text.chars().noneMatch(Character::isISOControl)), "chain[]");
            }
        }
        return data;
    }

    /** The checked data as it is stored: only the known fields, and the host as endpoint checks store theirs. */
    static JsonNode toStored(JsonNode node) {
        TlsEndpointData data = validateAndConvert(node);
        return JSON.valueToTree(new TlsEndpointData(EndpointHosts.parse(data.host()).orElseThrow(), data.port(),
                data.protocol(), data.tlsVersion(), data.cipherSuite(), data.keyExchangeGroup(),
                data.postQuantumKeyExchange(), data.chainTrust(), data.chain()));
    }

    private static void check(boolean valid, String field) {
        if (!valid) {
            throw invalid(field + " is missing or not valid");
        }
    }

    private static IllegalArgumentException invalid(String why) {
        return new IllegalArgumentException("Invalid TLS endpoint discovery response: " + why);
    }
}
