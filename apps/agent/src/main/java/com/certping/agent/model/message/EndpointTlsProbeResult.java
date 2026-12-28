// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.model.message;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.Builder;
import lombok.Value;

import java.util.List;

/**
 * What the TLS handshakes with one host showed. Every field after {@code outcome} is null unless the
 * outcome is {@link Outcome#HANDSHAKE_COMPLETED}, except {@code tls12} and {@code legacyTls}, which a
 * refused {@link Outcome#HANDSHAKE_FAILED} also carries; otherwise {@code errorCode} and
 * {@code errorMessage} say why.
 */
@Value
@Builder
public class EndpointTlsProbeResult {
    String endpointXref;
    String host;
    int port;
    /** The SNI name asked for, when the job named one: tells the server this agent used it. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    String serverName;
    String checkedAt;
    Outcome outcome;
    /** {@code TLS 1.3} or {@code TLS 1.2}. */
    String tlsVersion;
    String cipherSuite;
    /** A TLS 1.3 handshake offering only X25519MLKEM768. */
    Acceptance pqKeyExchange;
    /** A TLS 1.3 handshake offering only SecP256r1MLKEM768 and SecP384r1MLKEM1024. */
    Acceptance otherPqGroups;
    /** The one of those two the server chose; set when {@code otherPqGroups} is accepted. */
    String otherPqGroup;
    FollowUp tls12;
    FollowUp legacyTls;
    ChainTrust chainTrust;
    Boolean chainTruncated;
    /** As the server presented them, leaf first, at most 8. */
    List<PresentedCertificate> certificates;
    String errorCode;
    String errorMessage;
    /** Only for {@code certificateOnly}: what each address of the host showed. The fields above are one address's. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    List<AddressResult> addresses;
    /** With {@code addresses}: how many more the host has, over the cap, refused, or IPv6 without a network for it. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    Integer addressesSkipped;

    /** {@code NOT_PROBED}: the job ran out of time before this host's probe finished. */
    public enum Outcome { HANDSHAKE_COMPLETED, NO_ADDRESS, NOT_ALLOWED, UNREACHABLE, HANDSHAKE_FAILED, NOT_PROBED }

    /** Only a server's alert or close is {@code REFUSED}; anything that leaves its answer unknown is {@code NOT_TESTED}. */
    public enum Acceptance { ACCEPTED, REFUSED, NOT_TESTED }

    /** {@code PRIVATE_CA}: the chain reaches only a root the operator added, not one the JDK ships. */
    public enum ChainTrust { TRUSTED, PRIVATE_CA, UNKNOWN_ISSUER, EXPIRED, NAME_MISMATCH, INVALID }

    public enum KeyAlgorithm { RSA, ECDSA, ED25519, ED448, OTHER }

    @Value
    public static class FollowUp {
        Acceptance acceptance;
        /** Set when accepted. */
        String cipherSuite;
    }

    /** The fingerprint and expiry are the leaf's, and null unless the handshake completed. */
    @Value
    public static class AddressResult {
        String address;
        Outcome outcome;
        String errorCode;
        String sha256Fingerprint;
        String notAfter;
    }

    @Value
    @Builder
    public static class PresentedCertificate {
        String subject;
        String issuer;
        String serialHex;
        String notBefore;
        String notAfter;
        KeyAlgorithm keyAlgorithm;
        /** RSA modulus or curve size; null for {@link KeyAlgorithm#OTHER}. */
        Integer keyBits;
        /** {@code P-256}, {@code P-384} or {@code P-521}; null otherwise. */
        String curve;
        String signatureAlgorithm;
        String sha256Fingerprint;
        boolean selfSigned;
    }
}
