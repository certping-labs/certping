// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.model.message;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.Builder;
import lombok.Value;

import java.util.List;

/**
 * Metadata for a single certificate discovered at a deployment target.
 *
 * <p>The agent reports raw provider metadata only. It does not classify certificates
 * as managed or unmanaged — that cross-reference is performed by the server
 * when it processes the {@link CertDiscoveryResponse}.
 */
@Value
@Builder
@JsonIgnoreProperties(ignoreUnknown = true)
public class DiscoveredCertEntry {

    /** Provider-native resource identifier (e.g. ACM certificate ARN). */
    String resourceId;

    /** Primary domain name (CN or first SAN). */
    String domain;

    /** Key algorithm reported by the provider (e.g. RSA-2048, EC_prime256v1). */
    String keyAlgorithm;

    /**
     * SubjectPublicKeyInfo algorithm OID (e.g. 2.16.840.1.101.3.4.3.18 for ML-DSA-65); null when the
     * certificate could not be read. Added in {@link CertDiscoveryResponse#KEY_METADATA_VERSION}, with the
     * four fields below. {@code signatureKeySize} came later without a new version: a server that does not
     * know it ignores it.
     */
    String publicKeyAlgorithmOid;

    /** Parameter set or curve (e.g. ML-DSA-65, P-256); null for RSA. */
    String publicKeyParameterSet;

    /** Curve name (e.g. secp256r1), not its OID. */
    String curveName;

    /** Key size in bits for RSA, EC and DSA. */
    Integer keySize;

    /** Digest of the issuer signature (e.g. SHA-256); null for ML-DSA and EdDSA. */
    String signatureHash;

    /** Bits of the issuer's RSA key, from the length of the signature; null when the signature is not RSA. */
    Integer signatureKeySize;

    /** Signature algorithm (e.g. SHA256WITHRSA). */
    String signatureAlgorithm;

    /** Certificate validity start in ISO-8601 format. */
    String notBefore;

    /** Certificate expiry in ISO-8601 format. */
    String notAfter;

    /** Issuer distinguished name or common name. */
    String issuer;

    /** Serial number in hex colon-delimited format. */
    String serialNumber;

    /**
     * Provider-reported certificate status (e.g. ISSUED, EXPIRED, REVOKED).
     * Value is provider-specific — the server normalises it on ingestion.
     */
    String certStatus;

    /**
     * Provider resources currently using this certificate (e.g. ALB listener ARNs).
     * For providers with complete usage inventory, an empty list means no usage was found.
     * Kubernetes consumers must also require {@code kubernetesData.usageComplete=true}; when it is
     * false, an empty list is unknown rather than evidence that the certificate is unused.
     */
    List<String> inUseBy;

    /**
     * Full subject distinguished name (e.g. "CN=test.example.net,O=CertPing Test").
     * Required by CycloneDX 1.6 CBOM certificateProperties.subjectName.
     */
    String subjectDn;

    /**
     * Subject Alternative Names — all domains this certificate covers.
     * Includes the primary domain and any additional SANs.
     */
    List<String> sanDomains;

    /**
     * Key usage flags as a comma-separated string
     * (e.g. "DIGITAL_SIGNATURE,KEY_ENCIPHERMENT").
     * Used for HNDL risk classification: certs with KEY_AGREEMENT or KEY_ENCIPHERMENT
     * are exposed to harvest-now-decrypt-later attacks.
     */
    String keyUsage;

    /**
     * Extended key usage flags as a comma-separated string
     * (e.g. "TLS_WEB_SERVER_AUTHENTICATION,TLS_WEB_CLIENT_AUTHENTICATION").
     */
    String extendedKeyUsage;

    /**
     * Certificate origin as reported by the provider
     * (e.g. "AMAZON_ISSUED", "IMPORTED", "PRIVATE").
     */
    String certType;

    /**
     * Kubernetes-specific source, usage, and impact evidence. This is populated only by
     * Kubernetes discovery adapters so existing non-Kubernetes discovery consumers can keep
     * using the common certificate fields unchanged.
     */
    KubernetesCertificateData kubernetesData;

    /** The endpoint that served the certificate; only TLS endpoint discovery sets it. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    TlsEndpointData tlsEndpointData;
}
