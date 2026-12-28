// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.discovery;

import com.certmanagement.dto.discovery.DiscoveredCertDetailDto;
import com.certmanagement.entity.DiscoveredCertEntity;
import com.certmanagement.entity.DiscoveryInventoryStatus;
import com.certmanagement.messaging.model.CertDiscoveryResponse;
import com.certmanagement.messaging.model.DiscoveredCertEntry;
import com.certmanagement.messaging.model.ProviderDiscoveryData;
import com.certmanagement.repository.CertificateRepository.SerialXref;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

@Component
public class DiscoveredCertMapper {

    private static final String TARGET_KUBERNETES_SECRETS = "KUBERNETES_SECRETS";
    private static final String TARGET_TLS_ENDPOINTS = "TLS_ENDPOINTS";

    public DiscoveredCertEntity buildOrUpdate(
            DiscoveredCertEntity existing,
            Long organizationId,
            String requestId,
            String targetType,
            DiscoveredCertEntry entry,
            OffsetDateTime discoveredAt,
            Map<String, SerialXref> managedBySerial,
            Integer messageVersion) {
        String normalizedSerial = DiscoveryService.normalizeSerial(entry.getSerialNumber());
        JsonNode tlsEndpoint = TARGET_TLS_ENDPOINTS.equals(targetType)
                ? TlsEndpointDataValidator.toStored(entry.getTlsEndpointData()) : null;
        String served = tlsEndpoint == null ? null
                : tlsEndpoint.get("chain").get(0).get("sha256Fingerprint").asString();
        SerialXref issued = managedBySerial.get(normalizedSerial);
        Boolean isManaged = normalizedSerial.isEmpty() ? null
                : issued != null && sameCertificate(issued.getFingerprintSha256(), served);
        DiscoveredCertEntity entity = existing != null ? existing : new DiscoveredCertEntity();
        entity.setOrganizationId(organizationId);
        entity.setRequestId(requestId);
        entity.setTargetType(targetType);
        entity.setResourceId(entry.getResourceId());
        entity.setDomain(entry.getDomain());
        entity.setSubjectDn(entry.getSubjectDn());
        entity.setSanDomains(toArray(entry.getSanDomains()));
        entity.setKeyAlgorithm(entry.getKeyAlgorithm());
        applyKeyMetadata(entity, entry, messageVersion);
        entity.setSignatureAlgorithm(entry.getSignatureAlgorithm());
        entity.setNotBefore(parseDateTime(entry.getNotBefore()));
        entity.setNotAfter(parseDateTime(entry.getNotAfter()));
        entity.setIssuer(entry.getIssuer());
        entity.setSerialNumber(entry.getSerialNumber());
        entity.setCertStatus(entry.getCertStatus());
        entity.setInUseBy(toArray(entry.getInUseBy()));
        entity.setKeyUsage(entry.getKeyUsage());
        entity.setExtendedKeyUsage(entry.getExtendedKeyUsage());
        entity.setCertType(entry.getCertType());
        entity.setFingerprintSha256(served != null ? served : kubernetesFingerprint(entry.getKubernetesData()));
        entity.setProviderData(TARGET_KUBERNETES_SECRETS.equals(targetType) ? entry.getKubernetesData() : tlsEndpoint);
        entity.setInventoryStatus(DiscoveryInventoryStatus.PRESENT);
        entity.setMissingSince(null);
        entity.setManaged(isManaged);
        entity.setDiscoveredAt(discoveredAt);
        return entity;
    }

    /** The leaf's fingerprint a Kubernetes agent reports (upper-case, with colons) as lower-case hex; else null. */
    private static String kubernetesFingerprint(JsonNode kubernetesData) {
        if (kubernetesData == null) {
            return null;
        }
        String hex = kubernetesData.path("source").path("fingerprintSha256").asString("").replace(":", "");
        return hex.matches("[0-9A-Fa-f]{64}") ? hex.toLowerCase(Locale.ROOT) : null;
    }

    /**
     * Whether a discovered certificate with an issued one's serial number is that certificate. A provider's own
     * store is trusted for its serial number, so {@code served} is null there; an endpoint can serve any serial number, so
     * there the fingerprint must match, and a certificate stored without one is never claimed.
     */
    private static boolean sameCertificate(String issued, String served) {
        return served == null || (issued != null && served.equalsIgnoreCase(issued.replaceAll("[\\s:]", "")));
    }

    /**
     * Sets the key metadata an agent of {@link CertDiscoveryResponse#KEY_METADATA_VERSION} or later sends.
     * When an entry has none (an older agent, or a newer one that could not read the leaf this time, such as a
     * throttled ACM GetCertificate) the stored values are kept while the row still holds the same certificate
     * (same serial), and cleared when it holds another one, so they never describe the wrong certificate.
     * Must run before the serial number is updated.
     */
    private void applyKeyMetadata(DiscoveredCertEntity entity, DiscoveredCertEntry entry, Integer messageVersion) {
        boolean carriesKeyMetadata = messageVersion != null
                && messageVersion >= CertDiscoveryResponse.KEY_METADATA_VERSION
                && entry.getPublicKeyAlgorithmOid() != null;
        if (!carriesKeyMetadata && Objects.equals(
                DiscoveryService.normalizeSerial(entity.getSerialNumber()),
                DiscoveryService.normalizeSerial(entry.getSerialNumber()))) {
            return;
        }
        entity.setPublicKeyAlgorithmOid(truncate(entry.getPublicKeyAlgorithmOid(), 100));
        entity.setPublicKeyParameterSet(truncate(entry.getPublicKeyParameterSet(), 100));
        entity.setCurveName(truncate(entry.getCurveName(), 100));
        entity.setKeySize(entry.getKeySize());
        entity.setSignatureHash(truncate(entry.getSignatureHash(), 50));
        entity.setSignatureKeySize(entry.getSignatureKeySize());
    }

    private static String truncate(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }

    public DiscoveredCertDetailDto toDetailDto(
            DiscoveredCertEntity entity, ProviderDiscoveryData providerData) {
        return DiscoveredCertDetailDto.builder()
                .id(entity.getId())
                .organizationId(entity.getOrganizationId())
                .targetType(entity.getTargetType())
                .resourceId(entity.getResourceId())
                .domain(entity.getDomain())
                .keyAlgorithm(entity.getKeyAlgorithm())
                .signatureAlgorithm(entity.getSignatureAlgorithm())
                .notBefore(entity.getNotBefore())
                .notAfter(entity.getNotAfter())
                .issuer(entity.getIssuer())
                .serialNumber(entity.getSerialNumber())
                .certStatus(entity.getCertStatus())
                .inUseBy(toList(entity.getInUseBy()))
                .subjectDn(entity.getSubjectDn())
                .sanDomains(toList(entity.getSanDomains()))
                .keyUsage(entity.getKeyUsage())
                .extendedKeyUsage(entity.getExtendedKeyUsage())
                .certType(entity.getCertType())
                .inventoryStatus(entity.getInventoryStatus().name())
                .missingSince(entity.getMissingSince())
                .managed(entity.getManaged())
                .discoveredAt(entity.getDiscoveredAt())
                .providerData(providerData)
                .build();
    }

    private OffsetDateTime parseDateTime(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return OffsetDateTime.parse(value);
        } catch (Exception exception) {
            return null;
        }
    }

    private String[] toArray(List<String> values) {
        return values != null ? values.toArray(String[]::new) : new String[0];
    }

    private List<String> toList(String[] values) {
        return values != null ? List.of(values) : List.of();
    }
}
