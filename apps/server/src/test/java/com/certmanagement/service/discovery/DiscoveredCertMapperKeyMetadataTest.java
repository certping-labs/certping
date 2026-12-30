// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.discovery;

import com.certmanagement.entity.DiscoveredCertEntity;
import com.certmanagement.messaging.model.CertDiscoveryResponse;
import com.certmanagement.messaging.model.DiscoveredCertEntry;
import org.junit.jupiter.api.Test;

import java.time.OffsetDateTime;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class DiscoveredCertMapperKeyMetadataTest {

    private static final OffsetDateTime NOW = OffsetDateTime.parse("2026-12-14T10:00:00Z");
    private static final String ML_DSA_65 = "2.16.840.1.101.3.4.3.18";

    private final DiscoveredCertMapper mapper = new DiscoveredCertMapper();

    @Test
    void aVersion2EntryStoresTheKeyMetadata() {
        DiscoveredCertEntity entity = map(null, entry("01", ML_DSA_65), CertDiscoveryResponse.KEY_METADATA_VERSION);

        assertThat(entity.getPublicKeyAlgorithmOid()).isEqualTo(ML_DSA_65);
        assertThat(entity.getPublicKeyParameterSet()).isEqualTo("ML-DSA-65");
        assertThat(entity.getCurveName()).isNull();
        assertThat(entity.getKeySize()).isNull();
        assertThat(entity.getSignatureHash()).isNull();
        assertThat(entity.getKeyAlgorithm()).isEqualTo("ML-DSA");
    }

    @Test
    void anOlderAgentKeepsTheStoredMetadataOfTheSameCertificate() {
        DiscoveredCertEntity stored = map(null, entry("01", ML_DSA_65), CertDiscoveryResponse.KEY_METADATA_VERSION);

        DiscoveredCertEntity rediscovered = map(stored, entry("01", null), null);

        assertThat(rediscovered.getPublicKeyAlgorithmOid()).isEqualTo(ML_DSA_65);
        assertThat(rediscovered.getPublicKeyParameterSet()).isEqualTo("ML-DSA-65");
    }

    @Test
    void anOlderAgentReportingAnotherCertificateClearsTheStoredMetadata() {
        DiscoveredCertEntity stored = map(null, entry("01", ML_DSA_65), CertDiscoveryResponse.KEY_METADATA_VERSION);

        DiscoveredCertEntity replaced = map(stored, entry("02", null), 1);

        assertThat(replaced.getPublicKeyAlgorithmOid()).isNull();
        assertThat(replaced.getPublicKeyParameterSet()).isNull();
        assertThat(replaced.getSerialNumber()).isEqualTo("02");
    }

    @Test
    void aVersion2EntryThatCouldNotReadTheLeafKeepsTheStoredMetadataOfTheSameCertificate() {
        DiscoveredCertEntity stored = map(null, entry("01", ML_DSA_65), CertDiscoveryResponse.KEY_METADATA_VERSION);

        DiscoveredCertEntity unread = map(stored, entry("01", null), CertDiscoveryResponse.KEY_METADATA_VERSION);

        assertThat(unread.getPublicKeyAlgorithmOid()).isEqualTo(ML_DSA_65);
        assertThat(unread.getPublicKeyParameterSet()).isEqualTo("ML-DSA-65");
    }

    @Test
    void aVersion2EntryWithoutMetadataForAnotherCertificateClearsIt() {
        DiscoveredCertEntity stored = map(null, entry("01", ML_DSA_65), CertDiscoveryResponse.KEY_METADATA_VERSION);

        DiscoveredCertEntity replaced = map(stored, entry("02", null), CertDiscoveryResponse.KEY_METADATA_VERSION);

        assertThat(replaced.getPublicKeyAlgorithmOid()).isNull();
        assertThat(replaced.getPublicKeyParameterSet()).isNull();
    }

    @Test
    void theIssuersKeySizeIsStoredAndNeverOutlivesItsCertificate() {
        DiscoveredCertEntry sized = entry("01", "1.2.840.10045.2.1");
        sized.setSignatureKeySize(2048);
        DiscoveredCertEntity stored = map(null, sized, CertDiscoveryResponse.KEY_METADATA_VERSION);
        assertThat(stored.getSignatureKeySize()).isEqualTo(2048);

        assertThat(map(stored, entry("01", null), 1).getSignatureKeySize())
                .as("the same certificate, read by an agent that sends no key metadata").isEqualTo(2048);
        assertThat(map(stored, entry("02", "1.2.840.10045.2.1"), CertDiscoveryResponse.KEY_METADATA_VERSION)
                .getSignatureKeySize()).as("another certificate, from an agent that predates the size").isNull();
    }

    @Test
    void overlongValuesAreCutToTheColumnSize() {
        DiscoveredCertEntry entry = entry("01", "1." + "2".repeat(200));
        entry.setSignatureHash("H".repeat(80));

        DiscoveredCertEntity entity = map(null, entry, CertDiscoveryResponse.KEY_METADATA_VERSION);

        assertThat(entity.getPublicKeyAlgorithmOid()).hasSize(100);
        assertThat(entity.getSignatureHash()).hasSize(50);
    }

    private DiscoveredCertEntity map(DiscoveredCertEntity existing, DiscoveredCertEntry entry, Integer version) {
        return mapper.buildOrUpdate(existing, 1L, "req-1", "KUBERNETES_SECRETS", entry, NOW, Map.of(), version);
    }

    private static DiscoveredCertEntry entry(String serial, String oid) {
        DiscoveredCertEntry entry = new DiscoveredCertEntry();
        entry.setResourceId("k8s/lab/lab/tls");
        entry.setKeyAlgorithm("ML-DSA");
        entry.setSerialNumber(serial);
        entry.setPublicKeyAlgorithmOid(oid);
        entry.setPublicKeyParameterSet(oid == null ? null : "ML-DSA-65");
        return entry;
    }
}
