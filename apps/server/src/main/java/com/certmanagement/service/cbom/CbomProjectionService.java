// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.certmanagement.repository.CertificateRepository;
import com.certmanagement.repository.CertificateRepository.CbomCertificateRow;
import com.certmanagement.service.cbom.pqc.AlgorithmCatalog;
import com.certmanagement.service.cbom.pqc.AlgorithmInfo;
import lombok.RequiredArgsConstructor;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.io.OutputStream;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Date;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

@Service
@RequiredArgsConstructor
public class CbomProjectionService {

    private final CertificateRepository certificateRepository;

    /**
     * Streams the organisation's CBOM (CycloneDX 1.6) to {@code out}: one certificate component
     * per row as it is scrolled, then one deduplicated algorithm component per distinct
     * signature algorithm, key size and curve. Memory is bounded by the fetch size plus the
     * distinct algorithms; nothing per certificate is retained.
     */
    @Transactional(readOnly = true)
    public void writeCbom(Long organizationId, OutputStream out) throws IOException {
        Bom envelope = new Bom();
        envelope.setVersion(1);
        Metadata metadata = new Metadata();
        metadata.setTimestamp(Date.from(OffsetDateTime.now(ZoneOffset.UTC).toInstant()));
        envelope.setMetadata(metadata);

        Map<String, Component> algorithms = new LinkedHashMap<>();
        try (Stream<CbomCertificateRow> rows = certificateRepository.streamCbomRowsByOrganizationId(organizationId);
             CycloneDxJsonWriter writer = new CycloneDxJsonWriter(envelope, out)) {
            for (Iterator<CbomCertificateRow> it = rows.iterator(); it.hasNext(); ) {
                CbomCertificateRow row = it.next();
                String algoRef = null;
                if (row.getSignatureAlgorithm() != null) {
                    algoRef = algorithms
                            .computeIfAbsent(algoKey(row), key -> buildAlgorithmComponent(key, row))
                            .getBomRef();
                }
                writer.write(buildCertificateComponent(row, algoRef));
            }
            for (Component algorithm : algorithms.values()) {
                writer.write(algorithm);
            }
            writer.finish();
        }
    }

    /** Deduplication key for an algorithm: algorithm name + key size + curve. */
    private String algoKey(CbomCertificateRow row) {
        String size  = row.getKeySize() != null ? row.getKeySize().toString() : "";
        String curve = row.getPublicKeyCurve() != null ? row.getPublicKeyCurve() : "";
        return row.getSignatureAlgorithm() + "|" + size + "|" + curve;
    }

    /**
     * Builds a CycloneDX 1.6 CERTIFICATE cryptographic asset component.
     * Uses CertificateProperties for structured cert metadata and keeps
     * extended fields (key usage, SKI, AKI) in custom properties.
     */
    private Component buildCertificateComponent(CbomCertificateRow cert, String algoRef) {
        Component component = new Component();
        component.setType(Component.Type.CRYPTOGRAPHIC_ASSET);
        component.setBomRef(cert.getCertificateXref());

        String domain = cert.getDomain() != null ? cert.getDomain() : "unknown-domain";
        component.setName(cert.getCommonName() != null ? cert.getCommonName() : domain);

        component.setPurl("pkg:x509/" + domain + "@" + cert.getCertificateXref());

        if (cert.getFingerprintSha256() != null) {
            component.setHashes(List.of(new Hash(Hash.Algorithm.SHA_256, cert.getFingerprintSha256())));
        }

        // Structured CycloneDX cryptoProperties for certificates
        CryptoProperties cryptoProps = new CryptoProperties();
        cryptoProps.setAssetType(AssetType.CERTIFICATE);

        CertificateProperties certProps = new CertificateProperties();
        certProps.setCertificateFormat("X.509");

        if (cert.getSubjectDn() != null) {
            certProps.setSubjectName(cert.getSubjectDn());
        }
        if (cert.getIssuer() != null) {
            certProps.setIssuerName(cert.getIssuer());
        }
        if (cert.getValidFrom() != null) {
            certProps.setNotValidBefore(cert.getValidFrom().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME));
        }
        if (cert.getValidTo() != null) {
            certProps.setNotValidAfter(cert.getValidTo().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME));
        }
        // Link to sibling algorithm component — omitted when no crypto metadata exists yet
        if (algoRef != null) {
            certProps.setSignatureAlgorithmRef(algoRef);
        }

        cryptoProps.setCertificateProperties(certProps);
        component.setCryptoProperties(cryptoProps);

        // Extended fields that don't have a dedicated spot in CertificateProperties go in custom properties
        List<Property> properties = new ArrayList<>();
        addProp(properties, "certping:certificateXref", cert.getCertificateXref());
        addProp(properties, "certping:caProvider",
                cert.getCaProvider() != null ? cert.getCaProvider().name() : null);
        addProp(properties, "certping:serialNumber", cert.getSerialNumber());
        addProp(properties, "certping:keyUsage", cert.getKeyUsage());
        addProp(properties, "certping:extendedKeyUsage", cert.getExtendedKeyUsage());
        addProp(properties, "certping:subjectKeyIdentifier", cert.getSubjectKeyIdentifier());
        addProp(properties, "certping:authorityKeyIdentifier", cert.getAuthorityKeyIdentifier());
        if (!properties.isEmpty()) {
            component.setProperties(properties);
        }

        return component;
    }

    /**
     * Builds a CycloneDX 1.6 ALGORITHM cryptographic asset component linked to the certificate.
     * Includes nistQuantumSecurityLevel — the key field for PQC readiness assessment.
     */
    private Component buildAlgorithmComponent(String algoKey, CbomCertificateRow cert) {
        Component component = new Component();
        component.setType(Component.Type.CRYPTOGRAPHIC_ASSET);
        // bom-ref is derived from the algo key so all certs sharing this algorithm ref the same component
        component.setBomRef("algo-" + algoKey.replace("|", "-").replaceAll("-+$", ""));
        component.setName(cert.getSignatureAlgorithm());

        CryptoProperties cryptoProps = new CryptoProperties();
        cryptoProps.setAssetType(AssetType.ALGORITHM);

        if (cert.getSignatureAlgorithmOid() != null) {
            cryptoProps.setOid(cert.getSignatureAlgorithmOid());
        }

        AlgorithmInfo publicKey = publicKeyOf(cert);
        AlgorithmProperties algoProps = new AlgorithmProperties();
        algoProps.setPrimitive(primitiveOf(publicKey));
        algoProps.setCryptoFunctions(List.of(CryptoFunction.SIGN, CryptoFunction.VERIFY));

        // A post-quantum key is identified by its parameter set (ML-DSA-65), a classical one by its size.
        if (publicKey.parameterSet() != null) {
            algoProps.setParameterSetIdentifier(publicKey.parameterSet());
        } else if (cert.getKeySize() != null) {
            algoProps.setParameterSetIdentifier(cert.getKeySize().toString());
        }
        String curve = cert.getCurveName() != null ? cert.getCurveName() : cert.getPublicKeyCurve();
        if (curve != null) {
            algoProps.setCurve(curve);
        }

        algoProps.setNistQuantumSecurityLevel(nistQuantumLevelOf(publicKey));

        cryptoProps.setAlgorithmProperties(algoProps);
        component.setCryptoProperties(cryptoProps);

        return component;
    }

    /**
     * The certificate's public key in the shared {@link AlgorithmCatalog}: by OID when the agent sent one,
     * else by the stored parameter set or name, the same lookup the PQC readiness report uses.
     */
    private static AlgorithmInfo publicKeyOf(CbomCertificateRow cert) {
        AlgorithmInfo byOid = AlgorithmCatalog.byOid(cert.getPublicKeyAlgorithmOid());
        if (byOid.known()) return byOid;
        AlgorithmInfo byParameterSet = AlgorithmCatalog.byName(cert.getPublicKeyParameterSet());
        return byParameterSet.known() ? byParameterSet : AlgorithmCatalog.byName(cert.getPublicKeyAlgorithm());
    }

    /** The CycloneDX primitive for a public key family. */
    private static Primitive primitiveOf(AlgorithmInfo publicKey) {
        return switch (publicKey.family().use()) {
            case SIGNATURE -> Primitive.SIGNATURE;
            case KEY_AGREEMENT -> Primitive.KEY_AGREE;
            case KEY_ENCAPSULATION -> Primitive.KEM;
            case UNKNOWN -> Primitive.UNKNOWN;
        };
    }

    /**
     * The NIST post-quantum security category (0 to 5) of the key: 0 for quantum-vulnerable and unknown
     * algorithms, otherwise the category FIPS 203/204/205 give its parameter set (0 when it is not known).
     */
    private static int nistQuantumLevelOf(AlgorithmInfo publicKey) {
        Integer category = publicKey.nistCategory();
        return category == null ? 0 : category;
    }

    private void addProp(List<Property> properties, String name, String value) {
        if (value == null || value.isBlank()) return;
        Property prop = new Property();
        prop.setName(name);
        prop.setValue(value);
        properties.add(prop);
    }
}
