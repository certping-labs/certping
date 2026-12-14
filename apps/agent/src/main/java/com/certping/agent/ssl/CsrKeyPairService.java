// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.ssl;

import com.certping.agent.exception.PermanentAgentException;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.shredzone.acme4j.util.CSRBuilder;
import org.shredzone.acme4j.util.KeyPairUtils;
import org.springframework.stereotype.Service;

import java.io.StringWriter;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;

/**
 * Generates key pairs and PKCS10 CSRs for certificate issuance, by the ACME, DigiCert and GlobalSign services.
 */
@Slf4j
@Service
public class CsrKeyPairService {

    private static final int MAX_COMMON_NAME_LENGTH = 64;
    private static final Provider BOUNCY_CASTLE = new BouncyCastleProvider();

    /**
     * Generate a key pair based on policy-derived key type and size.
     * Supports RSA and ECDSA.
     */
    public KeyPair generateKeyPair(String keyType, Integer keySize) {
        String normalizedType = keyType != null ? keyType.trim().toUpperCase() : IssuanceKeyType.DEFAULT.algorithm();
        int size = keySize != null ? keySize : defaultSizeFor(normalizedType);

        return switch (normalizedType) {
            case "RSA" -> KeyPairUtils.createKeyPair(size);
            case "ECDSA" -> ecKeyPair(ecCurveForSize(size));
            default -> throw new PermanentAgentException("CSR_KEYTYPE_UNSUPPORTED",
                    "Unsupported key type for CSR generation: " + normalizedType);
        };
    }

    /**
     * Build and sign a CSR for the given domains.
     *
     * @param domains first element is CN; remaining are SANs
     * @param keyPair key pair to sign the CSR
     */
    public CSRBuilder buildCsr(List<String> domains, KeyPair keyPair) {
        try {
            CSRBuilder csrBuilder = new CSRBuilder();
            for (String domain : domains) {
                csrBuilder.addDomain(domain);
            }
            // acme4j puts the names in the SAN only. Commercial CAs check the CSR's CN against the order's
            // commonName; a name over 64 characters cannot be a CN and stays in the SAN alone.
            if (!domains.isEmpty() && domains.get(0).length() <= MAX_COMMON_NAME_LENGTH) {
                csrBuilder.setCommonName(domains.get(0));
            }
            csrBuilder.sign(keyPair);
            return csrBuilder;
        } catch (Exception e) {
            throw new PermanentAgentException("CSR_BUILD_FAILED",
                    "Failed to build CSR: " + e.getMessage(), e);
        }
    }

    public CsrKeyPairResult generateCsrAndKeyPair(String commonName, List<String> sanDomains, IssuanceKeyType keyType) {
        return generateCsrAndKeyPair(commonName, sanDomains, keyType.algorithm(), keyType.keySize());
    }

    /**
     * Generate a key pair and signed CSR using policy-derived key parameters.
     */
    public CsrKeyPairResult generateCsrAndKeyPair(String commonName,
                                                  List<String> sanDomains,
                                                  String keyType,
                                                  Integer keySize) {
        List<String> domains = new ArrayList<>();
        domains.add(commonName);
        if (sanDomains != null && !sanDomains.isEmpty()) {
            domains.addAll(sanDomains);
        }

        KeyPair keyPair = generateKeyPair(keyType, keySize);
        CSRBuilder csrBuilder = buildCsr(domains, keyPair);

        try {
            StringWriter csrWriter = new StringWriter();
            csrBuilder.write(csrWriter);

            StringWriter keyWriter = new StringWriter();
            KeyPairUtils.writeKeyPair(keyPair, keyWriter);

            log.debug("Generated policy-based CSR + KeyPair for CN={}, SANs={}, keyType={}, keySize={}",
                    commonName, sanDomains, keyType, keySize);
            return new CsrKeyPairResult(csrBuilder.getEncoded(), csrWriter.toString(), keyWriter.toString());

        } catch (Exception e) {
            throw new PermanentAgentException("CSR_SERIALIZE_FAILED",
                    "Failed to serialize CSR/key: " + e.getMessage(), e);
        }
    }

    /**
     * acme4j's createECKeyPair needs BouncyCastle registered, which only the SCEP setup does; the JDK's own EC keys
     * lose their curve when written as SEC1 PEM. BouncyCastle passed as an instance has neither problem.
     */
    private static KeyPair ecKeyPair(String curve) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", BOUNCY_CASTLE);
            generator.initialize(new ECGenParameterSpec(curve));
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new PermanentAgentException("CSR_KEYGEN_FAILED", "Failed to generate an EC key on " + curve, e);
        }
    }

    private static int defaultSizeFor(String keyType) {
        return "RSA".equals(keyType) ? IssuanceKeyType.RSA_3072.keySize() : IssuanceKeyType.ECDSA_P256.keySize();
    }

    private String ecCurveForSize(int keySize) {
        return switch (keySize) {
            case 256 -> "secp256r1";
            case 384 -> "secp384r1";
            case 521 -> "secp521r1";
            default -> throw new PermanentAgentException("CSR_EC_KEYSIZE_UNSUPPORTED",
                    "Unsupported ECDSA key size for CSR generation: " + keySize);
        };
    }

    /**
     * Immutable result: DER-encoded CSR bytes, CSR PEM, and private key PEM.
     */
    public record CsrKeyPairResult(byte[] csrDer, String csrPem, String privateKeyPem) {}
}
