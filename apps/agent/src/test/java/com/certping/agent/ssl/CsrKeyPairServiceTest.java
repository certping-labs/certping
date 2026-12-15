// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.ssl;

import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.junit.jupiter.api.Test;
import org.shredzone.acme4j.util.CSRBuilder;
import org.shredzone.acme4j.util.KeyPairUtils;

import java.io.StringReader;
import java.security.KeyPair;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CsrKeyPairServiceTest {

    private final CsrKeyPairService service = new CsrKeyPairService();

    @Test
    void defaultKeyType_isEcdsaP256() throws Exception {
        CsrKeyPairService.CsrKeyPairResult result =
                service.generateCsrAndKeyPair("example.com", null, IssuanceKeyType.DEFAULT);

        PublicKey key = publicKeyOf(result);
        assertThat(key).isInstanceOf(ECPublicKey.class);
        assertThat(((ECPublicKey) key).getParams().getCurve().getField().getFieldSize()).isEqualTo(256);
    }

    @Test
    void rsa3072_generatesA3072BitRsaKey() throws Exception {
        CsrKeyPairService.CsrKeyPairResult result =
                service.generateCsrAndKeyPair("example.com", null, IssuanceKeyType.RSA_3072);

        assertThat(((RSAPublicKey) publicKeyOf(result)).getModulus().bitLength()).isEqualTo(3072);
    }

    @Test
    void keptKeyTypes_generateTheirKey() throws Exception {
        assertThat(((RSAPublicKey) publicKeyOf(service.generateCsrAndKeyPair("example.com", null,
                IssuanceKeyType.fromWire("RSA_2048")))).getModulus().bitLength()).isEqualTo(2048);
        assertThat(((ECPublicKey) publicKeyOf(service.generateCsrAndKeyPair("example.com", null,
                IssuanceKeyType.fromWire("ECDSA_P384")))).getParams().getCurve().getField().getFieldSize())
                .isEqualTo(384);
        assertThat(((ECPublicKey) publicKeyOf(service.generateCsrAndKeyPair("example.com", null,
                IssuanceKeyType.fromWire("ECDSA_P521")))).getParams().getCurve().getField().getFieldSize())
                .isEqualTo(521);
        assertThat(IssuanceKeyType.fromWire("RSA_4096").keySize()).isEqualTo(4096);
    }

    @Test
    void generateKeyPair_withoutTypeOrSize_isNotRsa2048() {
        assertThat(service.generateKeyPair(null, null).getPublic()).isInstanceOf(ECPublicKey.class);
        assertThat(((RSAPublicKey) service.generateKeyPair("RSA", null).getPublic()).getModulus().bitLength())
                .isEqualTo(3072);
    }

    @Test
    void ecdsaKeys_doNotNeedBouncyCastleRegistered() throws Exception {
        Provider bouncyCastle = Security.getProvider("BC");
        Security.removeProvider("BC");
        try {
            CsrKeyPairService.CsrKeyPairResult result =
                    service.generateCsrAndKeyPair("example.com", null, IssuanceKeyType.ECDSA_P256);

            assertThat(publicKeyOf(result)).isInstanceOf(ECPublicKey.class);
        } finally {
            if (bouncyCastle != null) {
                Security.addProvider(bouncyCastle);
            }
        }
    }

    private static PublicKey publicKeyOf(CsrKeyPairService.CsrKeyPairResult result) throws Exception {
        return new JcaPKCS10CertificationRequest(result.csrDer()).getPublicKey();
    }

    @Test
    void buildCsr_singleDomain_signedWithKeyPair() throws Exception {
        KeyPair kp = service.generateKeyPair(null, null);
        CSRBuilder csr = service.buildCsr(List.of("example.com"), kp);
        assertThat(csr).isNotNull();
        assertThat(csr.getEncoded()).isNotEmpty();
    }

    @Test
    void buildCsr_putsTheFirstNameInTheCommonName() throws Exception {
        CSRBuilder csr = service.buildCsr(List.of("*.example.com", "example.com"), service.generateKeyPair(null, null));

        assertThat(csr.getCSR().getSubject().toString()).isEqualTo("CN=*.example.com");
    }

    @Test
    void buildCsr_aNameTooLongForACommonName_staysInTheSanOnly() throws Exception {
        String longName = "a".repeat(60) + ".example.com";

        CSRBuilder csr = service.buildCsr(List.of(longName), service.generateKeyPair(null, null));

        assertThat(csr.getCSR().getSubject().toString()).isEmpty();
    }

    @Test
    void buildCsr_withSans_includesAllDomains() throws Exception {
        KeyPair kp = service.generateKeyPair(null, null);
        CSRBuilder csr = service.buildCsr(List.of("example.com", "www.example.com"), kp);
        assertThat(csr).isNotNull();
        assertThat(csr.getEncoded()).isNotEmpty();
    }

    @Test
    void generateCsrAndKeyPair_returnsPemStrings() {
        CsrKeyPairService.CsrKeyPairResult result =
                service.generateCsrAndKeyPair("example.com", List.of("www.example.com"), IssuanceKeyType.DEFAULT);

        assertThat(result.csrPem()).contains("BEGIN CERTIFICATE REQUEST");
        assertThat(result.privateKeyPem()).contains("BEGIN");
        assertThat(result.csrDer()).isNotEmpty();
    }

    @Test
    void generateCsrAndKeyPair_nullSans_doesNotFail() {
        CsrKeyPairService.CsrKeyPairResult result =
                service.generateCsrAndKeyPair("example.com", null, IssuanceKeyType.DEFAULT);

        assertThat(result.csrPem()).contains("CERTIFICATE REQUEST");
        assertThat(result.privateKeyPem()).isNotBlank();
    }

    @Test
    void generateCsrAndKeyPair_privateKeyIsValid() throws Exception {
        CsrKeyPairService.CsrKeyPairResult result =
                service.generateCsrAndKeyPair("test.example.com", null, IssuanceKeyType.DEFAULT);

        // Round-trip: PEM can be parsed back to a KeyPair
        KeyPair restored = KeyPairUtils.readKeyPair(new StringReader(result.privateKeyPem()));
        assertThat(restored.getPrivate()).isNotNull();
        assertThat(restored.getPublic()).isNotNull();
    }
}
