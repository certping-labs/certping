// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.deployment.adapter.aws;

import com.certping.agent.deployment.CertificateBundle;
import com.certping.agent.exception.PermanentAgentException;
import com.certping.agent.exception.RetryableAgentException;
import com.certping.agent.exception.TransientAgentException;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.http.SdkHttpResponse;
import software.amazon.awssdk.services.acm.AcmClient;
import software.amazon.awssdk.services.acm.AcmClientBuilder;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import software.amazon.awssdk.services.acm.model.AcmException;
import software.amazon.awssdk.services.acm.model.CertificateDetail;
import software.amazon.awssdk.services.acm.model.DescribeCertificateResponse;
import software.amazon.awssdk.services.acm.model.KeyAlgorithm;
import software.amazon.awssdk.services.acm.model.ImportCertificateRequest;
import software.amazon.awssdk.services.acm.model.ImportCertificateResponse;
import software.amazon.awssdk.services.acm.model.Tag;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;
import java.util.function.Consumer;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AwsAcmImportServiceTest {

    private static final String NEW_ARN = "arn:aws:acm:us-east-1:123456789012:certificate/new";
    private static final String EXISTING_ARN = "arn:aws:acm:us-east-1:123456789012:certificate/existing";

    private static CertificateBundle bundle() {
        return new CertificateBundle("KEY", "LEAF", "CHAIN", "LEAF\nCHAIN");
    }

    private static CertificateBundle bundleNoChain() {
        return new CertificateBundle("KEY", "LEAF", null, "LEAF");
    }


    @Test
    void authErrorCodes_mapToPermanentAuthInvalid() {
        for (String code : new String[] {"InvalidSignatureException", "UnrecognizedClientException",
                "AccessDeniedException", "AuthFailure", "ExpiredTokenException"}) {
            RuntimeException mapped = AwsAcmImportService.mapAcmImportException(acm(code));
            assertThat(mapped)
                    .as("code %s", code)
                    .isInstanceOf(PermanentAgentException.class);
            assertThat(((PermanentAgentException) mapped).getErrorCode()).isEqualTo("DEPLOY_AUTH_INVALID");
        }
    }

    @Test
    void validationErrors_mapToPermanentCertFormatInvalid() {
        RuntimeException mapped = AwsAcmImportService.mapAcmImportException(acm("ValidationException"));
        assertThat(mapped).isInstanceOf(PermanentAgentException.class);
        assertThat(((PermanentAgentException) mapped).getErrorCode()).isEqualTo("DEPLOY_CERT_FORMAT_INVALID");
    }

    @Test
    void throttling_staysTransient() {
        // Over-demotion guard: throttling/5xx are recoverable and must NOT become permanent.
        RuntimeException mapped = AwsAcmImportService.mapAcmImportException(acm("ThrottlingException"));
        assertThat(mapped).isInstanceOf(TransientAgentException.class);
        assertThat(((TransientAgentException) mapped).getErrorCode()).isEqualTo("DEPLOY_ACM_ERROR");
    }

    @Test
    void nonServiceSdkError_staysTransient() {
        RuntimeException mapped = AwsAcmImportService.mapAcmImportException(
                SdkException.builder().message("connection reset").build());
        assertThat(mapped).isInstanceOf(TransientAgentException.class);
        assertThat(((TransientAgentException) mapped).getErrorCode()).isEqualTo("DEPLOY_AWS_SDK_ERROR");
    }

    private static AwsServiceException acm(String errorCode) {
        return AcmException.builder()
                .awsErrorDetails(AwsErrorDetails.builder().errorCode(errorCode).build())
                .message("simulated " + errorCode)
                .build();
    }

    @Test
    void importCertificate_happyPath_firstDeploy_withChainAndTags_returnsArn() {
        AwsAcmImportService svc = new AwsAcmImportService();
        AcmClient client = mock(AcmClient.class);
        when(client.importCertificate(any(ImportCertificateRequest.class)))
                .thenReturn(ImportCertificateResponse.builder().certificateArn(NEW_ARN).build());
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);

        List<Tag> tags = List.of(Tag.builder().key("k").value("v").build());

        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            String arn = svc.importCertificate(bundle(), "us-east-1",
                    mock(AwsCredentialsProvider.class), null, tags);
            assertThat(arn).isEqualTo(NEW_ARN);
        }
    }

    @Test
    void importCertificate_happyPath_rotation_existingArnUsedNoTags_returnsArn() {
        AwsAcmImportService svc = new AwsAcmImportService();
        AcmClient client = mock(AcmClient.class);
        when(client.importCertificate(any(ImportCertificateRequest.class)))
                .thenReturn(ImportCertificateResponse.builder().certificateArn(EXISTING_ARN).build());
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);

        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            String arn = svc.importCertificate(bundleNoChain(), "us-east-1",
                    mock(AwsCredentialsProvider.class), EXISTING_ARN, null);
            assertThat(arn).isEqualTo(EXISTING_ARN);
        }
    }

    @Test
    void importCertificate_blankExistingArn_treatedAsFirstDeploy() {
        AwsAcmImportService svc = new AwsAcmImportService();
        AcmClient client = mock(AcmClient.class);
        when(client.importCertificate(any(ImportCertificateRequest.class)))
                .thenReturn(ImportCertificateResponse.builder().certificateArn(NEW_ARN).build());
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);

        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            String arn = svc.importCertificate(bundle(), "us-east-1",
                    mock(AwsCredentialsProvider.class), "  ", List.of());
            assertThat(arn).isEqualTo(NEW_ARN);
        }
    }

    @Test
    void importCertificate_nullArnReturned_throwsPermanent() {
        AwsAcmImportService svc = new AwsAcmImportService();
        AcmClient client = mock(AcmClient.class);
        when(client.importCertificate(any(ImportCertificateRequest.class)))
                .thenReturn(ImportCertificateResponse.builder().certificateArn(null).build());
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);

        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            assertThatThrownBy(() -> svc.importCertificate(bundle(), "us-east-1",
                    mock(AwsCredentialsProvider.class), null, List.of()))
                    .isInstanceOf(PermanentAgentException.class)
                    .satisfies(e -> assertThat(((PermanentAgentException) e).getErrorCode())
                            .isEqualTo("DEPLOY_RESULT_NULL_ARN"));
        }
    }

    @Test
    void importCertificate_blankArnReturned_throwsPermanent() {
        AwsAcmImportService svc = new AwsAcmImportService();
        AcmClient client = mock(AcmClient.class);
        when(client.importCertificate(any(ImportCertificateRequest.class)))
                .thenReturn(ImportCertificateResponse.builder().certificateArn("  ").build());
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);

        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            assertThatThrownBy(() -> svc.importCertificate(bundle(), "us-east-1",
                    mock(AwsCredentialsProvider.class), null, List.of()))
                    .isInstanceOf(PermanentAgentException.class);
        }
    }

    @Test
    void importCertificate_throttled_throwsRetryable_existingArnTarget() {
        AwsAcmImportService svc = new AwsAcmImportService();
        AcmClient client = mock(AcmClient.class);
        SdkHttpResponse httpResp = SdkHttpResponse.builder()
                .statusCode(429).headers(Map.of("Retry-After", List.of("30"))).build();
        AcmException throttle = (AcmException) AcmException.builder()
                .message("Rate exceeded")
                .statusCode(429)
                .awsErrorDetails(AwsErrorDetails.builder()
                        .errorCode("ThrottlingException")
                        .sdkHttpResponse(httpResp).build())
                .build();
        when(client.importCertificate(any(ImportCertificateRequest.class))).thenThrow(throttle);
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);

        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            assertThatThrownBy(() -> svc.importCertificate(bundle(), "us-east-1",
                    mock(AwsCredentialsProvider.class), EXISTING_ARN, List.of()))
                    .isInstanceOf(RetryableAgentException.class)
                    .satisfies(ex -> assertThat(((RetryableAgentException) ex).getRetryAfter())
                            .isEqualTo(Duration.ofSeconds(30)));
        }
    }

    @Test
    void importCertificate_throttled_throwsRetryable_newImportTarget() {
        AwsAcmImportService svc = new AwsAcmImportService();
        AcmClient client = mock(AcmClient.class);
        SdkHttpResponse httpResp = SdkHttpResponse.builder()
                .statusCode(429).headers(Map.of("Retry-After", List.of("30"))).build();
        AcmException throttle = (AcmException) AcmException.builder()
                .message("Rate exceeded")
                .statusCode(429)
                .awsErrorDetails(AwsErrorDetails.builder()
                        .errorCode("ThrottlingException")
                        .sdkHttpResponse(httpResp).build())
                .build();
        when(client.importCertificate(any(ImportCertificateRequest.class))).thenThrow(throttle);
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);

        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            assertThatThrownBy(() -> svc.importCertificate(bundle(), "us-east-1",
                    mock(AwsCredentialsProvider.class), null, List.of()))
                    .isInstanceOf(RetryableAgentException.class);
        }
    }

    @Test
    void importCertificate_sdkClientException_mappedToTransient() {
        AwsAcmImportService svc = new AwsAcmImportService();
        AcmClient client = mock(AcmClient.class);
        when(client.importCertificate(any(ImportCertificateRequest.class)))
                .thenThrow(SdkClientException.create("connection reset"));
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);

        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            assertThatThrownBy(() -> svc.importCertificate(bundle(), "us-east-1",
                    mock(AwsCredentialsProvider.class), null, List.of()))
                    .isInstanceOf(TransientAgentException.class);
        }
    }

    @Test
    void importCertificate_validationException_mappedToPermanent() {
        AwsAcmImportService svc = new AwsAcmImportService();
        AcmClient client = mock(AcmClient.class);
        when(client.importCertificate(any(ImportCertificateRequest.class)))
                .thenThrow(acm("ValidationException"));
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);

        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            assertThatThrownBy(() -> svc.importCertificate(bundle(), "us-east-1",
                    mock(AwsCredentialsProvider.class), null, List.of()))
                    .isInstanceOf(PermanentAgentException.class);
        }
    }

    @Test
    void mapAcmImportException_invalidArn_mappedToCertFormatInvalid() {
        RuntimeException mapped = AwsAcmImportService.mapAcmImportException(acm("InvalidArnException"));
        assertThat(mapped).isInstanceOf(PermanentAgentException.class);
        assertThat(((PermanentAgentException) mapped).getErrorCode()).isEqualTo("DEPLOY_CERT_FORMAT_INVALID");
    }

    @Test
    void mapAcmImportException_nullAwsErrorDetails_unknownCode() {
        AwsServiceException ase = AcmException.builder().message("boom").build();
        RuntimeException mapped = AwsAcmImportService.mapAcmImportException(ase);
        assertThat(mapped).isInstanceOf(TransientAgentException.class);
        assertThat(((TransientAgentException) mapped).getErrorCode()).isEqualTo("DEPLOY_ACM_ERROR");
    }

    @Test
    void mapAcmImportException_internalServerError_stayTransient() {
        RuntimeException mapped = AwsAcmImportService.mapAcmImportException(acm("InternalServerError"));
        assertThat(mapped).isInstanceOf(TransientAgentException.class);
    }

    private static String leafPem(String algorithm, Object spec, String signature) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(algorithm);
        if (spec instanceof Integer bits) {
            gen.initialize(bits);
        } else {
            gen.initialize((ECGenParameterSpec) spec);
        }
        KeyPair kp = gen.generateKeyPair();
        X500Name name = new X500Name("CN=example.com");
        Date now = new Date();
        byte[] der = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, now,
                new Date(now.getTime() + 86_400_000L), name, kp.getPublic())
                .build(new JcaContentSignerBuilder(signature).build(kp.getPrivate())).getEncoded();
        return "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder().encodeToString(der)
                + "\n-----END CERTIFICATE-----\n";
    }

    @Test
    void acmKeyAlgorithm_namesTheLeafKey() throws Exception {
        assertThat(AwsAcmImportService.acmKeyAlgorithm(leafPem("RSA", 2048, "SHA256withRSA"))).isEqualTo("RSA_2048");
        assertThat(AwsAcmImportService.acmKeyAlgorithm(leafPem("RSA", 3072, "SHA256withRSA"))).isEqualTo("RSA_3072");
        assertThat(AwsAcmImportService.acmKeyAlgorithm(
                leafPem("EC", new ECGenParameterSpec("secp256r1"), "SHA256withECDSA"))).isEqualTo("EC_prime256v1");
        assertThat(AwsAcmImportService.acmKeyAlgorithm(
                leafPem("EC", new ECGenParameterSpec("secp384r1"), "SHA384withECDSA"))).isEqualTo("EC_secp384r1");
        assertThat(AwsAcmImportService.acmKeyAlgorithm("LEAF")).isNull();
    }

    private static String importWithExisting(String leaf, KeyAlgorithm existingKey, AcmClient client) {
        when(client.describeCertificate(any(Consumer.class))).thenReturn(DescribeCertificateResponse.builder()
                .certificate(CertificateDetail.builder().keyAlgorithm(existingKey).build()).build());
        when(client.importCertificate(any(ImportCertificateRequest.class)))
                .thenAnswer(inv -> {
                    ImportCertificateRequest r = inv.getArgument(0);
                    return ImportCertificateResponse.builder()
                            .certificateArn(r.certificateArn() != null ? r.certificateArn() : NEW_ARN).build();
                });
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);
        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            return new AwsAcmImportService().importCertificate(new CertificateBundle("KEY", leaf, null, leaf),
                    "us-east-1", mock(AwsCredentialsProvider.class), EXISTING_ARN,
                    List.of(Tag.builder().key("k").value("v").build()));
        }
    }

    @Test
    void importCertificate_keyTypeChanged_importsNewCertificateWithTags() throws Exception {
        AcmClient client = mock(AcmClient.class);
        String arn = importWithExisting(leafPem("EC", new ECGenParameterSpec("secp256r1"), "SHA256withECDSA"),
                KeyAlgorithm.RSA_2048, client);
        assertThat(arn).isEqualTo(NEW_ARN);
        verify(client).importCertificate(argThat((ImportCertificateRequest r) ->
                r.certificateArn() == null && r.hasTags() && !r.tags().isEmpty()));
    }

    @Test
    void importCertificate_keySizeChanged_importsNewCertificate() throws Exception {
        AcmClient client = mock(AcmClient.class);
        assertThat(importWithExisting(leafPem("RSA", 3072, "SHA256withRSA"), KeyAlgorithm.RSA_2048, client))
                .isEqualTo(NEW_ARN);
    }

    @Test
    void importCertificate_sameKeyType_reimportsIntoExistingArn() throws Exception {
        AcmClient client = mock(AcmClient.class);
        String arn = importWithExisting(leafPem("RSA", 2048, "SHA256withRSA"), KeyAlgorithm.RSA_2048, client);
        assertThat(arn).isEqualTo(EXISTING_ARN);
        verify(client).importCertificate(argThat((ImportCertificateRequest r) ->
                EXISTING_ARN.equals(r.certificateArn()) && !r.hasTags()));
    }

    @Test
    void importCertificate_describeDenied_fallsBackToReimport() throws Exception {
        AcmClient client = mock(AcmClient.class);
        when(client.describeCertificate(any(Consumer.class))).thenThrow(acm("AccessDeniedException"));
        when(client.importCertificate(any(ImportCertificateRequest.class)))
                .thenReturn(ImportCertificateResponse.builder().certificateArn(EXISTING_ARN).build());
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);
        String leaf = leafPem("EC", new ECGenParameterSpec("secp256r1"), "SHA256withECDSA");
        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            assertThat(new AwsAcmImportService().importCertificate(new CertificateBundle("KEY", leaf, null, leaf),
                    "us-east-1", mock(AwsCredentialsProvider.class), EXISTING_ARN, List.of()))
                    .isEqualTo(EXISTING_ARN);
        }
    }

    @Test
    void importCertificate_unreadableLeaf_skipsDescribe() {
        AcmClient client = mock(AcmClient.class);
        when(client.importCertificate(any(ImportCertificateRequest.class)))
                .thenReturn(ImportCertificateResponse.builder().certificateArn(EXISTING_ARN).build());
        AcmClientBuilder builder = mock(AcmClientBuilder.class, RETURNS_SELF);
        when(builder.build()).thenReturn(client);
        try (MockedStatic<AcmClient> staticMock = mockStatic(AcmClient.class)) {
            staticMock.when(AcmClient::builder).thenReturn(builder);
            new AwsAcmImportService().importCertificate(bundle(), "us-east-1",
                    mock(AwsCredentialsProvider.class), EXISTING_ARN, List.of());
        }
        verify(client, never()).describeCertificate(any(Consumer.class));
    }
}
