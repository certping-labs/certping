// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.notification.service;

import com.certping.notification.enums.NotificationAction;
import com.certping.notification.model.NotificationEvent;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** CERT_DEPLOYMENT_NOT_SERVED as DeploymentVerificationService publishes it. */
class DeploymentNotServedEmailTest {

    private static Map<String, Object> details() {
        return new HashMap<>(Map.of("domain", "shop.example.com", "targetType", "KUBERNETES_SECRETS",
                "userDomainCertId", 7, "deploymentId", "req-1", "certificateXref", "CERT-1",
                "errorMessage", "The endpoint still serves a different certificate.",
                "requestId", "req-1:not-served"));
    }

    @Test
    void theEmailNamesTheDomainAndWhatWasFound() throws IOException {
        NotificationEvent event = event(details());

        assertThat(DeploymentNotServedEmail.subject(event))
                .isEqualTo("CertPing - Check the endpoint of shop.example.com: new certificate not confirmed");
        assertThat(render(event)).contains("shop.example.com", "KUBERNETES_SECRETS",
                "The endpoint still serves a different certificate.",
                "https://certping.example.com/cert-manager/manage/CERT-1").doesNotContain("{{");
    }

    @Test
    void publisherValuesAreEscapedAndMissingOnesLeaveNoPlaceholder() throws IOException {
        Map<String, Object> details = details();
        details.put("domain", "<b>{{errorMessage}}</b>");
        assertThat(render(event(details))).contains("&lt;b&gt;&#123;&#123;errorMessage&#125;&#125;&lt;/b&gt;")
                .doesNotContain("{{");
        assertThat(render(event(new HashMap<>()))).contains("your domain").doesNotContain("{{");
    }

    @Test
    void itIsDeliveredOncePerDeployment() {
        NotificationEvent event = event(details());
        event.setRequestId("req-1:not-served");

        DeliverOncePolicy.apply(event);

        assertThat(event.isDeliverOnce()).isTrue();
        assertThat(event.idempotencyKey()).isEqualTo("req-1:not-served");
    }

    private static NotificationEvent event(Map<String, Object> fields) {
        return NotificationEvent.builder().notificationAction(NotificationAction.CERT_DEPLOYMENT_NOT_SERVED)
                .organizationId(42L).templateFields(fields).build();
    }

    private static String render(NotificationEvent event) throws IOException {
        Map<String, Object> model = new HashMap<>(event.getTemplateFields());
        model.put("frontendBaseUrl", "https://certping.example.com");
        model.put("supportEmail", "support@example.com");
        DeploymentNotServedEmail.prepareModel(event, model);
        try (InputStream template = DeploymentNotServedEmailTest.class
                .getResourceAsStream("/templates/cert-deployment-not-served.html")) {
            String html = new String(template.readAllBytes(), StandardCharsets.UTF_8);
            for (Map.Entry<String, Object> entry : model.entrySet()) {
                html = html.replace("{{" + entry.getKey() + "}}", String.valueOf(entry.getValue()));
            }
            return html;
        }
    }
}
