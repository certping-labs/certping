// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.notification.service;

import com.certping.notification.enums.NotificationAction;
import com.certping.notification.model.NotificationEvent;

import java.util.Map;

/**
 * Subject and model values for CERT_DEPLOYMENT_NOT_SERVED, which the server's DeploymentVerificationService
 * sends once when a deployment succeeded but its endpoint was not seen serving the new certificate. Its
 * template fields are {@code domain}, {@code targetType}, {@code errorMessage} (a sentence for people),
 * {@code userDomainCertId}, {@code deploymentId}, {@code certificateXref} and {@code requestId}.
 */
final class DeploymentNotServedEmail {

    static final String CERTIFICATE_PAGE_URL = "certificatePageUrl";
    static final String DOMAIN_PHRASE = "domainPhrase";

    private static final String SUBJECT_PREFIX = "CertPing - Check the endpoint of ";
    private static final String SUBJECT_SUFFIX = ": new certificate not confirmed";

    private DeploymentNotServedEmail() {
    }

    static boolean handles(NotificationAction action) {
        return action == NotificationAction.CERT_DEPLOYMENT_NOT_SERVED;
    }

    static String subject(NotificationEvent event) {
        String domain = EmailText.field(event, "domain");
        return EmailText.subject(SUBJECT_PREFIX, domain.isEmpty() ? "your domain" : domain, SUBJECT_SUFFIX);
    }

    /** Called once the model holds the flattened template fields and the envelope values. */
    static void prepareModel(NotificationEvent event, Map<String, Object> model) {
        Map<String, Object> fields = event.getTemplateFields() == null ? Map.of() : event.getTemplateFields();
        String certificatePage = EmailText.certificatePage(model.get("frontendBaseUrl"), fields.get("certificateXref"));
        EmailText.escapeTemplateFields(event, model);
        model.put(CERTIFICATE_PAGE_URL, certificatePage);
        String domain = EmailText.trimmed(model.get("domain"));
        model.put(DOMAIN_PHRASE, domain.isEmpty() ? "your domain" : domain);
        for (String field : new String[] {"domain", "certificateXref", "targetType", "errorMessage"}) {
            String value = EmailText.trimmed(model.get(field));
            model.put(field, value.isEmpty() ? "&ndash;" : value);
        }
    }
}
