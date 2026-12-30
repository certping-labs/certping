-- Copyright Seaionl Inc. and CertPing contributors
-- SPDX-License-Identifier: Apache-2.0

-- Discovery of certificates served on TLS endpoints.

-- The certificate itself, not only its serial number: the endpoint that serves a certificate chose its serial.
ALTER TABLE public.discovered_cert ADD COLUMN fingerprint_sha256 character varying(64);

-- Sources write one serial number in different ways (0A:1D, 0a:1d, A1D). This is the form DiscoveryService.normalizeSerial
-- gives, so the PQC report can find the rows of one certificate by index. Null when there are no hex digits.
ALTER TABLE public.discovered_cert ADD COLUMN normalized_serial character varying(200) GENERATED ALWAYS AS (
    NULLIF(upper(regexp_replace(regexp_replace(serial_number, '[^0-9A-Fa-f]', '', 'g'), '^0+(?=.)', '')), '')) STORED;
CREATE INDEX idx_discovered_cert_org_normalized_serial ON public.discovered_cert USING btree (organization_id, normalized_serial);

-- A TLS_ENDPOINTS credential holds only what to scan, so it has no secret. The other cases are unchanged from V1.
ALTER TABLE public.credential_references DROP CONSTRAINT chk_credential_references_secret_handle_ambient_auth;
ALTER TABLE public.credential_references ADD CONSTRAINT chk_credential_references_secret_handle_ambient_auth CHECK (
    secret_handle IS NOT NULL
    OR provider = 'TLS_ENDPOINTS'
    OR (provider = 'KUBERNETES_SECRETS' AND COALESCE(config ->> 'authMethod', '') = 'SA_INCLUSTER')
    OR (provider IN ('AWS_ACM', 'AWS_ALB', 'AWS_NLB', 'AWS_API_GW_REST', 'AWS_API_GW_HTTP', 'AWS_CLOUDFRONT',
                     'AWS_ORGANIZATION')
        AND COALESCE(config ->> 'authMode', '') IN ('INSTANCE_PROFILE', 'ASSUME_ROLE'))
    OR (provider IN ('AZURE_KV', 'AZURE_APP_GW', 'AZURE_APP_GW_CONTAINERS', 'AZURE_AFD')
        AND COALESCE(config ->> 'authMode', '') = 'WORKLOAD_IDENTITY')
    OR (provider IN ('GCP_CERT_MANAGER', 'GCP_ALB', 'GCP_PROXY_NLB', 'GCP_API_GW', 'GCP_CLOUD_CDN')
        AND COALESCE(config ->> 'authMode', '') = 'WORKLOAD_IDENTITY')
);
