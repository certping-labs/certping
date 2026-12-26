-- Copyright Seaionl Inc. and CertPing contributors
-- SPDX-License-Identifier: Apache-2.0

-- The endpoints to check after a deployment to this target, and for how long; null when the check is off.
-- Not part of config: that is sent to agents, and a server of the previous release rewrites it whole.
ALTER TABLE public.cert_deployment_config ADD COLUMN verification jsonb;

-- Whether the endpoints of a successful deployment serve its certificate. One row per checked deployment.
CREATE TABLE public.deployment_verification (
    id bigserial PRIMARY KEY,
    deployment_id bigint NOT NULL REFERENCES public.deployments(id) ON DELETE CASCADE,
    organization_id bigint NOT NULL,
    user_domain_cert_id bigint NOT NULL,
    deployment_credential_xref character varying(100) NOT NULL,
    expected_fingerprint character varying(200),
    -- The endpoints as configured when the deployment succeeded, each with the result of its last check.
    endpoints jsonb NOT NULL,
    status character varying(30) DEFAULT 'PENDING' NOT NULL,
    error_code character varying(64),
    attempts integer DEFAULT 0 NOT NULL,
    -- The probe job whose answer counts; null while none is on its way.
    request_id character varying(40),
    last_attempt_at timestamp with time zone,
    next_attempt_at timestamp with time zone NOT NULL,
    deadline_at timestamp with time zone NOT NULL,
    completed_at timestamp with time zone,
    notified_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT uq_deployment_verification_deployment UNIQUE (deployment_id),
    CONSTRAINT chk_deployment_verification_status CHECK (status IN
        ('PENDING', 'VERIFIED', 'OTHER_CERTIFICATE', 'UNREACHABLE', 'NOT_CHECKED', 'SUPERSEDED'))
);

CREATE INDEX idx_deployment_verification_due ON public.deployment_verification (next_attempt_at)
    WHERE status = 'PENDING';
CREATE INDEX idx_deployment_verification_unnotified ON public.deployment_verification (id)
    WHERE status IN ('OTHER_CERTIFICATE', 'UNREACHABLE', 'NOT_CHECKED') AND notified_at IS NULL;
CREATE UNIQUE INDEX uq_deployment_verification_request ON public.deployment_verification (request_id);
