-- Copyright Seaionl Inc. and CertPing contributors
-- SPDX-License-Identifier: Apache-2.0

-- Crypto policy: rules an organization sets over its certificates and TLS endpoints, and the open
-- violations of each. A violation row exists while the asset breaks the rule; it is deleted when the asset
-- complies again, so the next breach is new and alerts again.
CREATE TABLE public.crypto_policy_rule (
    id bigserial PRIMARY KEY,
    rule_xref character varying(28) NOT NULL,
    organization_id bigint NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    kind character varying(40) NOT NULL,
    params jsonb DEFAULT '{}'::jsonb NOT NULL,
    severity character varying(20) DEFAULT 'WARNING' NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    -- The built-in profile the rule was added from, such as CNSA_2_0; null for a rule added on its own.
    preset character varying(20),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by integer,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT uq_crypto_policy_rule_xref UNIQUE (rule_xref),
    CONSTRAINT chk_crypto_policy_rule_xref CHECK (rule_xref ~ '^cpr_[0-9a-f]{24}$'),
    CONSTRAINT chk_crypto_policy_rule_severity CHECK (severity IN ('CRITICAL', 'WARNING', 'INFO'))
);

CREATE INDEX idx_crypto_policy_rule_org ON public.crypto_policy_rule (organization_id, id);

CREATE TABLE public.crypto_policy_violation (
    id bigserial PRIMARY KEY,
    rule_id bigint NOT NULL REFERENCES public.crypto_policy_rule(id) ON DELETE CASCADE,
    organization_id bigint NOT NULL,
    -- CERTIFICATE (managed, by certificate xref), DISCOVERED (by resource id) or ENDPOINT (by endpoint xref).
    asset_type character varying(20) NOT NULL,
    asset_ref text NOT NULL,
    asset_name text,
    detail character varying(500) NOT NULL,
    first_seen_at timestamp with time zone NOT NULL,
    -- The evaluation that last found it; one that does not is the asset complying again.
    last_seen_at timestamp with time zone NOT NULL,
    CONSTRAINT uq_crypto_policy_violation UNIQUE (rule_id, asset_type, asset_ref),
    CONSTRAINT chk_crypto_policy_violation_asset CHECK (asset_type IN ('CERTIFICATE', 'DISCOVERED', 'IOT', 'ENDPOINT'))
);

CREATE INDEX idx_crypto_policy_violation_org ON public.crypto_policy_violation (organization_id, asset_name, id);
