-- Copyright Seaionl Inc. and CertPing contributors
-- SPDX-License-Identifier: Apache-2.0

-- Endpoint TLS readiness: the hosts the agent probes (MANAGED from current managed certificates, MANUAL
-- added by a member) and the newest checks of each.
CREATE TABLE public.endpoint_tls_target (
    id bigserial PRIMARY KEY,
    endpoint_xref character varying(28) NOT NULL,
    organization_id bigint NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    host character varying(253) NOT NULL,
    port integer DEFAULT 443 NOT NULL,
    source character varying(10) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by integer,
    -- When a probe of this target was last queued; the daily recheck skips targets queued recently.
    queued_at timestamp with time zone,
    -- Pending until a check row arrives (cleared) or this passes (the job's queue TTL).
    pending_until timestamp with time zone,
    -- The request whose result clears pending_until; a late result of an earlier request leaves it.
    pending_request_id character varying(40),
    -- Why the agent could not run the last requested check, such as a message type it does not know;
    -- cleared by the next result.
    agent_error_code character varying(64),
    CONSTRAINT uq_endpoint_tls_target_xref UNIQUE (endpoint_xref),
    CONSTRAINT uq_endpoint_tls_target_org_host_port UNIQUE (organization_id, host, port),
    CONSTRAINT chk_endpoint_tls_target_xref CHECK (endpoint_xref ~ '^ept_[0-9a-f]{24}$'),
    CONSTRAINT chk_endpoint_tls_target_host CHECK (host <> '' AND host = lower(host)),
    CONSTRAINT chk_endpoint_tls_target_port CHECK (port BETWEEN 1 AND 65535),
    CONSTRAINT chk_endpoint_tls_target_source CHECK (source IN ('MANAGED', 'MANUAL'))
);

CREATE TABLE public.endpoint_tls_check (
    id bigserial PRIMARY KEY,
    target_id bigint NOT NULL REFERENCES public.endpoint_tls_target(id) ON DELETE CASCADE,
    organization_id bigint NOT NULL,
    request_id character varying(40) NOT NULL,
    checked_at timestamp with time zone NOT NULL,
    outcome character varying(30) NOT NULL,
    tls_version character varying(20),
    post_quantum_key_exchange boolean,
    score integer,
    grade character varying(2),
    grade_cap character varying(30),
    method character varying(30),
    result_json jsonb NOT NULL,
    checks_json jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_endpoint_tls_check_outcome CHECK (outcome IN
        ('HANDSHAKE_COMPLETED', 'NO_ADDRESS', 'NOT_ALLOWED', 'UNREACHABLE', 'HANDSHAKE_FAILED')),
    CONSTRAINT chk_endpoint_tls_check_score CHECK (score IS NULL OR score BETWEEN 0 AND 100)
);

CREATE INDEX idx_endpoint_tls_check_target_checked ON public.endpoint_tls_check (target_id, checked_at DESC);

-- A redelivered result is stored once.
CREATE UNIQUE INDEX uq_endpoint_tls_check_target_request ON public.endpoint_tls_check (target_id, request_id);

CREATE INDEX idx_endpoint_tls_check_org ON public.endpoint_tls_check (organization_id);
