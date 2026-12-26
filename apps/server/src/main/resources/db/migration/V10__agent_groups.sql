-- Copyright Seaionl Inc. and CertPing contributors
-- SPDX-License-Identifier: Apache-2.0

-- Agent groups: a credential in a group is only for the agents of that group.

CREATE TABLE public.agent_groups (
    id bigserial PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    name character varying(100) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE UNIQUE INDEX uq_agent_groups_organization_name ON public.agent_groups (organization_id, lower(name));

CREATE TABLE public.agent_group_members (
    agent_group_id bigint NOT NULL REFERENCES public.agent_groups(id) ON DELETE CASCADE,
    agent_token_id bigint NOT NULL REFERENCES public.agent_tokens(id) ON DELETE CASCADE,
    PRIMARY KEY (agent_group_id, agent_token_id)
);
CREATE INDEX ix_agent_group_members_token ON public.agent_group_members (agent_token_id);

-- Null: any agent of the organization. Not mapped by CredentialReferenceEntity, so saving one never changes it.
ALTER TABLE public.credential_references ADD COLUMN agent_group_id bigint
    REFERENCES public.agent_groups(id) ON DELETE SET NULL;
CREATE INDEX ix_credential_references_agent_group ON public.credential_references (organization_id, agent_group_id)
    WHERE agent_group_id IS NOT NULL;

-- What a job for an agent is (its type, request id and the ids a result repeats) and the credentials it is for.
-- Null on other messages, and on a job a server of the previous release queued until the sweep fills it in.
ALTER TABLE public.message_queue ADD COLUMN job jsonb;
ALTER TABLE public.message_queue ADD COLUMN credential_ids bigint[];
-- The agent token that holds the lock.
ALTER TABLE public.message_queue ADD COLUMN claimed_by_agent_token_id bigint;

-- Which job each agent was given: a result is accepted only from an agent that has a row here for it.
CREATE TABLE public.agent_job_claims (
    id bigserial PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    agent_token_id bigint NOT NULL REFERENCES public.agent_tokens(id) ON DELETE CASCADE,
    request_id text,
    job jsonb NOT NULL,
    claimed_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE INDEX ix_agent_job_claims_request ON public.agent_job_claims (agent_token_id, request_id);
CREATE INDEX ix_agent_job_claims_claimed_at ON public.agent_job_claims (claimed_at);

-- A server of the previous release does not know groups and does not record who holds a lock. While one still
-- runs during an upgrade (or after a rollback) it is given no job of an organization that has groups: the
-- update that would take the job changes no row.
CREATE FUNCTION public.message_queue_agent_claim() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.status <> 'LEASED' THEN
        NEW.claimed_by_agent_token_id := NULL;
    ELSIF OLD.status = 'READY' AND NEW.claimed_by_agent_token_id IS NULL AND EXISTS (
            SELECT 1 FROM public.agent_groups g WHERE NEW.channel = g.organization_id || '-agent-inbound') THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_message_queue_agent_claim BEFORE UPDATE OF status ON public.message_queue
    FOR EACH ROW EXECUTE FUNCTION public.message_queue_agent_claim();
