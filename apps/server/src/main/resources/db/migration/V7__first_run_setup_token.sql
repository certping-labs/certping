-- Copyright Seaionl Inc. and CertPing contributors
-- SPDX-License-Identifier: Apache-2.0

-- The one-time token the first-run setup screen asks for. At most one row, shared by every server
-- replica; it exists only while the installation has no user and is deleted when setup completes.
CREATE TABLE public.first_run_setup_token (
    id smallint DEFAULT 1 PRIMARY KEY,
    token character varying(64) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_first_run_setup_token_single CHECK (id = 1)
);
