-- Copyright Seaionl Inc. and CertPing contributors
-- SPDX-License-Identifier: Apache-2.0

-- The key the organization's certificates get (one deployed to an ACM-backed target keeps its key). RSA-2048 is
-- not offered: P-256 and RSA-3072 give a larger security margin (128 bits against 112), and both are in the CA/B Baseline Requirements 6.1.5.
ALTER TABLE public.organizations
    ADD COLUMN issuance_key_type character varying(16) DEFAULT 'ECDSA_P256' NOT NULL,
    ADD CONSTRAINT chk_organizations_issuance_key_type CHECK (issuance_key_type IN ('ECDSA_P256', 'RSA_3072'));
