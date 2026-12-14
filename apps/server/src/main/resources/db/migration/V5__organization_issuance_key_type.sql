-- Copyright Seaionl Inc. and CertPing contributors
-- SPDX-License-Identifier: Apache-2.0

-- The key each new or renewed certificate of the organization gets. RSA-2048 is not offered: NIST IR 8547
-- deprecates it after 2030.
ALTER TABLE public.organizations
    ADD COLUMN issuance_key_type character varying(16) DEFAULT 'ECDSA_P256' NOT NULL,
    ADD CONSTRAINT chk_organizations_issuance_key_type CHECK (issuance_key_type IN ('ECDSA_P256', 'RSA_3072'));
