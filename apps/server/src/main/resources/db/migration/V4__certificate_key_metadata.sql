-- Copyright Seaionl Inc. and CertPing contributors
-- SPDX-License-Identifier: Apache-2.0

-- The public key and signature facts the PQC classifier reads by OID. The agent fills them from the
-- certificate's SubjectPublicKeyInfo and signature algorithm. Nullable without defaults, so adding them
-- rewrites no rows: rows stored before this stay null until the certificate is renewed or rediscovered,
-- and the classifier falls back on the names they carry.
ALTER TABLE public.certificate_crypto_metadata
    -- The SubjectPublicKeyInfo algorithm OID, for example 2.16.840.1.101.3.4.3.18 for ML-DSA-65.
    ADD COLUMN public_key_algorithm_oid character varying(100),
    -- The parameter set or curve, for example ML-DSA-65 or P-256; null for RSA.
    ADD COLUMN public_key_parameter_set character varying(100),
    -- The curve name, for example secp256r1; public_key_curve keeps the curve OID older agents send.
    ADD COLUMN curve_name character varying(100),
    -- The digest of the issuer signature, for example SHA-256; null for ML-DSA and EdDSA.
    ADD COLUMN signature_hash character varying(50);

ALTER TABLE public.discovered_cert
    ADD COLUMN public_key_algorithm_oid character varying(100),
    ADD COLUMN public_key_parameter_set character varying(100),
    ADD COLUMN curve_name character varying(100),
    ADD COLUMN signature_hash character varying(50),
    -- The key size in bits for RSA, EC and DSA; key_algorithm keeps the provider's raw value.
    ADD COLUMN key_size integer;
