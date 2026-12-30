-- Copyright Seaionl Inc. and CertPing contributors
-- SPDX-License-Identifier: Apache-2.0

-- The size in bits of the issuer's RSA key, which the agent reads from the length of the certificate's
-- signature. Null when the signature is not RSA or RSASSA-PSS, or when no agent has reported the size.
-- Existing rows stay null until the certificate is renewed, reissued or discovered again: the server has
-- no copy of the certificate to read it from. Nullable without a default, so no row is rewritten.
ALTER TABLE public.certificate_crypto_metadata ADD COLUMN signature_key_size integer;
ALTER TABLE public.discovered_cert ADD COLUMN signature_key_size integer;
ALTER TABLE public.iot_device_certificate ADD COLUMN signature_key_size integer;
