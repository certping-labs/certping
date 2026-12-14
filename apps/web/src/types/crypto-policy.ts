// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import type { AlertSeverity } from "@/lib/alerts";

export type CryptoPolicyRuleKind =
  | "CERT_MIN_KEY_SIZE"
  | "CERT_FORBIDDEN_QUANTUM_STATUS"
  | "CERT_ALLOWED_KEY_ALGORITHMS"
  | "CERT_ALLOWED_SIGNATURE_ALGORITHMS"
  | "CERT_ALLOWED_SIGNATURE_HASHES"
  | "ENDPOINT_PQ_KEY_EXCHANGE"
  | "ENDPOINT_MIN_TLS_VERSION"
  | "ENDPOINT_MIN_GRADE"
  | "ENDPOINT_ALLOWED_CIPHER_SUITES";

export type CryptoPolicyScope = "CERTIFICATE" | "ENDPOINT";

/** Which fields a kind reads is described on the server's CryptoPolicyRuleKind. */
export interface CryptoPolicyParams {
  family?: "RSA" | "EC";
  minBits?: number;
  minimum?: string;
  values?: string[];
}

export interface CryptoPolicyRule {
  ruleXref: string;
  kind: CryptoPolicyRuleKind;
  scope: CryptoPolicyScope;
  params: CryptoPolicyParams;
  description: string;
  severity: AlertSeverity;
  enabled: boolean;
  preset: string | null;
  violations: number;
}

export interface CryptoPolicyRuleList {
  rules: CryptoPolicyRule[];
}

export interface CreateCryptoPolicyRuleInput {
  kind: CryptoPolicyRuleKind;
  params: CryptoPolicyParams;
  severity?: AlertSeverity;
}

export interface UpdateCryptoPolicyRuleInput {
  enabled?: boolean;
  severity?: AlertSeverity;
}

export type CryptoPolicyAssetType =
  "CERTIFICATE" | "DISCOVERED" | "IOT" | "ENDPOINT";

export interface CryptoPolicyViolation {
  ruleXref: string;
  ruleDescription: string;
  severity: AlertSeverity;
  assetType: CryptoPolicyAssetType;
  assetRef: string;
  assetName: string | null;
  detail: string;
  firstSeenAt: string;
}

export interface CryptoPolicyPresetResult {
  added: number;
  rules: CryptoPolicyRule[];
}

export interface CryptoPolicyEvaluation {
  ran: boolean;
  newViolations: number;
  openViolations: number;
}
