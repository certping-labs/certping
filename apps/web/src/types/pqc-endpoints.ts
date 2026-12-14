// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import type { QuantumStatus } from "@/types/cbom-pqc";

export type EndpointSource = "MANAGED" | "MANUAL";

export type EndpointOutcome =
  | "HANDSHAKE_COMPLETED"
  | "NO_ADDRESS"
  | "NOT_ALLOWED"
  | "UNREACHABLE"
  | "HANDSHAKE_FAILED";

export type EndpointChainTrust =
  | "TRUSTED"
  | "PRIVATE_CA"
  | "UNKNOWN_ISSUER"
  | "EXPIRED"
  | "NAME_MISMATCH"
  | "INVALID";

export type EndpointCheckStatus =
  "PASS" | "WARN" | "FAIL" | "INFO" | "NOT_TESTED";

export interface EndpointLeafCertificate {
  keyAlgorithm: string | null;
  keyBits: number | null;
  curve: string | null;
  trust: EndpointChainTrust | null;
  quantumStatus: QuantumStatus;
  quantumVulnerable: boolean;
  cnsa10Interim: boolean;
  note: string | null;
}

export interface EndpointLastCheck {
  checkedAt: string;
  outcome: EndpointOutcome;
  tlsVersion: string | null;
  tls13Only: boolean | null;
  keyExchange: string | null;
  postQuantumKeyExchange: boolean | null;
  certificate: EndpointLeafCertificate | null;
  score: number | null;
  grade: string | null;
  gradeCap: string | null;
  method: string | null;
  errorCode?: string | null;
  errorMessage?: string | null;
}

export interface PqcEndpoint {
  endpointXref: string;
  host: string;
  port: number;
  source: EndpointSource;
  pending: boolean;
  lastCheck: EndpointLastCheck | null;
  /** Why the agent could not run the last requested check. */
  agentError?: string | null;
}

export interface PqcEndpointSummary {
  total: number;
  checked: number;
  postQuantumKeyExchange: number;
  tls13Only: number;
  averageScore: number | null;
}

export interface PqcEndpointList {
  endpoints: PqcEndpoint[];
  summary: PqcEndpointSummary;
}

export interface EndpointScoreCheck {
  id: string;
  status: EndpointCheckStatus;
  points: number;
  maxPoints: number;
  detail: string | null;
  value: string | null;
}

export interface EndpointChainCertificate {
  subject: string;
  issuer: string;
  serialHex: string | null;
  notBefore: string | null;
  notAfter: string | null;
  keyAlgorithm: string | null;
  keyBits: number | null;
  curve: string | null;
  signatureAlgorithm: string | null;
  sha256Fingerprint: string | null;
  selfSigned: boolean;
  quantumStatus: QuantumStatus;
}

export interface EndpointHistoryEntry {
  checkedAt: string;
  outcome: EndpointOutcome;
  score: number | null;
  grade: string | null;
  tlsVersion: string | null;
  keyExchange: string | null;
  postQuantumKeyExchange: boolean | null;
}

export interface PqcEndpointDetail extends PqcEndpoint {
  checks: EndpointScoreCheck[];
  certificates: EndpointChainCertificate[];
  history: EndpointHistoryEntry[];
}

export interface AddPqcEndpointInput {
  host: string;
  port: number;
}

export interface PqcEndpointCheckResult {
  requestIds: string[];
  queued: number;
}
