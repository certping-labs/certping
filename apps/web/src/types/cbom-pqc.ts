// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * NIST IR 8547 (final) transition status. DISALLOWED_NOW: already below NIST's minimum (RSA under 2048 bits,
 * DSA, MD5 or SHA-1 signatures). HYBRID_COMPOSITE: a composite ML-DSA key. PQC_DRAFT: FN-DSA (Falcon),
 * whose FIPS 206 is still a draft.
 */
export type QuantumStatus =
  | "PQC_COMPLIANT"
  | "DEPRECATED_2030"
  | "DISALLOWED_2035"
  | "UNKNOWN"
  | "DISALLOWED_NOW"
  | "HYBRID_COMPOSITE"
  | "PQC_DRAFT";

export type HndlRisk = "HIGH" | "LOW" | "UNKNOWN";

export interface CbomDocument {
  text: string;
}

export interface PqcReadinessSummary {
  totalCertificates: number;
  pqcCompliant: number;
  deprecated2030: number;
  disallowed2035: number;
  unknown: number;
  highHndlRisk: number;
  disallowedNow: number;
  hybridComposite: number;
  pqcDraft: number;
}

export interface PqcReadinessCertificate {
  certificateId: number | null;
  certificateXref: string;
  commonName: string;
  keyAlgorithm: string;
  keySize: number | null;
  curve: string;
  signatureAlgorithm: string;
  quantumStatus: QuantumStatus;
  hndlRisk: HndlRisk;
  deprecationYear: number | null;
  disallowedYear: number | null;
  complianceRef: string;
  remediationAdvice: string;
  /**
   * DISCOVERED: found by a discovery scan, not managed by CertPing; certificateXref is where it was found.
   * IOT: a device certificate CertPing issued; certificateXref is the device certificate's reference.
   */
  source?: "MANAGED" | "DISCOVERED" | "IOT";
  /** What to do about this certificate; absent from servers that predate it. */
  action?: PqcAction | null;
  /** The public key's own status; quantumStatus is the worse of this and signatureStatus. */
  keyStatus?: QuantumStatus | null;
  /** The issuer signature's own status. Both are absent from servers that predate them. */
  signatureStatus?: QuantumStatus | null;
}

/** Certificate signature fix vs key-exchange fix, as the server plans it per certificate. */
export type PqcActionKind =
  | "NONE"
  | "REPLACE_NOW"
  | "MIGRATE_KEY_EXCHANGE"
  | "MIGRATE_SIGNATURE"
  | "PLAN_PURE_PQC"
  | "COLLECT_METADATA";

export type PqcActionPriority = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE";

export interface PqcAction {
  kind: PqcActionKind;
  priority: PqcActionPriority;
  /** ISO date of the NIST IR 8547 deadline; null when the algorithm is already disallowed or has none. */
  deadline: string | null;
  deadlineReference: string | null;
  /** ISO date of the US federal (OMB M-26-15) deadline, when one applies. */
  federalDeadline: string | null;
  federalReference: string | null;
}

export interface PqcAlgorithmGroup {
  publicKeyAlgorithm: string | null;
  keySize: number | null;
  curve: string | null;
  quantumStatus: QuantumStatus;
  deprecationYear: number | null;
  disallowedYear: number | null;
  certificates: number;
}

export interface PqcReadinessReport {
  summary: PqcReadinessSummary;
  algorithms: PqcAlgorithmGroup[];
}

export interface PqcReadinessCertificatesParams {
  quantumStatus?: QuantumStatus;
  page?: number;
  size?: number;
}
