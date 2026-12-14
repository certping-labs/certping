// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import { apiClient, apiRoutes } from "@/lib/api";
import { blobText } from "@/lib/backend/audit-trail";
import { rethrowWithDecodedBlobError } from "@/lib/backend/common";
import type {
  CbomDocument,
  PqcAlgorithmGroup,
  PqcReadinessCertificate,
  PqcReadinessCertificatesParams,
  PqcReadinessReport,
} from "@/types/cbom-pqc";
import type { SpringPage } from "@/types/pagination";
import { ALGORITHM_LABELS } from "@/lib/cert-manager/pqc-algorithm-labels";

interface PqcReadinessApiSummary {
  total: number;
  pqcCompliant: number;
  deprecated2030: number;
  disallowed2035: number;
  unknown: number;
  highHndlRisk: number;
  /** Absent from servers that predate these statuses. */
  disallowedNow?: number;
  hybridComposite?: number;
  pqcDraft?: number;
}

interface PqcReadinessApiCertificate {
  certificateXref: string;
  commonName: string;
  signatureAlgorithm: string | null;
  publicKeyAlgorithm: string | null;
  keySize: number | null;
  curve: string | null;
  quantumStatus: PqcReadinessCertificate["quantumStatus"];
  hndlRisk: PqcReadinessCertificate["hndlRisk"];
  deprecationYear: number | null;
  disallowedYear: number | null;
  complianceRef: string | null;
  remediationAdvice: string;
  source?: PqcReadinessCertificate["source"];
  action?: PqcReadinessCertificate["action"];
}

interface PqcReadinessApiResponse {
  summary: PqcReadinessApiSummary;
  algorithms: PqcAlgorithmGroup[];
}

export async function getCbomDocument(): Promise<CbomDocument> {
  const response = await apiClient.get<string>(apiRoutes.query.certs.cbom);
  const parsed = parseJsonOrReturnRaw(response.data);

  return {
    text:
      typeof parsed === "string"
        ? parsed
        : JSON.stringify(parsed, null, 2) || "{}",
  };
}

const CSV_ROWS_HEADER = "x-pqc-export-rows";
const CSV_ENDED_EARLY =
  "The CSV export ended before every certificate was written. Try again.";

export interface PqcReadinessCsv {
  blob: Blob;
  fileName: string;
}

/**
 * The readiness list as CSV (`format=csv`): every certificate with its action,
 * deadlines and priority. Refuses a file with fewer rows than the server
 * announced in `X-Pqc-Export-Rows` (when the header is readable).
 */
export async function getPqcReadinessCsv(): Promise<PqcReadinessCsv> {
  let response: { data: Blob; headers?: unknown };
  try {
    response = await apiClient.get<Blob>(apiRoutes.query.certs.pqcReadiness, {
      params: { format: "csv" },
      responseType: "blob",
    });
  } catch (error) {
    return rethrowWithDecodedBlobError(error);
  }
  const raw = (response.headers as Record<string, unknown> | undefined)?.[
    CSV_ROWS_HEADER
  ];
  const expected =
    raw === undefined || raw === null || String(raw).trim() === ""
      ? Number.NaN
      : Number(raw);
  if (Number.isFinite(expected)) {
    const text = await blobText(response.data);
    if (!text.endsWith("\n") || countCsvRows(text) !== expected) {
      throw new Error(CSV_ENDED_EARLY);
    }
  }
  return {
    blob: response.data,
    fileName: `certping-pqc-readiness-${new Date(Date.now()).toISOString().slice(0, 10)}.csv`,
  };
}

/** Data rows of an RFC 4180 document: line breaks outside quotes, minus the header. */
export function countCsvRows(text: string): number {
  let quoted = false;
  let lines = 0;
  for (const char of text) {
    if (char === '"') quoted = !quoted;
    else if (char === "\n" && !quoted) lines += 1;
  }
  return Math.max(0, lines - 1);
}

export async function getPqcReadinessReport(): Promise<PqcReadinessReport> {
  const response = await apiClient.get<PqcReadinessApiResponse>(
    apiRoutes.query.certs.pqcReadiness,
  );

  return {
    summary: {
      totalCertificates: response.data.summary.total,
      pqcCompliant: response.data.summary.pqcCompliant,
      deprecated2030: response.data.summary.deprecated2030,
      disallowed2035: response.data.summary.disallowed2035,
      unknown: response.data.summary.unknown,
      highHndlRisk: response.data.summary.highHndlRisk,
      disallowedNow: response.data.summary.disallowedNow ?? 0,
      hybridComposite: response.data.summary.hybridComposite ?? 0,
      pqcDraft: response.data.summary.pqcDraft ?? 0,
    },
    algorithms: response.data.algorithms,
  };
}

export async function getPqcReadinessCertificates(
  params: PqcReadinessCertificatesParams = {},
): Promise<SpringPage<PqcReadinessCertificate>> {
  const response = await apiClient.get<SpringPage<PqcReadinessApiCertificate>>(
    apiRoutes.query.certs.pqcReadinessCertificates,
    { params },
  );

  return {
    ...response.data,
    content: response.data.content.map(toPqcReadinessCertificate),
  };
}

function toPqcReadinessCertificate(
  certificate: PqcReadinessApiCertificate,
): PqcReadinessCertificate {
  const signatureAlgorithm = certificate.signatureAlgorithm ?? "";

  return {
    certificateId: null,
    certificateXref: certificate.certificateXref,
    commonName: certificate.commonName,
    keyAlgorithm:
      labelAlgorithm(certificate.publicKeyAlgorithm) ??
      inferKeyAlgorithm(signatureAlgorithm),
    keySize: certificate.keySize,
    curve: certificate.curve ?? "",
    signatureAlgorithm,
    quantumStatus: certificate.quantumStatus,
    hndlRisk: certificate.hndlRisk,
    deprecationYear: certificate.deprecationYear,
    disallowedYear: certificate.disallowedYear,
    complianceRef: certificate.complianceRef ?? "",
    remediationAdvice: certificate.remediationAdvice,
    source: certificate.source,
    action: certificate.action ?? null,
  };
}

function parseJsonOrReturnRaw(value: string): unknown {
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

function labelAlgorithm(publicKeyAlgorithm: string | null): string | null {
  if (!publicKeyAlgorithm) return null;
  return (
    ALGORITHM_LABELS[publicKeyAlgorithm.toUpperCase()] ?? publicKeyAlgorithm
  );
}

function inferKeyAlgorithm(signatureAlgorithm: string): string {
  const normalized = signatureAlgorithm.toUpperCase();

  if (normalized.includes("RSA")) {
    return "RSA";
  }

  if (normalized.includes("ECDSA")) {
    return "ECDSA";
  }

  if (normalized.includes("ED25519")) {
    return "Ed25519";
  }

  if (normalized.includes("ED448")) {
    return "Ed448";
  }

  if (normalized.includes("DSA")) {
    return "DSA";
  }

  return "";
}
