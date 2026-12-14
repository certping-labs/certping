// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import type { QuantumStatus } from "@/types/cbom-pqc";

export const PQC_STATUS_COPY: Record<
  QuantumStatus,
  {
    label: string;
    variant: "destructive" | "secondary" | "success" | "warning";
  }
> = {
  DEPRECATED_2030: { label: "Deprecated 2030", variant: "warning" },
  DISALLOWED_2035: { label: "Disallowed 2035", variant: "destructive" },
  PQC_COMPLIANT: { label: "PQC compliant", variant: "success" },
  UNKNOWN: { label: "Unknown", variant: "secondary" },
  DISALLOWED_NOW: { label: "Disallowed now", variant: "destructive" },
  HYBRID_COMPOSITE: { label: "Hybrid composite", variant: "success" },
  PQC_DRAFT: { label: "PQC draft standard", variant: "warning" },
};

export const PQC_STATUS_COLOR: Record<QuantumStatus, string> = {
  DEPRECATED_2030: "bg-warning",
  DISALLOWED_2035: "bg-danger",
  PQC_COMPLIANT: "bg-success",
  UNKNOWN: "bg-muted-foreground",
  DISALLOWED_NOW: "bg-danger",
  HYBRID_COMPOSITE: "bg-success",
  PQC_DRAFT: "bg-warning",
};

/** The copy for a status; a status this bundle does not know yet (a newer server) shows as Unknown. */
export function pqcStatusCopy(status: QuantumStatus | string) {
  return PQC_STATUS_COPY[status as QuantumStatus] ?? PQC_STATUS_COPY.UNKNOWN;
}
