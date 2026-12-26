// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import type { BadgeProps } from "@/components/ui/badge";
import type {
  DeploymentVerificationInput,
  DeploymentVerificationStatus,
} from "@/types/cert-manager";

export const MAX_VERIFICATION_ENDPOINTS = 10;
export const MAX_VERIFICATION_RETRY_MINUTES = 1440;

/** The form's text values; turned into an input, and checked, when the form is saved. */
export interface VerificationDraft {
  enabled: boolean;
  endpoints: Array<{ host: string; port: string; serverName: string }>;
  retryMinutes: string;
}

/** Drafts by deployment credential; only the ones the user changed. */
export type VerificationDrafts = Record<string, VerificationDraft>;

export const EMPTY_VERIFICATION_ENDPOINT = {
  host: "",
  port: "443",
  serverName: "",
};

export function toVerificationDraft(
  saved: DeploymentVerificationInput | null | undefined,
): VerificationDraft {
  const endpoints = saved?.endpoints ?? [];
  return {
    enabled: endpoints.length > 0,
    endpoints: endpoints.length
      ? endpoints.map((endpoint) => ({
          host: endpoint.host,
          port: String(endpoint.port ?? 443),
          serverName: endpoint.serverName ?? "",
        }))
      : [EMPTY_VERIFICATION_ENDPOINT],
    retryMinutes: String(saved?.retryMinutes ?? 10),
  };
}

const wholeNumber = (value: string, max: number): number | null => {
  const parsed = /^\d+$/.test(value.trim()) ? Number(value.trim()) : 0;
  return parsed >= 1 && parsed <= max ? parsed : null;
};

/** Throws an error whose message is meant for the user. */
export function toVerificationInput(
  draft: VerificationDraft,
): DeploymentVerificationInput {
  if (!draft.enabled) {
    return { endpoints: [] };
  }
  const endpoints = draft.endpoints
    .filter((endpoint) => endpoint.host.trim() || endpoint.serverName.trim())
    .map((endpoint) => {
      const host = endpoint.host.trim();
      const port = wholeNumber(endpoint.port, 65535);
      if (!host) {
        throw new Error("Enter the host of each endpoint to check.");
      }
      if (!port) {
        throw new Error("The endpoint port must be from 1 to 65535.");
      }
      const serverName = endpoint.serverName.trim();
      return { host, port, ...(serverName ? { serverName } : {}) };
    });
  if (endpoints.length === 0) {
    throw new Error("Enter at least one endpoint to check, or turn it off.");
  }
  const retryMinutes = wholeNumber(
    draft.retryMinutes,
    MAX_VERIFICATION_RETRY_MINUTES,
  );
  if (!retryMinutes) {
    throw new Error(
      `Keep checking for 1 to ${MAX_VERIFICATION_RETRY_MINUTES} minutes.`,
    );
  }
  return { endpoints, retryMinutes };
}

/**
 * Adds the changed checks of the selected targets to their configs. A target
 * without a config gets an entry with only its check.
 */
export function withVerifications<
  T extends {
    credentialXref?: string;
    deploymentCredentialXref?: string;
    verification?: DeploymentVerificationInput;
  },
>(
  configs: T[],
  key: "credentialXref" | "deploymentCredentialXref",
  selected: string[],
  drafts: VerificationDrafts,
): T[] {
  const changed = selected.filter((xref) => drafts[xref]);
  return changed.reduce((all, xref) => {
    const verification = toVerificationInput(drafts[xref]);
    return all.some((config) => config[key] === xref)
      ? all.map((config) =>
          config[key] === xref ? { ...config, verification } : config,
        )
      : [...all, { [key]: xref, verification } as T];
  }, configs);
}

const STATUS_LABELS: Record<DeploymentVerificationStatus, string> = {
  PENDING: "Checking endpoint",
  VERIFIED: "Endpoint verified",
  OTHER_CERTIFICATE: "Other certificate served",
  UNREACHABLE: "Endpoint not reachable",
  NOT_CHECKED: "Could not be checked",
  SUPERSEDED: "Replaced by newer deployment",
};

export function formatVerificationStatus(
  status: DeploymentVerificationStatus,
): string {
  return STATUS_LABELS[status] ?? "Unknown";
}

export function getVerificationBadgeVariant(
  status: DeploymentVerificationStatus,
): BadgeProps["variant"] {
  switch (status) {
    case "VERIFIED":
      return "success";
    case "OTHER_CERTIFICATE":
    case "UNREACHABLE":
      return "destructive";
    case "PENDING":
    case "NOT_CHECKED":
      return "warning";
    default:
      return "secondary";
  }
}

export function isVerificationFailed(
  status: DeploymentVerificationStatus | undefined,
): boolean {
  return (
    status === "OTHER_CERTIFICATE" ||
    status === "UNREACHABLE" ||
    status === "NOT_CHECKED"
  );
}
