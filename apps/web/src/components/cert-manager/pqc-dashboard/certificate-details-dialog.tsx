// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";
import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import type {
  PqcActionKind,
  PqcActionPriority,
  PqcReadinessCertificate,
  QuantumStatus,
} from "@/types/cbom-pqc";
import { pqcStatusCopy } from "./pqc-status";

const ACTION_LABELS: Record<PqcActionKind, string> = {
  NONE: "No action",
  REPLACE_NOW: "Replace now",
  MIGRATE_KEY_EXCHANGE: "Key-exchange fix",
  MIGRATE_SIGNATURE: "Certificate signature fix",
  PLAN_PURE_PQC: "Plan pure PQC",
  COLLECT_METADATA: "Identify the algorithm",
};

const PRIORITY_LABELS: Record<PqcActionPriority, string> = {
  CRITICAL: "critical priority",
  HIGH: "high priority",
  MEDIUM: "medium priority",
  LOW: "low priority",
  NONE: "no priority",
};

interface CertificateDetailsDialogProps {
  certificate: PqcReadinessCertificate | null;
  onOpenChange: (open: boolean) => void;
}

export function CertificateDetailsDialog({
  certificate,
  onOpenChange,
}: CertificateDetailsDialogProps) {
  return (
    <Dialog open={Boolean(certificate)} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-3xl">
        <DialogHeader>
          <DialogTitle>
            {certificate?.commonName || "Certificate details"}
          </DialogTitle>
          <DialogDescription>
            Algorithm context, transition status, and remediation guidance.
          </DialogDescription>
        </DialogHeader>
        {certificate ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge
                variant={pqcStatusCopy(certificate.quantumStatus).variant}
                includeDot
              >
                {pqcStatusCopy(certificate.quantumStatus).label}
              </Badge>
              <Badge
                variant={
                  certificate.hndlRisk === "HIGH" ? "destructive" : "secondary"
                }
                includeDot
              >
                {certificate.hndlRisk === "HIGH"
                  ? "High HNDL risk"
                  : `${certificate.hndlRisk.toLowerCase()} HNDL risk`}
              </Badge>
            </div>
            <dl className="grid gap-4 sm:grid-cols-2">
              <Detail
                label={
                  certificate.source === "DISCOVERED"
                    ? "Discovered at"
                    : certificate.source === "IOT"
                      ? "IoT device certificate"
                      : "Certificate reference"
                }
                value={certificate.certificateXref}
                mono
              />
              <Detail
                label="Public key"
                value={formatKey(certificate)}
                status={certificate.keyStatus}
              />
              <Detail
                label="Issuer signature"
                value={certificate.signatureAlgorithm || "Not recorded"}
                status={certificate.signatureStatus}
              />
              <Detail
                label="Compliance reference"
                value={certificate.complianceRef || "Not provided"}
              />
              <Detail
                label="Deprecation year"
                value={
                  certificate.deprecationYear?.toString() || "Not provided"
                }
              />
              <Detail
                label="Disallowed year"
                value={certificate.disallowedYear?.toString() || "Not provided"}
              />
              {certificate.action ? (
                <>
                  <Detail
                    label="Action"
                    value={`${ACTION_LABELS[certificate.action.kind]} · ${PRIORITY_LABELS[certificate.action.priority]}`}
                  />
                  <Detail
                    label="NIST IR 8547 deadline"
                    value={
                      certificate.action.deadline ??
                      (certificate.action.kind === "REPLACE_NOW"
                        ? "Already disallowed"
                        : "None")
                    }
                  />
                  <Detail
                    label="US federal deadline"
                    value={
                      certificate.action.federalDeadline
                        ? `${certificate.action.federalDeadline} (${certificate.action.federalReference ?? "OMB M-26-15"})`
                        : "None"
                    }
                  />
                </>
              ) : null}
            </dl>
            <div className="rounded-md border border-border bg-muted/30 p-4">
              <p className="text-[11px] font-semibold text-muted-foreground">
                Remediation guidance
              </p>
              <p className="mt-2 text-sm leading-6 text-foreground">
                {certificate.remediationAdvice ||
                  "No remediation guidance was provided by the readiness API."}
              </p>
            </div>
          </div>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

function Detail({
  label,
  mono = false,
  status,
  value,
}: {
  label: string;
  mono?: boolean;
  status?: QuantumStatus | null;
  value: string;
}) {
  return (
    <div>
      <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
      <dd
        className={
          mono ? "mt-1 font-mono text-sm break-all" : "mt-1 text-sm font-medium"
        }
      >
        {value}
        {status ? (
          <Badge
            variant={pqcStatusCopy(status).variant}
            includeDot
            className="mt-1 flex w-fit"
          >
            {pqcStatusCopy(status).label}
          </Badge>
        ) : null}
      </dd>
    </div>
  );
}

function formatKey(certificate: PqcReadinessCertificate): string {
  return [
    certificate.keyAlgorithm || "Not recorded",
    certificate.keySize ? `${certificate.keySize}-bit` : "",
    certificate.curve,
  ]
    .filter(Boolean)
    .join(" · ");
}
