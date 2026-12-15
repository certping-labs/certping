// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";
import { CircleNotchIcon } from "@phosphor-icons/react";

import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { usePqcEndpoint } from "@/hooks/use-pqc-endpoints";
import { getApiErrorMessage } from "@/lib/backend/common";
import { formatDateTimeCompact } from "@/lib/utils";
import type {
  EndpointChainCertificate,
  EndpointHistoryEntry,
  EndpointScoreCheck,
  PqcEndpointDetail,
} from "@/types/pqc-endpoints";
import {
  CHECK_STATUS_COPY,
  UNNAMED_HYBRID,
  OUTCOME_LABEL,
  checkName,
  cnsaNote,
  gradeCapText,
  keyLabel,
  tlsLabel,
} from "./endpoint-format";
import { KeyExchangeValue } from "./endpoint-key-exchange";
import { pqcStatusCopy } from "./pqc-status";

interface EndpointDetailsDialogProps {
  endpointXref: string | null;
  title: string | null;
  onOpenChange: (open: boolean) => void;
}

export function EndpointDetailsDialog({
  endpointXref,
  title,
  onOpenChange,
}: EndpointDetailsDialogProps) {
  const detailQuery = usePqcEndpoint(endpointXref);

  return (
    <Dialog open={Boolean(endpointXref)} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] max-w-3xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{title ?? "Endpoint details"}</DialogTitle>
          <DialogDescription>
            The checks behind the grade, the certificate chain and recent
            results.
          </DialogDescription>
        </DialogHeader>
        {detailQuery.isPending ? (
          <div
            role="status"
            className="space-y-3"
            aria-label="Loading endpoint details"
          >
            <Skeleton className="h-6 w-40" />
            <Skeleton className="h-40 w-full" />
          </div>
        ) : detailQuery.isError ? (
          <p role="alert" className="text-sm text-danger-foreground">
            {getApiErrorMessage(
              detailQuery.error,
              "Could not load this endpoint.",
            )}
          </p>
        ) : (
          <EndpointDetailBody endpoint={detailQuery.data} />
        )}
      </DialogContent>
    </Dialog>
  );
}

function EndpointDetailBody({ endpoint }: { endpoint: PqcEndpointDetail }) {
  const check = endpoint.lastCheck;
  if (!check) {
    return (
      <p className="text-sm text-muted-foreground">
        {endpoint.pending
          ? "The first check is running."
          : "This host has not been checked yet."}
      </p>
    );
  }

  const completed = check.outcome === "HANDSHAKE_COMPLETED";
  const capText = gradeCapText(check.grade, check.gradeCap);
  const note = cnsaNote(check.certificate);

  return (
    <div className="space-y-5">
      {endpoint.pending ? (
        <p
          role="status"
          className="inline-flex items-center gap-1 text-sm text-muted-foreground"
        >
          <CircleNotchIcon aria-hidden="true" className="size-4 animate-spin" />
          A new check is running. These are the last results.
        </p>
      ) : null}
      {check.grade ? (
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <p className="text-3xl font-semibold">
            <span className="sr-only">Grade </span>
            {check.grade}
          </p>
          {check.score != null ? (
            <p className="text-sm text-muted-foreground tabular-nums">
              {check.score}/100
            </p>
          ) : null}
          {capText ? (
            <p className="w-full text-sm text-muted-foreground">{capText}</p>
          ) : null}
        </div>
      ) : null}

      {!completed ? (
        <p
          role="status"
          className="rounded-md border border-danger-border bg-danger-soft p-3 text-sm"
        >
          {OUTCOME_LABEL[check.outcome]}. The last check could not complete a
          TLS handshake.
          {check.errorMessage ? (
            <span className="mt-1 block text-muted-foreground">
              {check.errorMessage}
            </span>
          ) : null}
        </p>
      ) : null}

      <dl className="grid gap-4 sm:grid-cols-2">
        <Detail
          label="Last checked"
          value={formatDateTimeCompact(check.checkedAt)}
        />
        <Detail label="TLS" value={tlsLabel(check) ?? "-"} />
        <div>
          <dt className="text-xs font-medium text-muted-foreground">
            Key exchange
          </dt>
          <dd className="mt-1 text-sm">
            <KeyExchangeValue check={check} />
          </dd>
        </div>
        <div>
          <dt className="text-xs font-medium text-muted-foreground">
            Certificate
          </dt>
          <dd className="mt-1 space-y-1 text-sm font-medium">
            {check.certificate ? (
              <>
                <span className="mr-2">{keyLabel(check.certificate)}</span>
                <Badge
                  variant={
                    pqcStatusCopy(check.certificate.quantumStatus).variant
                  }
                  includeDot
                >
                  {pqcStatusCopy(check.certificate.quantumStatus).label}
                </Badge>
                {note ? (
                  <p className="text-xs font-normal text-muted-foreground">
                    {note}
                  </p>
                ) : null}
              </>
            ) : (
              "-"
            )}
          </dd>
        </div>
      </dl>

      {endpoint.checks.length > 0 ? (
        <Section title="Checks">
          <ChecksList checks={endpoint.checks} />
        </Section>
      ) : null}

      {endpoint.certificates.length > 0 ? (
        <Section title="Certificate chain">
          <ChainList certificates={endpoint.certificates} />
        </Section>
      ) : null}

      {endpoint.history.length > 0 ? (
        <Section title="History">
          <HistoryTable history={endpoint.history} />
        </Section>
      ) : null}
    </div>
  );
}

function Section({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section className="space-y-2">
      <h3 className="text-sm font-semibold">{title}</h3>
      {children}
    </section>
  );
}

function ChecksList({ checks }: { checks: EndpointScoreCheck[] }) {
  return (
    <ul
      aria-label="Checks"
      className="divide-y divide-border rounded-md border border-border"
    >
      {checks.map((check) => (
        <li
          key={check.id}
          className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-1 p-3 sm:grid-cols-[12rem_minmax(0,1fr)_auto]"
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium">{checkName(check.id)}</span>
            <Badge variant={CHECK_STATUS_COPY[check.status].variant}>
              {CHECK_STATUS_COPY[check.status].label}
            </Badge>
          </div>
          <p className="text-right text-sm tabular-nums sm:order-last">
            {check.maxPoints > 0
              ? `${check.points}/${check.maxPoints}`
              : "No points"}
          </p>
          <div className="col-span-2 min-w-0 text-sm sm:col-span-1">
            {check.value ? (
              <p className="font-medium break-words">{check.value}</p>
            ) : null}
            {check.detail ? (
              <p className="text-muted-foreground">{check.detail}</p>
            ) : null}
          </div>
        </li>
      ))}
    </ul>
  );
}

function ChainList({
  certificates,
}: {
  certificates: EndpointChainCertificate[];
}) {
  return (
    <ol aria-label="Certificate chain" className="space-y-2">
      {certificates.map((certificate, index) => (
        <li
          key={
            certificate.sha256Fingerprint ?? `${index}-${certificate.subject}`
          }
          className="rounded-md border border-border p-3 text-sm"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="font-medium break-all">
              {index === 0 ? "Leaf: " : ""}
              {certificate.subject}
            </p>
            <Badge
              variant={pqcStatusCopy(certificate.quantumStatus).variant}
              includeDot
            >
              {pqcStatusCopy(certificate.quantumStatus).label}
            </Badge>
          </div>
          <p className="mt-1 text-xs break-all text-muted-foreground">
            Issued by {certificate.issuer}
          </p>
          <p className="mt-1 text-xs text-muted-foreground">
            {[
              keyLabel(certificate),
              certificate.signatureAlgorithm,
              certificate.notAfter
                ? `valid until ${formatDateTimeCompact(certificate.notAfter)}`
                : null,
              certificate.selfSigned ? "self-signed" : null,
            ]
              .filter(Boolean)
              .join(" · ")}
          </p>
        </li>
      ))}
    </ol>
  );
}

function HistoryTable({ history }: { history: EndpointHistoryEntry[] }) {
  return (
    <div className="overflow-x-auto rounded-md border border-border">
      <table className="w-full text-sm" aria-label="Check history">
        <thead className="bg-muted/40 text-left text-xs text-muted-foreground">
          <tr>
            <th className="px-3 py-2 font-medium">Checked</th>
            <th className="px-3 py-2 font-medium">Result</th>
            <th className="px-3 py-2 font-medium">TLS</th>
            <th className="px-3 py-2 font-medium">Key exchange</th>
            <th className="px-3 py-2 font-medium">Grade</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {history.map((entry) => (
            <tr key={entry.checkedAt}>
              <td className="px-3 py-2 whitespace-nowrap">
                {formatDateTimeCompact(entry.checkedAt)}
              </td>
              <td className="px-3 py-2">{OUTCOME_LABEL[entry.outcome]}</td>
              <td className="px-3 py-2">
                {entry.tlsVersion?.replace(/^TLS\s*/i, "") ?? "-"}
              </td>
              <td className="px-3 py-2">
                {entry.keyExchange
                  ? entry.keyExchange
                  : entry.postQuantumKeyExchange
                    ? UNNAMED_HYBRID
                    : entry.postQuantumKeyExchange === false
                      ? "Classical"
                      : "Not tested"}
              </td>
              <td className="px-3 py-2 tabular-nums">
                {entry.grade
                  ? `${entry.grade}${entry.score != null ? ` (${entry.score})` : ""}`
                  : "-"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
      <dd className="mt-1 text-sm font-medium">{value}</dd>
    </div>
  );
}
