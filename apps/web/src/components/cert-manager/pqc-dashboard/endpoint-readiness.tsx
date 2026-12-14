// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React, { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import {
  ArrowsClockwiseIcon,
  CircleNotchIcon,
  GaugeIcon,
  GlobeIcon,
  LockKeyIcon,
  PlusIcon,
  ShieldCheckIcon,
  TrashIcon,
  WarningIcon,
} from "@phosphor-icons/react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { CustomTable } from "@/components/ui/custom-table";
import {
  AGENT_OFFLINE_ERROR_CODE,
  NO_AGENT_ERROR_CODE,
  useCheckPqcEndpoints,
  useDeletePqcEndpoint,
  usePqcEndpoints,
} from "@/hooks/use-pqc-endpoints";
import { canManageEndpointChecks, canViewCertificates } from "@/lib/authz";
import { getApiErrorCode } from "@/lib/backend/common";
import { formatDateTimeCompact } from "@/lib/utils";
import { useAuthStore } from "@/stores/auth-store";
import type { PqcEndpoint } from "@/types/pqc-endpoints";
import { AddEndpointDialog } from "./add-endpoint-dialog";
import { EndpointDetailsDialog } from "./endpoint-details-dialog";
import {
  CLASSICAL_HELP,
  OUTCOME_LABEL,
  cnsaNote,
  keyLabel,
  tlsLabel,
  endpointLabel,
} from "./endpoint-format";
import { KeyExchangeValue } from "./endpoint-key-exchange";
import { pqcStatusCopy } from "./pqc-status";
import { SummaryCard } from "./pqc-summary-cards";

const EMPTY_ENDPOINTS: PqcEndpoint[] = [];

const endpointName = endpointLabel;

const AGENT_ALERTS: Record<string, { title: string; description: string }> = {
  [NO_AGENT_ERROR_CODE]: {
    title: "No agent can run the check",
    description:
      "Checks run from a CertPing agent in your network. Start an agent for this organization, then try again.",
  },
  [AGENT_OFFLINE_ERROR_CODE]: {
    title: "No agent is connected",
    description:
      "No agent of this organization has been seen recently, so the check would not run. Start the agent or reconnect it, then try again. The Agents page shows when each agent was last seen.",
  },
};

function agentAlertFor(code: string | null | undefined) {
  return code && Object.hasOwn(AGENT_ALERTS, code)
    ? AGENT_ALERTS[code]
    : undefined;
}

export function EndpointReadiness() {
  const canView = useAuthStore((state) => canViewCertificates(state.user));
  const canManage = useAuthStore((state) =>
    canManageEndpointChecks(state.user),
  );
  const listQuery = usePqcEndpoints({ enabled: canView });
  const checkEndpoints = useCheckPqcEndpoints();
  const deleteEndpoint = useDeletePqcEndpoint();
  const [selected, setSelected] = useState<PqcEndpoint | null>(null);
  const [toDelete, setToDelete] = useState<PqcEndpoint | null>(null);
  const [isAddOpen, setIsAddOpen] = useState(false);

  const endpoints = listQuery.data?.endpoints ?? EMPTY_ENDPOINTS;
  const summary = listQuery.data?.summary;
  const pendingCount = endpoints.filter((endpoint) => endpoint.pending).length;
  const [prevPendingCount, setPrevPendingCount] = useState(pendingCount);
  const [checksFinished, setChecksFinished] = useState(false);
  if (pendingCount !== prevPendingCount) {
    setPrevPendingCount(pendingCount);
    setChecksFinished(prevPendingCount > 0 && pendingCount === 0);
  }
  // Until the list is fetched again, when an agent may have connected since.
  const agentAlert =
    checkEndpoints.submittedAt >= listQuery.dataUpdatedAt
      ? agentAlertFor(getApiErrorCode(checkEndpoints.error))
      : undefined;
  const runCheck = checkEndpoints.mutate;
  const checkingXrefs = checkEndpoints.isPending
    ? (checkEndpoints.variables ?? null)
    : undefined;

  const columns = useMemo<ColumnDef<PqcEndpoint>[]>(
    () => [
      {
        id: "host",
        accessorFn: endpointName,
        header: "Host",
        cell: ({ row }) => (
          <span className="font-medium whitespace-nowrap">
            {endpointName(row.original)}
          </span>
        ),
      },
      {
        accessorKey: "source",
        header: "Source",
        cell: ({ row }) => (
          <Badge variant="secondary">
            {row.original.source === "MANAGED" ? "Managed" : "Manual"}
          </Badge>
        ),
      },
      {
        id: "tls",
        header: "TLS",
        cell: ({ row }) => {
          const check = row.original.lastCheck;
          if (check && check.outcome !== "HANDSHAKE_COMPLETED") {
            return (
              <span className="text-sm text-danger-foreground">
                {OUTCOME_LABEL[check.outcome]}
              </span>
            );
          }
          return <span className="text-sm">{tlsLabel(check) ?? "-"}</span>;
        },
      },
      {
        id: "keyExchange",
        header: "Key exchange",
        cell: ({ row }) => <KeyExchangeValue check={row.original.lastCheck} />,
      },
      {
        id: "certificate",
        header: "Certificate",
        cell: ({ row }) => {
          const certificate = row.original.lastCheck?.certificate;
          if (!certificate) {
            return <span className="text-sm text-muted-foreground">-</span>;
          }
          const note = cnsaNote(certificate);
          return (
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm">{keyLabel(certificate)}</span>
                <Badge
                  variant={pqcStatusCopy(certificate.quantumStatus).variant}
                  includeDot
                >
                  {pqcStatusCopy(certificate.quantumStatus).label}
                </Badge>
              </div>
              {note ? (
                <p className="max-w-64 text-xs text-muted-foreground">{note}</p>
              ) : null}
            </div>
          );
        },
      },
      {
        id: "grade",
        header: "Grade",
        cell: ({ row }) => {
          const check = row.original.lastCheck;
          if (!check?.grade) {
            return <span className="text-sm text-muted-foreground">-</span>;
          }
          return (
            <span className="text-sm tabular-nums">
              <span className="font-semibold">{check.grade}</span>
              {check.score != null ? (
                <span className="text-muted-foreground">
                  {" "}
                  {check.score}/100
                </span>
              ) : null}
            </span>
          );
        },
      },
      {
        id: "lastChecked",
        header: "Last checked",
        cell: ({ row }) => {
          const { lastCheck, pending, agentError } = row.original;
          return (
            <div className="text-sm whitespace-nowrap">
              <p>
                {lastCheck
                  ? formatDateTimeCompact(lastCheck.checkedAt)
                  : "Never checked"}
              </p>
              {pending ? (
                <p className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                  <CircleNotchIcon
                    aria-hidden="true"
                    className="size-3.5 animate-spin"
                  />
                  Checking
                </p>
              ) : agentError ? (
                <p className="text-xs text-destructive">
                  {agentErrorText(agentError)}
                </p>
              ) : null}
            </div>
          );
        },
      },
      {
        id: "actions",
        header: () => <span className="sr-only">Actions</span>,
        cell: ({ row }) => {
          const endpoint = row.original;
          const name = endpointName(endpoint);
          const isChecking =
            endpoint.pending ||
            checkingXrefs === null ||
            Boolean(checkingXrefs?.includes(endpoint.endpointXref));
          return (
            <div className="flex items-center justify-end gap-1">
              <Button
                type="button"
                size="sm"
                variant="secondary"
                onClick={() => setSelected(endpoint)}
                aria-label={`View details for ${name}`}
              >
                Details
              </Button>
              {canManage ? (
                <Button
                  type="button"
                  size="iconSm"
                  variant="iconSm"
                  disabled={isChecking}
                  onClick={() => runCheck([endpoint.endpointXref])}
                  aria-label={`Check ${name} now`}
                  title="Check now"
                >
                  <ArrowsClockwiseIcon aria-hidden="true" />
                </Button>
              ) : null}
              {canManage && endpoint.source === "MANUAL" ? (
                <Button
                  type="button"
                  size="iconSm"
                  variant="iconSm"
                  onClick={() => setToDelete(endpoint)}
                  aria-label={`Remove ${name}`}
                  title="Remove"
                >
                  <TrashIcon aria-hidden="true" />
                </Button>
              ) : null}
            </div>
          );
        },
      },
    ],
    [canManage, runCheck, checkingXrefs],
  );

  if (!canView) {
    return (
      <p className="text-sm text-muted-foreground">
        You need permission to view certificates to see endpoints.
      </p>
    );
  }

  return (
    <section className="space-y-4" aria-labelledby="endpoints-heading">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 id="endpoints-heading" className="text-base font-semibold">
            Endpoints
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            What each host offers in a live TLS handshake, checked daily by your
            agent.
          </p>
        </div>
        {canManage ? (
          <div className="flex gap-2">
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={checkEndpoints.isPending || endpoints.length === 0}
              onClick={() => runCheck(undefined)}
            >
              <ArrowsClockwiseIcon
                aria-hidden="true"
                className={checkingXrefs === null ? "animate-spin" : ""}
              />
              Check all now
            </Button>
            <Button type="button" size="sm" onClick={() => setIsAddOpen(true)}>
              <PlusIcon aria-hidden="true" />
              Add host
            </Button>
          </div>
        ) : null}
      </div>

      {agentAlert ? (
        <Alert
          variant="destructive"
          className="border-danger-border bg-danger-soft text-foreground"
        >
          <WarningIcon aria-hidden="true" className="size-4" />
          <AlertTitle>{agentAlert.title}</AlertTitle>
          <AlertDescription>{agentAlert.description}</AlertDescription>
        </Alert>
      ) : null}

      {listQuery.isError ? (
        <Alert
          variant="destructive"
          className="border-danger-border bg-danger-soft text-foreground"
        >
          <WarningIcon aria-hidden="true" className="size-4" />
          <AlertTitle>Could not load endpoints</AlertTitle>
          <AlertDescription className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <span>The endpoint list is unavailable right now.</span>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => void listQuery.refetch()}
            >
              Try again
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      <p role="status" className="sr-only">
        {pendingCount > 0
          ? `Checking ${pendingCount} ${pendingCount === 1 ? "host" : "hosts"}`
          : checksFinished
            ? "Checks finished"
            : ""}
      </p>

      <div
        aria-label="Endpoint summary"
        role="group"
        className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4"
      >
        <SummaryCard
          icon={GlobeIcon}
          label="Endpoints"
          tone="primary"
          value={summary?.total ?? 0}
          description={`${(summary?.checked ?? 0).toLocaleString()} checked`}
          isLoading={listQuery.isPending}
        />
        <SummaryCard
          icon={ShieldCheckIcon}
          label="Post-quantum key exchange"
          tone="success"
          value={summary?.postQuantumKeyExchange ?? 0}
          description="Accept an ML-KEM hybrid"
          isLoading={listQuery.isPending}
        />
        <SummaryCard
          icon={LockKeyIcon}
          label="TLS 1.3 only"
          tone="neutral"
          value={summary?.tls13Only ?? 0}
          description="Refuse TLS 1.2 and older"
          isLoading={listQuery.isPending}
        />
        <SummaryCard
          icon={GaugeIcon}
          label="Average score"
          tone="neutral"
          value={
            summary?.averageScore != null ? `${summary.averageScore}/100` : "-"
          }
          description="Across checked endpoints"
          isLoading={listQuery.isPending}
        />
      </div>

      <CustomTable
        columns={columns}
        data={endpoints}
        isLoading={listQuery.isPending}
        searchBy="host"
        searchPlaceholder="Search hosts"
        emptyTableMsg="No endpoints yet. Domains of managed certificates are added at the daily check or with Check all now, and you can add any host by hand."
        showColumnVisibility={false}
        getRowId={(row) => row.endpointXref}
        denseRows
        tableHeaderClassName="[&_th]:h-9 [&_th]:text-[11px] [&_th]:font-semibold [&_th]:uppercase [&_th]:tracking-wide"
      />
      <p className="text-xs text-muted-foreground">{CLASSICAL_HELP}</p>

      <EndpointDetailsDialog
        endpointXref={selected?.endpointXref ?? null}
        title={selected ? endpointName(selected) : null}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
      />

      {canManage ? (
        <AddEndpointDialog open={isAddOpen} onOpenChange={setIsAddOpen} />
      ) : null}

      <AlertDialog
        open={toDelete !== null}
        onOpenChange={(open) => {
          if (!open) setToDelete(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Remove {toDelete ? endpointName(toDelete) : "host"}?
            </AlertDialogTitle>
            <AlertDialogDescription>
              It is no longer checked, and its check history is deleted.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleteEndpoint.isPending}>
              Cancel
            </AlertDialogCancel>
            <AlertDialogAction
              disabled={deleteEndpoint.isPending}
              onClick={(event) => {
                event.preventDefault();
                if (!toDelete) return;
                deleteEndpoint.mutate(toDelete.endpointXref, {
                  onSettled: () => setToDelete(null),
                });
              }}
            >
              {deleteEndpoint.isPending ? (
                <CircleNotchIcon
                  aria-hidden="true"
                  className="size-4 animate-spin"
                />
              ) : null}
              Remove
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}

function agentErrorText(code: string): string {
  return code === "UNKNOWN_MESSAGE_TYPE"
    ? "Update the agent: this version can't run endpoint checks"
    : `The agent could not run the last check (${code})`;
}
