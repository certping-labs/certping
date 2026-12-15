// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React, { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import {
  ArrowsClockwiseIcon,
  PlusIcon,
  ShieldStarIcon,
  TrashIcon,
  WarningIcon,
} from "@phosphor-icons/react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { CustomTable } from "@/components/ui/custom-table";
import { Switch } from "@/components/ui/switch";
import {
  useApplyCnsaPreset,
  useCryptoPolicyRules,
  useCryptoPolicyViolations,
  useDeleteCryptoPolicyRule,
  useEvaluateCryptoPolicy,
  useUpdateCryptoPolicyRule,
} from "@/hooks/use-crypto-policy";
import { canManageCryptoPolicy, canViewCertificates } from "@/lib/authz";
import { formatDateTimeCompact } from "@/lib/utils";
import { useAuthStore } from "@/stores/auth-store";
import type {
  CryptoPolicyRule,
  CryptoPolicyViolation,
} from "@/types/crypto-policy";
import { AddPolicyRuleDialog } from "./add-policy-rule-dialog";
import { ASSET_TYPE_LABEL } from "./crypto-policy-format";

const EMPTY_RULES: CryptoPolicyRule[] = [];
const EMPTY_VIOLATIONS: CryptoPolicyViolation[] = [];
const VIOLATION_PAGE_SIZES = [25, 50, 100] as const;

const SEVERITY_VARIANT = {
  CRITICAL: "destructive",
  WARNING: "warning",
  INFO: "secondary",
} as const;

export const CNSA_PRESET_NOTE =
  "CNSA 2.0 asks for ML-DSA-87 certificates, SHA-384 or SHA-512, and TLS 1.3 with AES-256 and a pure ML-KEM-1024 key exchange. The endpoint check cannot test pure ML-KEM-1024 yet, so these rules leave it out. Few public CAs issue ML-DSA certificates, so expect most assets to fail the rest today: it measures the distance to the target.";

export function CryptoPolicy() {
  const canView = useAuthStore((state) => canViewCertificates(state.user));
  const canManage = useAuthStore((state) => canManageCryptoPolicy(state.user));
  const rulesQuery = useCryptoPolicyRules({ enabled: canView });
  const [ruleFilter, setRuleFilter] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState<number>(VIOLATION_PAGE_SIZES[0]);
  const violationsQuery = useCryptoPolicyViolations(
    { ruleXref: ruleFilter ?? undefined, page, size: pageSize },
    { enabled: canView },
  );
  const updateRule = useUpdateCryptoPolicyRule();
  const deleteRule = useDeleteCryptoPolicyRule();
  const applyCnsa = useApplyCnsaPreset();
  const evaluate = useEvaluateCryptoPolicy();
  const [isAddOpen, setIsAddOpen] = useState(false);

  const rules = rulesQuery.data?.rules ?? EMPTY_RULES;
  const filteredRule = rules.find((rule) => rule.ruleXref === ruleFilter);
  const hasCnsa = rules.some((rule) => rule.preset === "CNSA_2_0");

  const filterBy = (ruleXref: string | null) => {
    setRuleFilter(ruleXref);
    setPage(0);
  };

  const toggleRule = updateRule.mutate;
  const removeRule = deleteRule.mutate;

  const ruleColumns = useMemo<ColumnDef<CryptoPolicyRule>[]>(
    () => [
      {
        id: "rule",
        meta: { fluid: true },
        header: "Rule",
        cell: ({ row }) => (
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium [overflow-wrap:anywhere]">
              {row.original.description}
            </span>
            {row.original.preset === "CNSA_2_0" ? (
              <Badge variant="secondary">CNSA 2.0</Badge>
            ) : null}
          </div>
        ),
      },
      {
        id: "scope",
        size: 110,
        header: "Applies to",
        cell: ({ row }) => (
          <span className="text-sm">
            {row.original.scope === "CERTIFICATE"
              ? "Certificates"
              : "Endpoints"}
          </span>
        ),
      },
      {
        id: "severity",
        size: 100,
        header: "Alert",
        cell: ({ row }) => (
          <Badge variant={SEVERITY_VARIANT[row.original.severity]}>
            {row.original.severity.charAt(0) +
              row.original.severity.slice(1).toLowerCase()}
          </Badge>
        ),
      },
      {
        id: "violations",
        size: 100,
        header: "Violations",
        cell: ({ row }) =>
          row.original.violations > 0 ? (
            <Button
              type="button"
              size="sm"
              variant="link"
              className="h-auto p-0 tabular-nums"
              onClick={() => {
                setRuleFilter(row.original.ruleXref);
                setPage(0);
              }}
              aria-label={`Show the ${row.original.violations} violations of ${row.original.description}`}
            >
              {row.original.violations.toLocaleString()}
            </Button>
          ) : (
            <span className="text-sm text-muted-foreground tabular-nums">
              {row.original.enabled ? "0" : "-"}
            </span>
          ),
      },
      {
        id: "enabled",
        size: 64,
        header: "On",
        cell: ({ row }) => (
          <Switch
            checked={row.original.enabled}
            disabled={!canManage}
            aria-label={`${row.original.enabled ? "Turn off" : "Turn on"} ${row.original.description}`}
            onCheckedChange={(enabled) =>
              toggleRule({
                ruleXref: row.original.ruleXref,
                input: { enabled },
              })
            }
          />
        ),
      },
      {
        id: "actions",
        size: 56,
        header: () => <span className="sr-only">Actions</span>,
        cell: ({ row }) =>
          canManage ? (
            <div className="flex justify-end">
              <Button
                type="button"
                size="iconSm"
                variant="iconSm"
                onClick={() => removeRule(row.original.ruleXref)}
                aria-label={`Remove ${row.original.description}`}
                title="Remove"
              >
                <TrashIcon aria-hidden="true" />
              </Button>
            </div>
          ) : null,
      },
    ],
    [canManage, toggleRule, removeRule],
  );

  const violationColumns = useMemo<ColumnDef<CryptoPolicyViolation>[]>(
    () => [
      {
        id: "asset",
        size: 240,
        header: "Asset",
        cell: ({ row }) => (
          <div className="space-y-0.5">
            <p className="text-sm font-medium [overflow-wrap:anywhere]">
              {row.original.assetName ?? row.original.assetRef}
            </p>
            <p className="text-xs text-muted-foreground">
              {ASSET_TYPE_LABEL[row.original.assetType]}
            </p>
          </div>
        ),
      },
      {
        id: "rule",
        size: 240,
        header: "Rule",
        cell: ({ row }) => (
          <span className="text-sm [overflow-wrap:anywhere]">
            {row.original.ruleDescription}
          </span>
        ),
      },
      {
        id: "detail",
        meta: { fluid: true },
        header: "Finding",
        cell: ({ row }) => (
          <span className="text-sm [overflow-wrap:anywhere]">
            {row.original.detail}
          </span>
        ),
      },
      {
        id: "since",
        size: 200,
        header: "Since",
        cell: ({ row }) => (
          <span className="text-sm whitespace-nowrap">
            {formatDateTimeCompact(row.original.firstSeenAt)}
          </span>
        ),
      },
    ],
    [],
  );

  if (!canView) {
    return (
      <p className="text-sm text-muted-foreground">
        You need permission to view certificates to see the crypto policy.
      </p>
    );
  }

  const violationsPage = violationsQuery.data;

  return (
    <section className="space-y-4" aria-labelledby="policy-heading">
      <div className="flex flex-col gap-3 xl:flex-row xl:items-end xl:justify-between">
        <div>
          <h2 id="policy-heading" className="text-base font-semibold">
            Policy
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Rules your certificates and endpoints must meet. A new violation
            raises one alert; it is not raised again while it lasts.
          </p>
        </div>
        <div className="flex flex-wrap gap-2 xl:shrink-0">
          {canManage ? (
            <>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={evaluate.isPending || rules.length === 0}
                onClick={() => evaluate.mutate(undefined)}
              >
                <ArrowsClockwiseIcon
                  aria-hidden="true"
                  className={evaluate.isPending ? "animate-spin" : ""}
                />
                Evaluate now
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={applyCnsa.isPending}
                onClick={() => applyCnsa.mutate(undefined)}
              >
                <ShieldStarIcon aria-hidden="true" />
                Add CNSA 2.0 rules
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => setIsAddOpen(true)}
              >
                <PlusIcon aria-hidden="true" />
                Add rule
              </Button>
            </>
          ) : null}
        </div>
      </div>

      {rulesQuery.isError ? (
        <Alert
          variant="destructive"
          className="border-danger-border bg-danger-soft text-foreground"
        >
          <WarningIcon aria-hidden="true" className="size-4" />
          <AlertTitle>Could not load the policy</AlertTitle>
          <AlertDescription>
            The policy is unavailable right now.
          </AlertDescription>
        </Alert>
      ) : null}

      {hasCnsa || canManage ? (
        <Alert>
          <ShieldStarIcon aria-hidden="true" className="size-4" />
          <AlertTitle>About the CNSA 2.0 rules</AlertTitle>
          <AlertDescription>{CNSA_PRESET_NOTE}</AlertDescription>
        </Alert>
      ) : null}

      <CustomTable
        columns={ruleColumns}
        data={rules}
        isLoading={rulesQuery.isPending}
        emptyTableMsg="No rules yet. Add a rule, or start from the CNSA 2.0 rules."
        showColumnVisibility={false}
        getRowId={(row) => row.ruleXref}
        tableElementClassName="min-w-[720px]"
        denseRows
        tableHeaderClassName="[&_th]:h-9 [&_th]:text-[11px] [&_th]:font-semibold [&_th]:uppercase [&_th]:tracking-wide"
      />

      <div className="flex flex-col gap-2 pt-2 sm:flex-row sm:items-center sm:justify-between">
        <h3 className="text-sm font-semibold">
          {filteredRule
            ? `Violations of "${filteredRule.description}"`
            : "Violations by asset"}
        </h3>
        {ruleFilter ? (
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => filterBy(null)}
          >
            Show all rules
          </Button>
        ) : null}
      </div>
      <CustomTable
        columns={violationColumns}
        data={violationsPage?.content ?? EMPTY_VIOLATIONS}
        isLoading={violationsQuery.isPending}
        emptyTableMsg={
          rules.length === 0
            ? "Violations show here once you add a rule."
            : "Every asset meets the policy."
        }
        showColumnVisibility={false}
        pageSize={pageSize}
        serverPagination={{
          page: violationsPage?.number ?? 0,
          totalPages: violationsPage?.totalPages ?? 0,
          pageSize,
          totalElements: violationsPage?.totalElements ?? 0,
          pageSizeOptions: VIOLATION_PAGE_SIZES,
          disabled: violationsQuery.isFetching,
          onPageChange: setPage,
          onPageSizeChange: (size) => {
            setPageSize(size);
            setPage(0);
          },
        }}
        getRowId={(row) => `${row.ruleXref}:${row.assetType}:${row.assetRef}`}
        tableElementClassName="min-w-[960px]"
        denseRows
        tableHeaderClassName="[&_th]:h-9 [&_th]:text-[11px] [&_th]:font-semibold [&_th]:uppercase [&_th]:tracking-wide"
      />

      {canManage ? (
        <AddPolicyRuleDialog open={isAddOpen} onOpenChange={setIsAddOpen} />
      ) : null}
    </section>
  );
}
