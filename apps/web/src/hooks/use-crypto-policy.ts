// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { SYSTEM_ALERTS_QUERY_KEY } from "@/hooks/incidents";
import { canManageCryptoPolicy } from "@/lib/authz";
import { getApiErrorMessage } from "@/lib/backend/common";
import {
  addCryptoPolicyRule,
  applyCryptoPolicyPreset,
  deleteCryptoPolicyRule,
  evaluateCryptoPolicy,
  listCryptoPolicyRules,
  listCryptoPolicyViolations,
  updateCryptoPolicyRule,
  type CryptoPolicyViolationQuery,
} from "@/lib/backend/crypto-policy";
import { useAuthStore } from "@/stores/auth-store";
import type {
  CreateCryptoPolicyRuleInput,
  UpdateCryptoPolicyRuleInput,
} from "@/types/crypto-policy";

// Under the readiness key, so the dashboard's Refresh also reloads the policy.
export const cryptoPolicyKeys = {
  all: ["cert-manager", "pqc-readiness", "policy"] as const,
  rules: () => [...cryptoPolicyKeys.all, "rules"] as const,
  violations: (query: CryptoPolicyViolationQuery) =>
    [...cryptoPolicyKeys.all, "violations", query] as const,
};

function assertCanManage() {
  if (!canManageCryptoPolicy(useAuthStore.getState().user)) {
    throw new Error("You do not have permission to change the crypto policy");
  }
}

export function useCryptoPolicyRules({
  enabled = true,
}: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: cryptoPolicyKeys.rules(),
    queryFn: listCryptoPolicyRules,
    enabled,
    retry: false,
    refetchOnWindowFocus: false,
  });
}

export function useCryptoPolicyViolations(
  query: CryptoPolicyViolationQuery,
  { enabled = true }: { enabled?: boolean } = {},
) {
  return useQuery({
    queryKey: cryptoPolicyKeys.violations(query),
    queryFn: () => listCryptoPolicyViolations(query),
    enabled,
    retry: false,
    refetchOnWindowFocus: false,
    placeholderData: (previous) => previous,
  });
}

/** A change is evaluated on the server at once, so violations and alerts reload with the rules. */
function usePolicyMutation<TInput, TResult>(
  mutationFn: (input: TInput) => Promise<TResult>,
  success: (result: TResult) => string,
  failure: string,
  { manage = true }: { manage?: boolean } = {},
) {
  const queryClient = useQueryClient();
  return useMutation({
    retry: false,
    mutationFn: async (input: TInput) => {
      if (manage) assertCanManage();
      return mutationFn(input);
    },
    onSuccess: (result) => {
      toast.success(success(result));
      void queryClient.invalidateQueries({ queryKey: cryptoPolicyKeys.all });
      void queryClient.invalidateQueries({
        queryKey: [SYSTEM_ALERTS_QUERY_KEY],
      });
    },
    onError: (error) => {
      toast.error(getApiErrorMessage(error, failure));
    },
  });
}

export function useAddCryptoPolicyRule() {
  return usePolicyMutation(
    (input: CreateCryptoPolicyRuleInput) => addCryptoPolicyRule(input),
    (rule) => `Added "${rule.description}"`,
    "Could not add the rule",
  );
}

export function useUpdateCryptoPolicyRule() {
  return usePolicyMutation(
    ({
      ruleXref,
      input,
    }: {
      ruleXref: string;
      input: UpdateCryptoPolicyRuleInput;
    }) => updateCryptoPolicyRule(ruleXref, input),
    (rule) =>
      `${rule.enabled ? "Turned on" : "Turned off"} "${rule.description}"`,
    "Could not change the rule",
  );
}

export function useDeleteCryptoPolicyRule() {
  return usePolicyMutation(
    (ruleXref: string) => deleteCryptoPolicyRule(ruleXref),
    () => "Rule removed",
    "Could not remove the rule",
  );
}

export function useApplyCnsaPreset() {
  return usePolicyMutation(
    () => applyCryptoPolicyPreset("CNSA_2_0"),
    (result) =>
      result.added === 0
        ? "The CNSA 2.0 rules are already in your policy"
        : `Added ${result.added} CNSA 2.0 ${result.added === 1 ? "rule" : "rules"}`,
    "Could not add the CNSA 2.0 rules",
  );
}

export function useEvaluateCryptoPolicy() {
  return usePolicyMutation(
    () => evaluateCryptoPolicy(),
    (result) =>
      !result.ran
        ? "An evaluation is already running"
        : result.newViolations === 0
          ? "No new violations"
          : `${result.newViolations} new ${result.newViolations === 1 ? "violation" : "violations"}`,
    "Could not evaluate the policy",
    { manage: false },
  );
}
