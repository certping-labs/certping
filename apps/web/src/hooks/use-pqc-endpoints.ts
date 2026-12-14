// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { endpointLabel } from "@/components/cert-manager/pqc-dashboard/endpoint-format";
import { canManageEndpointChecks } from "@/lib/authz";
import { getApiErrorCode, getApiErrorMessage } from "@/lib/backend/common";
import {
  addPqcEndpoint,
  checkPqcEndpoints,
  deletePqcEndpoint,
  getPqcEndpoint,
  listPqcEndpoints,
} from "@/lib/backend/pqc-endpoints";
import { useAuthStore } from "@/stores/auth-store";
import type { AddPqcEndpointInput } from "@/types/pqc-endpoints";
import { getConditionalRefetchInterval } from "./query-polling";

// Under the readiness key, so the dashboard's Refresh also reloads endpoints.
export const pqcEndpointKeys = {
  all: ["cert-manager", "pqc-readiness", "endpoints"] as const,
  list: () => [...pqcEndpointKeys.all, "list"] as const,
  detail: (endpointXref: string) =>
    [...pqcEndpointKeys.all, "detail", endpointXref] as const,
};

export const ENDPOINT_PENDING_POLL_MS = 5_000;

export const NO_AGENT_ERROR_CODE = "NO_AGENT";
export const AGENT_OFFLINE_ERROR_CODE = "AGENT_OFFLINE";

function assertCanManage() {
  if (!canManageEndpointChecks(useAuthStore.getState().user)) {
    throw new Error("You do not have permission to manage endpoint checks");
  }
}

export function usePqcEndpoints({
  enabled = true,
}: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: pqcEndpointKeys.list(),
    queryFn: listPqcEndpoints,
    enabled,
    retry: false,
    refetchOnWindowFocus: false,
    refetchInterval: (query) =>
      getConditionalRefetchInterval(query, ENDPOINT_PENDING_POLL_MS, (data) =>
        Boolean(data?.endpoints.some((endpoint) => endpoint.pending)),
      ),
  });
}

export function usePqcEndpoint(endpointXref: string | null) {
  return useQuery({
    queryKey: pqcEndpointKeys.detail(endpointXref ?? ""),
    queryFn: () => getPqcEndpoint(endpointXref ?? ""),
    enabled: Boolean(endpointXref),
    retry: false,
    refetchOnWindowFocus: false,
    refetchInterval: (query) =>
      getConditionalRefetchInterval(query, ENDPOINT_PENDING_POLL_MS, (data) =>
        Boolean(data?.pending),
      ),
  });
}

export function useAddPqcEndpoint() {
  const queryClient = useQueryClient();

  return useMutation({
    retry: false,
    mutationFn: async (input: AddPqcEndpointInput) => {
      assertCanManage();
      return addPqcEndpoint(input);
    },
    onSuccess: (endpoint) => {
      toast.success(`Added ${endpointLabel(endpoint)}`);
      void queryClient.invalidateQueries({ queryKey: pqcEndpointKeys.all });
    },
  });
}

export function useDeletePqcEndpoint() {
  const queryClient = useQueryClient();

  return useMutation({
    retry: false,
    mutationFn: async (endpointXref: string) => {
      assertCanManage();
      await deletePqcEndpoint(endpointXref);
    },
    onSuccess: () => {
      toast.success("Host removed");
      void queryClient.invalidateQueries({ queryKey: pqcEndpointKeys.all });
    },
    onError: (error) => {
      toast.error(
        getApiErrorCode(error) === "ENDPOINT_MANAGED"
          ? "This host comes from a managed certificate. It is removed when the certificate is no longer managed."
          : getApiErrorMessage(error, "Could not remove the host"),
      );
    },
  });
}

/** Without references it checks every endpoint. */
export function useCheckPqcEndpoints() {
  const queryClient = useQueryClient();

  return useMutation({
    retry: false,
    mutationFn: async (endpointXrefs?: string[]) => {
      assertCanManage();
      return checkPqcEndpoints(endpointXrefs);
    },
    onSuccess: (result) => {
      toast.success(
        result.queued === 1
          ? "Check queued for 1 host"
          : `Check queued for ${result.queued} hosts`,
      );
      void queryClient.invalidateQueries({ queryKey: pqcEndpointKeys.all });
    },
    onError: (error) => {
      // The view shows these inline, with what to do next.
      const code = getApiErrorCode(error);
      if (code === NO_AGENT_ERROR_CODE || code === AGENT_OFFLINE_ERROR_CODE) {
        return;
      }
      toast.error(getApiErrorMessage(error, "Could not start the check"));
    },
  });
}
