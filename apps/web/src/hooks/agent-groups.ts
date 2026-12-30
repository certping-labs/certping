// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import {
  deleteAgentGroup,
  listAgentGroups,
  listAssignableCredentials,
  saveAgentGroup,
  type AgentGroupInput,
} from "@/lib/backend/agent-groups";

const AGENT_GROUPS_QUERY_KEY = ["agent-groups"] as const;

export function useAgentGroups() {
  return useQuery({
    queryKey: AGENT_GROUPS_QUERY_KEY,
    queryFn: listAgentGroups,
    // Waiting jobs come and go without a change here.
    refetchInterval: 60_000,
  });
}

export function useAssignableCredentials(enabled: boolean) {
  return useQuery({
    queryKey: [...AGENT_GROUPS_QUERY_KEY, "credentials"],
    queryFn: listAssignableCredentials,
    enabled,
  });
}

export function useSaveAgentGroup() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      input,
    }: {
      id: string | null;
      input: AgentGroupInput;
    }) => saveAgentGroup(id, input),
    onSuccess: () =>
      queryClient.invalidateQueries({ queryKey: AGENT_GROUPS_QUERY_KEY }),
  });
}

export function useDeleteAgentGroup() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: deleteAgentGroup,
    onSuccess: () =>
      queryClient.invalidateQueries({ queryKey: AGENT_GROUPS_QUERY_KEY }),
  });
}
