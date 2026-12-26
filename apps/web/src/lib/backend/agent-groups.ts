// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import { apiClient, apiRoutes } from "@/lib/api";

/** A credential of a group: a DNS, CA, deployment or discovery credential. */
export interface AgentGroupCredential {
  credentialXref: string;
  description: string | null;
  provider: string;
  type: string;
}

export interface AgentGroup {
  id: string;
  name: string;
  /** Agent ids as the agents list has them. */
  agentIds: string[];
  credentials: AgentGroupCredential[];
}

/** Jobs that wait because no agent that can connect is in all of these groups. */
export interface WaitingAgentJobs {
  groups: string[];
  jobs: number;
  oldestQueuedAt: string;
}

export interface AgentGroupsOverview {
  groups: AgentGroup[];
  waiting: WaitingAgentJobs[];
}

/** The whole group: agents and credentials left out leave it. */
export interface AgentGroupInput {
  name: string;
  agentIds: string[];
  credentialXrefs: string[];
}

export const listAgentGroups = async (): Promise<AgentGroupsOverview> =>
  (await apiClient.get<AgentGroupsOverview>(apiRoutes.query.agent.groups)).data;

export const saveAgentGroup = async (
  id: string | null,
  input: AgentGroupInput,
): Promise<AgentGroup> => {
  const response =
    id === null
      ? await apiClient.post<AgentGroup>(apiRoutes.query.agent.groups, input)
      : await apiClient.put<AgentGroup>(
          apiRoutes.query.agent.groupById(id),
          input,
        );
  return response.data;
};

export const deleteAgentGroup = async (id: string): Promise<void> => {
  await apiClient.delete(apiRoutes.query.agent.groupById(id));
};

/** Every credential of the organization that can be in a group, whatever its type. */
export const listAssignableCredentials = async (): Promise<
  AgentGroupCredential[]
> =>
  (
    await apiClient.get<{ items: AgentGroupCredential[] }>(
      apiRoutes.query.credentials.list,
    )
  ).data.items;
