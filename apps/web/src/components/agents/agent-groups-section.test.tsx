// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

jest.mock("@/lib/api", () => ({
  ...jest.requireActual("@/lib/api"),
  apiClient: {
    get: jest.fn(),
    post: jest.fn(),
    put: jest.fn(),
    delete: jest.fn(),
  },
}));

jest.mock("sonner", () => ({
  toast: { success: jest.fn(), error: jest.fn() },
}));

import React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AxiosError, type AxiosResponse } from "axios";
import { toast } from "sonner";

import { AgentGroupsSection } from "@/components/agents/agent-groups-section";
import { apiClient, apiRoutes } from "@/lib/api";
import type { AgentGroupsOverview } from "@/lib/backend/agent-groups";
import type { Agent } from "@/lib/backend/agents";

const client = apiClient as unknown as Record<
  "get" | "post" | "put" | "delete",
  jest.Mock
>;

const agents = [
  { agentId: "1", name: "edge-agent", revoked: false },
  { agentId: "2", name: "core-agent", revoked: false },
  { agentId: "3", name: "old-agent", revoked: true },
] as unknown as Agent[];

const dns = {
  credentialXref: "cred-dns",
  description: "Public DNS",
  provider: "CLOUDFLARE",
  type: "DNS",
};
const vault = {
  credentialXref: "cred-vault",
  description: "Edge vault",
  provider: "AZURE_KV",
  type: "DEPLOYMENT",
};
const edge = {
  id: "9",
  name: "Edge",
  agentIds: ["1"],
  credentials: [vault],
};

function renderSection(overview: AgentGroupsOverview) {
  client.get.mockImplementation((url: string) =>
    url === apiRoutes.query.agent.groups
      ? Promise.resolve({ data: overview })
      : url === apiRoutes.query.credentials.list
        ? Promise.resolve({ data: { items: [dns, vault], totalItems: 2 } })
        : Promise.reject(new Error(`unexpected GET ${url}`)),
  );
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <AgentGroupsSection agents={agents} />
    </QueryClientProvider>,
  );
}

const refusal = (message: string) =>
  new AxiosError("Request failed", undefined, undefined, undefined, {
    status: 409,
    data: { message },
  } as AxiosResponse);

describe("AgentGroupsSection", () => {
  beforeEach(() => jest.clearAllMocks());

  it("says that every agent gets every job while there is no group", async () => {
    renderSection({ groups: [], waiting: [] });
    expect(
      await screen.findByText("No groups. Every agent can get every job."),
    ).toBeInTheDocument();
  });

  it("shows each group's agents and credentials, and the jobs no agent can take", async () => {
    renderSection({
      groups: [edge],
      waiting: [
        { groups: ["Edge"], jobs: 1, oldestQueuedAt: "2026-12-01T00:00:00Z" },
        {
          groups: ["Core", "Edge"],
          jobs: 3,
          oldestQueuedAt: "2026-12-01T00:00:00Z",
        },
      ],
    });
    const row = within(await screen.findByTestId("agent-group-row-9"));
    expect(row.getByText("edge-agent")).toBeInTheDocument();
    expect(row.getByText("Edge vault")).toBeInTheDocument();
    expect(
      screen.getByText("1 job waits for an agent in the group Edge."),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "3 jobs wait for one agent that is in all of these groups: Core, Edge.",
      ),
    ).toBeInTheDocument();
  });

  it("creates a group from the chosen agents and credentials", async () => {
    client.post.mockResolvedValue({ data: edge });
    renderSection({ groups: [edge], waiting: [] });
    await screen.findByTestId("agent-group-row-9");
    await userEvent.click(screen.getByRole("button", { name: "Add group" }));

    await userEvent.type(screen.getByLabelText("Name"), "Core");
    expect(screen.queryByLabelText(/old-agent/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByLabelText(/core-agent/));
    await userEvent.click(await screen.findByLabelText(/Public DNS/));
    expect(screen.getByText(/moves from Edge/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Create group" }));

    await waitFor(() =>
      expect(client.post).toHaveBeenCalledWith(apiRoutes.query.agent.groups, {
        name: "Core",
        agentIds: ["2"],
        credentialXrefs: ["cred-dns"],
      }),
    );
  });

  it("keeps the panel open with the server's reason when a change is refused", async () => {
    const reason =
      'The certificate for www.example.com uses credentials of the groups "Core" and "Edge", and no agent is in all of them.';
    client.put.mockRejectedValue(refusal(reason));
    renderSection({ groups: [edge], waiting: [] });
    await userEvent.click(
      await screen.findByRole("button", { name: "Edit Edge" }),
    );
    await userEvent.click(await screen.findByLabelText(/Public DNS/));
    await userEvent.click(screen.getByRole("button", { name: "Save group" }));

    expect(await screen.findByText(reason)).toBeInTheDocument();
    expect(client.put).toHaveBeenCalledWith(
      apiRoutes.query.agent.groupById("9"),
      {
        name: "Edge",
        agentIds: ["1"],
        credentialXrefs: ["cred-vault", "cred-dns"],
      },
    );
  });

  it("deletes a group after a confirmation and shows why it could not", async () => {
    client.delete.mockRejectedValue(refusal("It still has credentials."));
    renderSection({ groups: [edge], waiting: [] });
    await userEvent.click(
      await screen.findByRole("button", { name: "Delete Edge" }),
    );
    expect(client.delete).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Delete" }));

    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith("It still has credentials."),
    );
  });
});
