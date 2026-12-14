// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AxiosError, AxiosHeaders } from "axios";
import { toast } from "sonner";

import { PERMISSIONS } from "@/lib/authz";
import { useAuthStore } from "@/stores/auth-store";
import {
  CNSA_NOTE,
  endpointList,
  hybridDetail,
  hybridEndpoint,
  pendingEndpoint,
} from "@/test/fixtures/pqc-endpoints";
import { EndpointReadiness } from "./endpoint-readiness";

const mockList = jest.fn();
const mockGet = jest.fn();
const mockAdd = jest.fn();
const mockDelete = jest.fn();
const mockCheck = jest.fn();

jest.mock("@/lib/backend/pqc-endpoints", () => ({
  listPqcEndpoints: (...args: unknown[]) => mockList(...args),
  getPqcEndpoint: (...args: unknown[]) => mockGet(...args),
  addPqcEndpoint: (...args: unknown[]) => mockAdd(...args),
  deletePqcEndpoint: (...args: unknown[]) => mockDelete(...args),
  checkPqcEndpoints: (...args: unknown[]) => mockCheck(...args),
}));

jest.mock("sonner", () => ({
  toast: { error: jest.fn(), success: jest.fn() },
}));

const READER = [PERMISSIONS.certificatesView];
const DEPLOYER = [PERMISSIONS.certificatesView, PERMISSIONS.certificatesDeploy];

function signInWith(permissions: string[]) {
  useAuthStore.setState({
    expiresAt: Date.now() + 60_000,
    isLoading: false,
    isSuperAdmin: false,
    user: {
      authMethod: "LOCAL",
      email: "user@example.com",
      id: "user-1",
      organizationId: "org-1",
      organizationName: "Org",
      permissions,
      roles: [],
    },
  });
}

function apiError(status: number, code: string, message = code) {
  return new AxiosError(
    "Request failed",
    "ERR_BAD_REQUEST",
    undefined,
    undefined,
    {
      status,
      statusText: "",
      headers: {},
      config: { headers: new AxiosHeaders() },
      data: { status, error: { code, message } },
    },
  );
}

function renderView() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <EndpointReadiness />
    </QueryClientProvider>,
  );
}

function rowFor(name: string) {
  const row = screen.getByText(name).closest("tr");
  if (!row) throw new Error(`No row for ${name}`);
  return within(row);
}

describe("EndpointReadiness", () => {
  beforeEach(() => {
    mockList.mockResolvedValue(endpointList);
    mockGet.mockResolvedValue(hybridDetail);
    signInWith(DEPLOYER);
  });

  it("renders the summary and every kind of row", async () => {
    renderView();

    await screen.findByText("www.example.com:443");
    const summary = screen.getByRole("group", { name: "Endpoint summary" });
    expect(within(summary).getByText("Endpoints")).toBeInTheDocument();
    expect(within(summary).getByText("4 checked")).toBeInTheDocument();
    expect(within(summary).getByText("71/100")).toBeInTheDocument();

    const hybrid = rowFor("www.example.com:443");
    expect(hybrid.getByText("Managed")).toBeInTheDocument();
    expect(hybrid.getByText("1.3 only")).toBeInTheDocument();
    expect(hybrid.getByText("X25519MLKEM768")).toBeInTheDocument();
    expect(hybrid.getByText("ECDSA P-384")).toBeInTheDocument();
    expect(hybrid.getByText("Disallowed 2035")).toBeInTheDocument();
    expect(hybrid.getByText(CNSA_NOTE)).toBeInTheDocument();
    expect(hybrid.getByText("A+")).toBeInTheDocument();

    const classical = rowFor("legacy.example.com:8443");
    expect(classical.getByText("Manual")).toBeInTheDocument();
    expect(classical.getByText("1.2")).toBeInTheDocument();
    expect(classical.getByText("Classical")).toBeInTheDocument();
    expect(
      classical.getByText(/decrypted later by a quantum computer/),
    ).toHaveClass("sr-only");
    expect(classical.getByText("RSA 2048")).toBeInTheDocument();
    expect(classical.queryByText(CNSA_NOTE)).not.toBeInTheDocument();

    const notTested = rowFor("api.example.com:443");
    expect(notTested.getByText("1.3")).toBeInTheDocument();
    expect(notTested.getByText("Not tested")).toBeInTheDocument();

    const never = rowFor("new.example.com:443");
    expect(never.getByText("Never checked")).toBeInTheDocument();

    const pending = rowFor("queued.example.com:9443");
    expect(pending.getByText("Checking")).toBeInTheDocument();
    expect(pending.queryByRole("status")).not.toBeInTheDocument();
    expect(screen.getByText("Checking 1 host")).toHaveAttribute(
      "role",
      "status",
    );
    expect(
      pending.getByRole("button", {
        name: "Check queued.example.com:9443 now",
      }),
    ).toBeDisabled();

    expect(
      rowFor("down.example.com:443").getByText("Unreachable"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/^Classical: the server accepted no ML-KEM hybrid/, {
        selector: "p",
      }),
    ).toBeInTheDocument();
    expect(screen.queryByText(/post-quantum ready/i)).not.toBeInTheDocument();
  });

  it("shows an empty state", async () => {
    mockList.mockResolvedValue({
      endpoints: [],
      summary: {
        total: 0,
        checked: 0,
        postQuantumKeyExchange: 0,
        tls13Only: 0,
        averageScore: null,
      },
    });
    renderView();

    expect(await screen.findByText(/No endpoints yet/)).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /Check all now/ }),
    ).toBeDisabled();
  });

  it("reports a load failure and retries", async () => {
    const user = userEvent.setup();
    mockList.mockRejectedValueOnce(new Error("down"));
    renderView();

    expect(
      await screen.findByText("Could not load endpoints"),
    ).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("www.example.com:443")).toBeInTheDocument();
  });

  it("hides add, remove and check without certificate:deploy", async () => {
    signInWith(READER);
    renderView();

    await screen.findByText("www.example.com:443");
    expect(
      screen.queryByRole("button", { name: /Add host/ }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Check all now/ }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /^Check .* now$/ }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /^Remove / }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole("button", {
        name: "View details for www.example.com:443",
      }),
    ).toBeInTheDocument();
  });

  it("does not load endpoints without certificate read", () => {
    signInWith([]);
    renderView();

    expect(
      screen.getByText(/need permission to view certificates/),
    ).toBeInTheDocument();
    expect(mockList).not.toHaveBeenCalled();
  });

  it("offers remove only for manual hosts and confirms first", async () => {
    const user = userEvent.setup();
    mockDelete.mockResolvedValue(undefined);
    renderView();

    await screen.findByText("www.example.com:443");
    expect(
      screen.queryByRole("button", { name: "Remove www.example.com:443" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Remove down.example.com:443" }),
    ).not.toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: "Remove legacy.example.com:8443" }),
    );
    expect(mockDelete).not.toHaveBeenCalled();
    const confirm = await screen.findByRole("alertdialog");
    expect(
      within(confirm).getByText("Remove legacy.example.com:8443?"),
    ).toBeInTheDocument();
    await user.click(within(confirm).getByRole("button", { name: "Remove" }));

    await waitFor(() =>
      expect(mockDelete).toHaveBeenCalledWith("ept_classical"),
    );
    await waitFor(() =>
      expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument(),
    );
    expect(toast.success).toHaveBeenCalledWith("Host removed");
  });

  it("explains a refused delete of a managed host", async () => {
    const user = userEvent.setup();
    mockDelete.mockRejectedValue(apiError(409, "ENDPOINT_MANAGED"));
    renderView();

    await user.click(
      await screen.findByRole("button", {
        name: "Remove legacy.example.com:8443",
      }),
    );
    await user.click(
      within(await screen.findByRole("alertdialog")).getByRole("button", {
        name: "Remove",
      }),
    );

    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith(
        expect.stringMatching(/comes from a managed certificate/),
      ),
    );
  });

  it("checks one host and all hosts now", async () => {
    const user = userEvent.setup();
    mockCheck.mockResolvedValue({ requestIds: ["etp_1"], queued: 1 });
    renderView();

    await user.click(
      await screen.findByRole("button", {
        name: "Check www.example.com:443 now",
      }),
    );
    await waitFor(() => expect(mockCheck).toHaveBeenCalledWith(["ept_hybrid"]));
    expect(toast.success).toHaveBeenCalledWith("Check queued for 1 host");

    mockCheck.mockResolvedValue({ requestIds: ["etp_2"], queued: 6 });
    await user.click(screen.getByRole("button", { name: /Check all now/ }));
    await waitFor(() => expect(mockCheck).toHaveBeenLastCalledWith(undefined));
    expect(toast.success).toHaveBeenLastCalledWith("Check queued for 6 hosts");
    await waitFor(() => expect(mockList.mock.calls.length).toBeGreaterThan(1));
  });

  it("announces finished checks and explains agent errors", async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValueOnce({ endpoints: [pendingEndpoint] });
    mockList.mockResolvedValue({
      endpoints: [
        {
          ...pendingEndpoint,
          pending: false,
          agentError: "UNKNOWN_MESSAGE_TYPE",
        },
        { ...hybridEndpoint, agentError: "AGENT_ERROR" },
      ],
    });
    mockCheck.mockResolvedValue({ requestIds: ["etp_1"], queued: 1 });
    renderView();

    expect(await screen.findByText("Checking 1 host")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Check all now/ }));

    expect(await screen.findByText("Checks finished")).toHaveAttribute(
      "role",
      "status",
    );
    expect(
      rowFor("queued.example.com:9443").getByText(
        "Update the agent: this version can't run endpoint checks",
      ),
    ).toBeInTheDocument();
    expect(
      rowFor("www.example.com:443").getByText(
        "The agent could not run the last check (AGENT_ERROR)",
      ),
    ).toBeInTheDocument();
  });

  it("says what to do when no agent can run the check", async () => {
    const user = userEvent.setup();
    mockCheck.mockRejectedValue(apiError(409, "NO_AGENT"));
    renderView();

    await screen.findByText("www.example.com:443");
    await user.click(screen.getByRole("button", { name: /Check all now/ }));

    expect(
      await screen.findByText("No agent can run the check"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Start an agent for this organization/),
    ).toBeInTheDocument();
    expect(toast.error).not.toHaveBeenCalled();
  });

  it("says to start or reconnect the agent when none was seen recently", async () => {
    const user = userEvent.setup();
    mockCheck.mockRejectedValue(apiError(409, "AGENT_OFFLINE"));
    renderView();

    await user.click(
      await screen.findByRole("button", {
        name: "Check www.example.com:443 now",
      }),
    );

    expect(
      await screen.findByText("No agent is connected"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Start the agent or reconnect it, then try again/),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("No agent can run the check"),
    ).not.toBeInTheDocument();
    expect(toast.error).not.toHaveBeenCalled();
  });

  it("toasts other check failures", async () => {
    const user = userEvent.setup();
    mockCheck.mockRejectedValue(new Error("Gateway timeout"));
    renderView();

    await user.click(
      await screen.findByRole("button", {
        name: "Check www.example.com:443 now",
      }),
    );
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith("Gateway timeout"),
    );
    expect(
      screen.queryByText("No agent can run the check"),
    ).not.toBeInTheDocument();
  });

  describe("add host", () => {
    async function openDialog() {
      const user = userEvent.setup();
      renderView();
      await user.click(await screen.findByRole("button", { name: /Add host/ }));
      const dialog = await screen.findByRole("dialog");
      return { user, dialog: within(dialog) };
    }

    it("validates before sending and defaults the port to 443", async () => {
      const { user, dialog } = await openDialog();
      expect(dialog.getByLabelText("Port")).toHaveValue("443");

      await user.click(dialog.getByRole("button", { name: "Add host" }));
      expect(
        dialog.getByText("Enter a host name or IP address."),
      ).toBeInTheDocument();

      await user.type(dialog.getByLabelText("Host"), "https://example.com");
      await user.clear(dialog.getByLabelText("Port"));
      await user.type(dialog.getByLabelText("Port"), "70000");
      await user.click(dialog.getByRole("button", { name: "Add host" }));
      expect(
        dialog.getByText("Enter only the host, without https:// or a path."),
      ).toBeInTheDocument();
      expect(
        dialog.getByText("Enter a port from 1 to 65535."),
      ).toBeInTheDocument();
      expect(mockAdd).not.toHaveBeenCalled();
    });

    it("adds a valid host and closes", async () => {
      mockAdd.mockResolvedValue({
        ...endpointList.endpoints[3],
        host: "intranet.example.com",
        port: 8443,
      });
      const { user, dialog } = await openDialog();

      await user.type(dialog.getByLabelText("Host"), " Intranet.Example.com ");
      await user.clear(dialog.getByLabelText("Port"));
      await user.type(dialog.getByLabelText("Port"), "8443");
      await user.click(dialog.getByRole("button", { name: "Add host" }));

      await waitFor(() =>
        expect(mockAdd).toHaveBeenCalledWith({
          host: "intranet.example.com",
          port: 8443,
        }),
      );
      await waitFor(() =>
        expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
      );
      expect(toast.success).toHaveBeenCalledWith(
        "Added intranet.example.com:8443",
      );
    });

    it.each([
      ["ENDPOINT_EXISTS", 409, "This host and port are already in the list."],
      ["INVALID_ENDPOINT", 400, "The port must be from 1 to 65535."],
    ])("shows %s from the server", async (code, status, message) => {
      mockAdd.mockRejectedValue(apiError(status, code, message));
      const { user, dialog } = await openDialog();

      await user.type(dialog.getByLabelText("Host"), "www.example.com");
      await user.click(dialog.getByRole("button", { name: "Add host" }));

      expect(await dialog.findByText(message)).toBeInTheDocument();
      expect(screen.getByRole("dialog")).toBeInTheDocument();
    });

    it("stays open while the host is being added", async () => {
      mockAdd.mockReturnValue(new Promise(() => {}));
      const { user, dialog } = await openDialog();

      await user.type(dialog.getByLabelText("Host"), "www.example.com");
      await user.click(dialog.getByRole("button", { name: "Add host" }));
      await user.keyboard("{Escape}");

      expect(screen.getByRole("dialog")).toBeInTheDocument();
    });

    it("shows any other failure", async () => {
      mockAdd.mockRejectedValue(new Error("Server unavailable"));
      const { user, dialog } = await openDialog();

      await user.type(dialog.getByLabelText("Host"), "www.example.com");
      await user.click(dialog.getByRole("button", { name: "Add host" }));

      expect(await dialog.findByRole("alert")).toHaveTextContent(
        "Server unavailable",
      );
      await user.click(dialog.getByRole("button", { name: "Cancel" }));
      await waitFor(() =>
        expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
      );
    });
  });

  describe("details", () => {
    it("shows the checks, the chain and the history", async () => {
      const user = userEvent.setup();
      renderView();

      await user.click(
        await screen.findByRole("button", {
          name: "View details for www.example.com:443",
        }),
      );
      const dialog = within(await screen.findByRole("dialog"));
      expect(
        dialog.getByRole("heading", { name: "www.example.com:443" }),
      ).toBeInTheDocument();

      const checks = await dialog.findByRole("list", { name: "Checks" });
      expect(within(checks).getAllByRole("listitem")).toHaveLength(14);
      expect(
        within(checks).getByText("Post-quantum key exchange"),
      ).toBeInTheDocument();
      expect(
        within(checks).getByText("The server accepted X25519MLKEM768."),
      ).toBeInTheDocument();
      expect(within(checks).getByText("Not tested")).toBeInTheDocument();
      expect(within(checks).getByText("No points")).toBeInTheDocument();
      expect(within(checks).getAllByText("5/5").length).toBeGreaterThan(0);

      const chain = dialog.getByRole("list", { name: "Certificate chain" });
      expect(within(chain).getAllByRole("listitem")).toHaveLength(2);
      expect(
        within(chain).getByText("Leaf: CN=www.example.com"),
      ).toBeInTheDocument();
      expect(within(chain).getAllByText("Disallowed 2035")).toHaveLength(2);

      const history = dialog.getByRole("table", { name: "Check history" });
      const rows = within(history).getAllByRole("row");
      expect(rows).toHaveLength(4);
      expect(within(rows[1]).getByText("A+ (95)")).toBeInTheDocument();
      expect(within(rows[1]).getByText("X25519MLKEM768")).toBeInTheDocument();
      expect(within(rows[2]).getByText("Classical")).toBeInTheDocument();
      expect(within(rows[3]).getByText("Unreachable")).toBeInTheDocument();
      expect(dialog.getByText(CNSA_NOTE)).toBeInTheDocument();
      expect(mockGet).toHaveBeenCalledWith("ept_hybrid");
    });

    it("names the other hybrid a server accepted", async () => {
      const user = userEvent.setup();
      mockGet.mockResolvedValue({
        ...hybridDetail,
        lastCheck: {
          ...hybridDetail.lastCheck,
          keyExchange: "SecP256r1MLKEM768",
          postQuantumKeyExchange: false,
        },
        history: [
          {
            ...hybridDetail.history[0],
            keyExchange: "SecP256r1MLKEM768",
            postQuantumKeyExchange: false,
          },
        ],
      });
      renderView();

      await user.click(
        await screen.findByRole("button", {
          name: "View details for www.example.com:443",
        }),
      );
      const dialog = within(await screen.findByRole("dialog"));
      const history = await dialog.findByRole("table", {
        name: "Check history",
      });
      const rows = within(history).getAllByRole("row");
      expect(
        within(rows[1]).getByText("SecP256r1MLKEM768"),
      ).toBeInTheDocument();
      expect(dialog.getAllByText("SecP256r1MLKEM768")).toHaveLength(2);
    });

    it("explains a grade cap and a failed handshake", async () => {
      const user = userEvent.setup();
      mockGet.mockResolvedValue({
        ...endpointList.endpoints[1],
        lastCheck: {
          ...endpointList.endpoints[1].lastCheck,
          outcome: "HANDSHAKE_FAILED",
          errorCode: "LEGACY_TLS_ONLY",
          errorMessage: "The server accepts only TLS 1.0 or 1.1",
        },
        checks: [],
        certificates: [],
        history: [],
      });
      renderView();

      await user.click(
        await screen.findByRole("button", {
          name: "View details for legacy.example.com:8443",
        }),
      );
      const dialog = within(await screen.findByRole("dialog"));
      expect(
        await dialog.findByText(
          "Capped at C: no post-quantum key exchange yet.",
        ),
      ).toBeInTheDocument();
      expect(dialog.getByRole("status")).toHaveTextContent(
        "TLS handshake failed",
      );
      expect(dialog.getByRole("status")).toHaveTextContent(
        "The server accepts only TLS 1.0 or 1.1",
      );
    });

    it("says when a host was never checked", async () => {
      const user = userEvent.setup();
      mockGet.mockResolvedValue({
        ...endpointList.endpoints[3],
        checks: [],
        certificates: [],
        history: [],
      });
      renderView();

      await user.click(
        await screen.findByRole("button", {
          name: "View details for new.example.com:443",
        }),
      );
      expect(
        await screen.findByText("This host has not been checked yet."),
      ).toBeInTheDocument();
    });

    it("reports a detail load failure", async () => {
      const user = userEvent.setup();
      mockGet.mockRejectedValue(new Error("Not found"));
      renderView();

      await user.click(
        await screen.findByRole("button", {
          name: "View details for www.example.com:443",
        }),
      );
      expect(await screen.findByRole("alert")).toHaveTextContent("Not found");
    });
  });
});
