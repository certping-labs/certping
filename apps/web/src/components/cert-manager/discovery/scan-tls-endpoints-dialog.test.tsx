// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { createDiscoveryCredentialReference } from "@/lib/backend/credentials";

import {
  ScanTlsEndpointsDialog,
  buildTlsEndpointsConfig,
} from "./scan-tls-endpoints-dialog";

const triggerDiscovery = jest.fn();
jest.mock("@/hooks/discovery", () => ({
  useTriggerDiscovery: () => ({ mutateAsync: triggerDiscovery }),
}));
jest.mock("@/lib/backend/credentials", () => ({
  createDiscoveryCredentialReference: jest.fn(),
}));

const createCredential = jest.mocked(createDiscoveryCredentialReference);

function renderDialog() {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ScanTlsEndpointsDialog open onOpenChange={jest.fn()} />
    </QueryClientProvider>,
  );
}

describe("buildTlsEndpointsConfig", () => {
  it("splits targets and ports, and leaves out empty port lists", () => {
    expect(
      buildTlsEndpointsConfig({
        name: "Office",
        targets: "www.example.com\n10.0.1.0/28, 10.0.2.5",
        tlsPorts: "443 8443",
        smtpPorts: "",
        imapPorts: "143",
        approved: true,
      }),
    ).toEqual({
      targets: ["www.example.com", "10.0.1.0/28", "10.0.2.5"],
      tlsPorts: [443, 8443],
      imapPorts: [143],
      activeScanApproved: true,
    });
  });
});

describe("ScanTlsEndpointsDialog", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    createCredential.mockResolvedValue({
      credentialXref: "cred-tls",
    } as Awaited<ReturnType<typeof createDiscoveryCredentialReference>>);
    triggerDiscovery.mockResolvedValue({});
  });

  it("scans only after the user confirms they may scan the targets", async () => {
    const user = userEvent.setup();
    renderDialog();
    const save = screen.getByRole("button", { name: "Save and scan" });

    await user.type(screen.getByLabelText("Hosts or ranges"), "10.0.1.0/28");
    expect(save).toBeDisabled();

    await user.click(
      screen.getByRole("checkbox", { name: /allowed to scan these targets/ }),
    );
    expect(save).toBeEnabled();
    await user.click(save);

    await waitFor(() =>
      expect(triggerDiscovery).toHaveBeenCalledWith({
        targetType: "TLS_ENDPOINTS",
        credentialXref: "cred-tls",
      }),
    );
    expect(createCredential).toHaveBeenCalledWith({
      provider: "TLS_ENDPOINTS",
      description: "TLS endpoints",
      configJson: {
        targets: ["10.0.1.0/28"],
        tlsPorts: [443],
        activeScanApproved: true,
      },
    });
  });

  it("does not send something that is not a port", async () => {
    const user = userEvent.setup();
    renderDialog();

    await user.type(screen.getByLabelText("Hosts or ranges"), "10.0.1.5");
    await user.click(screen.getByRole("checkbox"));
    await user.type(screen.getByLabelText("SMTP ports"), "smtp");

    expect(
      screen.getByText("Ports are numbers from 1 to 65535."),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Save and scan" }),
    ).toBeDisabled();
  });
});
