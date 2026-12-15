// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { toast } from "sonner";

import { CertificateKeyTypeCard } from "@/components/settings/organizations/certificate-key-type-card";
import { useUpdateOrganization } from "@/hooks/organizations";

jest.mock("@/hooks/organizations", () => ({
  useUpdateOrganization: jest.fn(),
  getApiErrorMessage: (_error: unknown, fallback: string) => fallback,
}));

jest.mock("sonner", () => ({
  toast: { success: jest.fn(), error: jest.fn() },
}));

const mockedUpdate = useUpdateOrganization as jest.Mock;

describe("CertificateKeyTypeCard", () => {
  let mutateAsync: jest.Mock;

  beforeEach(() => {
    jest.clearAllMocks();
    mutateAsync = jest.fn().mockResolvedValue({});
    mockedUpdate.mockReturnValue({ mutateAsync, isPending: false });
  });

  it("shows ECDSA P-256 when the organization has no key type yet", () => {
    render(<CertificateKeyTypeCard organizationId="7" canManage={false} />);

    expect(screen.getByText("ECDSA P-256")).toBeInTheDocument();
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
    expect(
      screen.getByText(/Agents older than this release keep issuing RSA 2048/),
    ).toBeInTheDocument();
    expect(screen.getByText(/except Azure Front Door/)).toBeInTheDocument();
    expect(
      screen.getByText(
        /already deployed to AWS ACM, ELB, CloudFront or API Gateway/,
      ),
    ).toBeInTheDocument();
  });

  it("names the targets RSA 3072 does not work with", () => {
    render(
      <CertificateKeyTypeCard
        organizationId="7"
        keyType="RSA_3072"
        canManage={false}
      />,
    );

    expect(
      screen.getByText(/except global Google Cloud load balancers/),
    ).toBeInTheDocument();
  });

  it("saves the chosen key type and refreshes the organization", async () => {
    const onSaved = jest.fn().mockResolvedValue(undefined);
    const user = userEvent.setup();
    render(
      <CertificateKeyTypeCard
        organizationId="7"
        keyType="ECDSA_P256"
        canManage
        onSaved={onSaved}
      />,
    );

    await user.click(
      screen.getByRole("combobox", { name: "Certificate key type" }),
    );
    await user.click(await screen.findByRole("option", { name: "RSA 3072" }));

    await waitFor(() =>
      expect(mutateAsync).toHaveBeenCalledWith({
        organizationId: "7",
        payload: { issuanceKeyType: "RSA_3072" },
      }),
    );
    expect(onSaved).toHaveBeenCalled();
    expect(toast.success).toHaveBeenCalledWith("Certificate key type saved");
  });

  it("does not offer RSA 2048", async () => {
    const user = userEvent.setup();
    render(<CertificateKeyTypeCard organizationId="7" canManage />);

    await user.click(
      screen.getByRole("combobox", { name: "Certificate key type" }),
    );

    expect(await screen.findAllByRole("option")).toHaveLength(2);
    expect(screen.queryByRole("option", { name: /2048/ })).toBeNull();
  });

  it("reports a failed save", async () => {
    mutateAsync.mockRejectedValue(new Error("boom"));
    const user = userEvent.setup();
    render(
      <CertificateKeyTypeCard
        organizationId="7"
        keyType="RSA_3072"
        canManage
      />,
    );

    await user.click(
      screen.getByRole("combobox", { name: "Certificate key type" }),
    );
    await user.click(
      await screen.findByRole("option", { name: "ECDSA P-256" }),
    );

    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith(
        "Failed to save the certificate key type",
      ),
    );
  });
});
