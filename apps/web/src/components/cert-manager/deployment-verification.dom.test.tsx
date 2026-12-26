// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React, { useState } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { AxiosError, type AxiosResponse } from "axios";

import { DeploymentVerificationCard } from "@/components/cert-manager/deployment-verification-card";
import {
  DeploymentVerificationEditor,
  SavedDeploymentVerificationEditor,
} from "@/components/cert-manager/deployment-verification-editor";
import {
  toVerificationInput,
  type VerificationDraft,
} from "@/lib/cert-manager/deployment-verification";

const mockSaved = jest.fn();
jest.mock("@/hooks/deployments", () => ({
  useDeploymentCredentialConfig: (...args: unknown[]) => mockSaved(...args),
}));

const changed = jest.fn<void, [VerificationDraft]>();

function Editor({ certificateXref }: { certificateXref?: string }) {
  const [draft, setDraft] = useState<VerificationDraft>();
  const onChange = (next: VerificationDraft) => {
    changed(next);
    setDraft(next);
  };
  return certificateXref ? (
    <SavedDeploymentVerificationEditor
      certificateXref={certificateXref}
      credentialXref="cred-1"
      draft={draft}
      onChange={onChange}
    />
  ) : (
    <DeploymentVerificationEditor draft={draft} onChange={onChange} />
  );
}

describe("DeploymentVerificationEditor", () => {
  beforeEach(() => {
    changed.mockReset();
    mockSaved.mockReset().mockReturnValue({ isLoading: false });
  });

  it("is off by default and collects an endpoint once turned on", () => {
    render(<Editor />);
    expect(screen.queryByLabelText("Host")).toBeNull();

    fireEvent.click(
      screen.getByLabelText("Check the endpoint after each deployment"),
    );
    fireEvent.change(screen.getByLabelText("Host"), {
      target: { value: "www.example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add endpoint" }));

    expect(screen.getAllByLabelText("Host")).toHaveLength(2);
    expect(toVerificationInput(changed.mock.lastCall![0])).toEqual({
      endpoints: [{ host: "www.example.com", port: 443 }],
      retryMinutes: 10,
    });
  });

  it("shows the saved setting without reporting a change", () => {
    mockSaved.mockReturnValue({
      isLoading: false,
      data: {
        verification: {
          endpoints: [{ host: "10.0.0.5", port: 8443 }],
          retryMinutes: 5,
        },
      },
    });
    render(<Editor certificateXref="cert-1" />);

    expect(mockSaved).toHaveBeenCalledWith("cert-1", "cred-1");
    expect(screen.getByLabelText("Host")).toHaveValue("10.0.0.5");
    expect(screen.getByLabelText("Keep checking for")).toHaveValue("5");
    expect(changed).not.toHaveBeenCalled();
  });

  const failedWith = (status: number) => ({
    isLoading: false,
    error: new AxiosError("failed", undefined, undefined, undefined, {
      status,
    } as AxiosResponse),
  });

  it.each([403, 500])(
    "cannot be changed when the saved setting fails to load with %i",
    (status) => {
      mockSaved.mockReturnValue(failedWith(status));
      render(<Editor certificateXref="cert-1" />);

      expect(screen.getByRole("alert")).toHaveTextContent(
        /could not be loaded/,
      );
      expect(
        screen.getByLabelText("Check the endpoint after each deployment"),
      ).toBeDisabled();
    },
  );

  it("is off, and can be turned on, when the target has no saved config", () => {
    mockSaved.mockReturnValue(failedWith(404));
    render(<Editor certificateXref="cert-1" />);

    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(
      screen.getByLabelText("Check the endpoint after each deployment"),
    );
    expect(screen.getByLabelText("Host")).toBeInTheDocument();
  });
});

describe("DeploymentVerificationCard", () => {
  it("says that the deployment is done but the endpoint did not switch", () => {
    render(
      <DeploymentVerificationCard
        verification={{
          status: "OTHER_CERTIFICATE",
          attempts: 4,
          lastCheckedAt: "2026-12-01T10:00:00Z",
          retryUntil: "2026-12-01T10:00:00Z",
          completedAt: "2026-12-01T10:00:01Z",
          userMessage: "The endpoint still serves a different certificate.",
          endpoints: [
            {
              host: "www.example.com",
              port: 443,
              serverName: null,
              status: "OTHER_CERTIFICATE",
              checkedAt: "2026-12-01T10:00:00Z",
              servedExpiresAt: "2026-12-05T10:00:00Z",
              userMessage: "The endpoint still serves a different certificate.",
            },
          ],
        }}
      />,
    );

    expect(
      screen.getByText(/The certificate was deployed, but/),
    ).toBeInTheDocument();
    expect(screen.getByText("www.example.com:443")).toBeInTheDocument();
    expect(screen.getAllByText("Other certificate served")).toHaveLength(2);
    expect(
      screen.getAllByText("The endpoint still serves a different certificate."),
    ).toHaveLength(1);
  });
});
