// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";

import { KubernetesNsMapEditor } from "./kubernetes-ns-map-editor";

function renderEditor(
  overrides: Partial<React.ComponentProps<typeof KubernetesNsMapEditor>> = {},
) {
  const props = {
    allNamespacesSecret: "example-tls",
    allowTakeover: false,
    mapMode: "explicit" as const,
    onAllNamespacesSecretChange: jest.fn(),
    onAllowTakeoverChange: jest.fn(),
    onMapModeChange: jest.fn(),
    onPairChange: jest.fn(),
    pairs: [{ namespace: "dev", secretName: "example-tls" }],
    supportsAllNamespaces: true,
    ...overrides,
  };
  render(<KubernetesNsMapEditor {...props} />);
  return props;
}

describe("KubernetesNsMapEditor", () => {
  it("warns that all namespaces copies the private key everywhere", () => {
    renderEditor({ mapMode: "all_namespaces" });
    expect(screen.getByRole("note")).toHaveTextContent(
      "copies the private key into every namespace",
    );
  });

  it("shows no such warning for a list of namespaces", () => {
    renderEditor();
    expect(screen.queryByRole("note")).toBeNull();
  });

  it("leaves takeover off until it is chosen", () => {
    const props = renderEditor();
    const takeover = screen.getByRole("checkbox", {
      name: "Replace Secrets that CertPing does not manage",
    });
    expect(takeover).not.toBeChecked();
    fireEvent.click(takeover);
    expect(props.onAllowTakeoverChange).toHaveBeenCalledWith(true);
  });
});
