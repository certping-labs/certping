// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { toast } from "sonner";

import { PERMISSIONS } from "@/lib/authz";
import { useAuthStore } from "@/stores/auth-store";
import type {
  CryptoPolicyRule,
  CryptoPolicyViolation,
} from "@/types/crypto-policy";
import { CNSA_PRESET_NOTE, CryptoPolicy } from "./crypto-policy";
import { RULE_KIND_OPTIONS, ruleParams } from "./crypto-policy-format";

const mockListRules = jest.fn();
const mockListViolations = jest.fn();
const mockAdd = jest.fn();
const mockUpdate = jest.fn();
const mockDelete = jest.fn();
const mockPreset = jest.fn();
const mockEvaluate = jest.fn();

jest.mock("@/lib/backend/crypto-policy", () => ({
  listCryptoPolicyRules: (...args: unknown[]) => mockListRules(...args),
  listCryptoPolicyViolations: (...args: unknown[]) =>
    mockListViolations(...args),
  addCryptoPolicyRule: (...args: unknown[]) => mockAdd(...args),
  updateCryptoPolicyRule: (...args: unknown[]) => mockUpdate(...args),
  deleteCryptoPolicyRule: (...args: unknown[]) => mockDelete(...args),
  applyCryptoPolicyPreset: (...args: unknown[]) => mockPreset(...args),
  evaluateCryptoPolicy: (...args: unknown[]) => mockEvaluate(...args),
}));

jest.mock("sonner", () => ({
  toast: { error: jest.fn(), success: jest.fn() },
}));

const RSA_RULE: CryptoPolicyRule = {
  ruleXref: "cpr_aaaaaaaaaaaaaaaaaaaaaaaa",
  kind: "CERT_MIN_KEY_SIZE",
  scope: "CERTIFICATE",
  params: { family: "RSA", minBits: 3072 },
  description: "RSA keys of at least 3072 bits",
  severity: "CRITICAL",
  enabled: true,
  preset: null,
  violations: 2,
};

const CNSA_RULE: CryptoPolicyRule = {
  ruleXref: "cpr_bbbbbbbbbbbbbbbbbbbbbbbb",
  kind: "ENDPOINT_MIN_TLS_VERSION",
  scope: "ENDPOINT",
  params: { minimum: "TLS 1.3" },
  description: "Endpoints use TLS 1.3 or later, and nothing older",
  severity: "WARNING",
  enabled: true,
  preset: "CNSA_2_0",
  violations: 0,
};

const VIOLATION: CryptoPolicyViolation = {
  ruleXref: RSA_RULE.ruleXref,
  ruleDescription: RSA_RULE.description,
  severity: "CRITICAL",
  assetType: "DISCOVERED",
  assetRef: "arn:aws:acm:cert/1",
  assetName: "legacy.example.com",
  detail: "RSA 2048-bit key",
  firstSeenAt: "2026-12-10T10:00:03Z",
};

function page(content: CryptoPolicyViolation[]) {
  return {
    content,
    totalElements: content.length,
    totalPages: 1,
    size: 25,
    number: 0,
    numberOfElements: content.length,
    first: true,
    last: true,
    empty: content.length === 0,
  };
}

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

function renderView() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <CryptoPolicy />
    </QueryClientProvider>,
  );
}

const READER = [PERMISSIONS.certificatesView];
const ADMIN = [PERMISSIONS.certificatesView, PERMISSIONS.organizationManage];

describe("CryptoPolicy", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockListRules.mockResolvedValue({ rules: [RSA_RULE, CNSA_RULE] });
    mockListViolations.mockResolvedValue(page([VIOLATION]));
    signInWith(ADMIN);
  });

  it("lists rules and violations by asset, and narrows to one rule", async () => {
    renderView();

    const rsaRow = within(
      (await screen.findAllByText(RSA_RULE.description))[0].closest("tr")!,
    );
    expect(rsaRow.getByText("Certificates")).toBeInTheDocument();
    expect(rsaRow.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("CNSA 2.0")).toBeInTheDocument();
    expect(screen.getByText(CNSA_PRESET_NOTE)).toBeInTheDocument();

    const violation = within(
      (await screen.findByText("legacy.example.com")).closest("tr")!,
    );
    expect(violation.getByText("Discovered certificate")).toBeInTheDocument();
    expect(violation.getByText("RSA 2048-bit key")).toBeInTheDocument();
    expect(mockListViolations).toHaveBeenLastCalledWith({
      ruleXref: undefined,
      page: 0,
      size: 25,
    });

    await userEvent.click(
      rsaRow.getByRole("button", {
        name: `Show the 2 violations of ${RSA_RULE.description}`,
      }),
    );

    await waitFor(() =>
      expect(mockListViolations).toHaveBeenLastCalledWith({
        ruleXref: RSA_RULE.ruleXref,
        page: 0,
        size: 25,
      }),
    );
    expect(
      screen.getByText(`Violations of "${RSA_RULE.description}"`),
    ).toBeInTheDocument();
  });

  it("adds the CNSA 2.0 rules and turns a rule off", async () => {
    mockPreset.mockResolvedValue({ added: 6, rules: [] });
    mockUpdate.mockResolvedValue({ ...RSA_RULE, enabled: false });
    renderView();
    await screen.findAllByText(RSA_RULE.description);

    await userEvent.click(
      screen.getByRole("button", { name: "Add CNSA 2.0 rules" }),
    );
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith("Added 6 CNSA 2.0 rules"),
    );
    expect(mockPreset).toHaveBeenCalledWith("CNSA_2_0");

    await userEvent.click(
      screen.getByRole("switch", {
        name: `Turn off ${RSA_RULE.description}`,
      }),
    );
    await waitFor(() =>
      expect(mockUpdate).toHaveBeenCalledWith(RSA_RULE.ruleXref, {
        enabled: false,
      }),
    );
  });

  it("evaluates now and says when another evaluation was running", async () => {
    mockEvaluate.mockResolvedValue({
      ran: false,
      newViolations: 0,
      openViolations: 1,
    });
    renderView();
    await screen.findAllByText(RSA_RULE.description);

    await userEvent.click(screen.getByRole("button", { name: "Evaluate now" }));
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith(
        "An evaluation is already running",
      ),
    );
  });

  it("adds a minimum RSA key size rule", async () => {
    mockAdd.mockResolvedValue(RSA_RULE);
    renderView();
    await screen.findAllByText(RSA_RULE.description);

    await userEvent.click(screen.getByRole("button", { name: "Add rule" }));
    const dialog = within(await screen.findByRole("dialog"));
    await userEvent.clear(dialog.getByLabelText("Minimum bits"));
    await userEvent.type(dialog.getByLabelText("Minimum bits"), "4096");
    await userEvent.click(dialog.getByRole("button", { name: "Add rule" }));

    await waitFor(() =>
      expect(mockAdd).toHaveBeenCalledWith({
        kind: "CERT_MIN_KEY_SIZE",
        params: { family: "RSA", minBits: 4096 },
        severity: "WARNING",
      }),
    );
  });

  it("lets a member without organization:manage read but not change", async () => {
    signInWith(READER);
    renderView();
    await screen.findAllByText(RSA_RULE.description);

    expect(
      screen.queryByRole("button", { name: "Add rule" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Add CNSA 2.0 rules" }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole("switch", { name: `Turn off ${RSA_RULE.description}` }),
    ).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Evaluate now" }),
    ).not.toBeInTheDocument();
  });

  it("needs certificate:read to see the policy", () => {
    signInWith([]);
    renderView();

    expect(
      screen.getByText(
        "You need permission to view certificates to see the crypto policy.",
      ),
    ).toBeInTheDocument();
    expect(mockListRules).not.toHaveBeenCalled();
  });
});

describe("ruleParams", () => {
  const option = (kind: string) =>
    RULE_KIND_OPTIONS.find((o) => o.kind === kind)!;
  const values = { family: "RSA" as const, minBits: "", list: "", choice: "" };

  it("builds the params each kind reads", () => {
    expect(
      ruleParams(option("CERT_MIN_KEY_SIZE"), { ...values, minBits: "3072" }),
    ).toEqual({ params: { family: "RSA", minBits: 3072 } });
    expect(
      ruleParams(option("CERT_ALLOWED_SIGNATURE_HASHES"), {
        ...values,
        list: " SHA-384, ,SHA-512 ",
      }),
    ).toEqual({ params: { values: ["SHA-384", "SHA-512"] } });
    expect(ruleParams(option("ENDPOINT_MIN_GRADE"), values)).toEqual({
      params: { minimum: "A" },
    });
  });

  it("refuses an empty list or a size that is not a number", () => {
    expect(
      ruleParams(option("CERT_MIN_KEY_SIZE"), { ...values, minBits: "big" }),
    ).toEqual({ error: "Enter the minimum key size in bits." });
    expect(ruleParams(option("CERT_ALLOWED_KEY_ALGORITHMS"), values)).toEqual({
      error: "List at least one value.",
    });
  });
});
