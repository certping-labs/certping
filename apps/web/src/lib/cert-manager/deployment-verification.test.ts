// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import {
  formatVerificationStatus,
  toVerificationDraft,
  toVerificationInput,
  withVerifications,
  type VerificationDraft,
} from "@/lib/cert-manager/deployment-verification";

const draft = (change: Partial<VerificationDraft> = {}): VerificationDraft => ({
  enabled: true,
  endpoints: [{ host: " www.example.com ", port: "8443", serverName: "" }],
  retryMinutes: "15",
  ...change,
});

describe("deployment verification", () => {
  it("is off until endpoints are saved, and shows the saved ones", () => {
    expect(toVerificationDraft(null).enabled).toBe(false);
    const saved = {
      endpoints: [
        { host: "10.0.0.5", port: 443, serverName: "app.example.com" },
      ],
      retryMinutes: 5,
    };
    expect(toVerificationInput(toVerificationDraft(saved))).toEqual(saved);
  });

  it("sends trimmed values, and no endpoints when turned off", () => {
    expect(toVerificationInput(draft())).toEqual({
      endpoints: [{ host: "www.example.com", port: 8443 }],
      retryMinutes: 15,
    });
    expect(toVerificationInput(draft({ enabled: false }))).toEqual({
      endpoints: [],
    });
  });

  it.each([
    [{ endpoints: [] }, "at least one endpoint"],
    [
      { endpoints: [{ host: "", port: "443", serverName: "a.example.com" }] },
      "Enter the host",
    ],
    [
      { endpoints: [{ host: "a.example.com", port: "0", serverName: "" }] },
      "port must be",
    ],
    [{ retryMinutes: "1441" }, "1 to 1440"],
    [{ retryMinutes: "1.5" }, "1 to 1440"],
  ])("refuses %j", (change, message) => {
    expect(() => toVerificationInput(draft(change))).toThrow(message);
  });

  it("adds only changed checks, and only of selected targets", () => {
    const configs = [
      { credentialXref: "a", targets: { certificateName: "x" } },
      { credentialXref: "b" },
    ];
    const verification = toVerificationInput(draft());
    expect(
      withVerifications(configs, "credentialXref", ["a", "b", "c"], {
        a: draft(),
        c: draft(),
        removed: draft(),
      }),
    ).toEqual([
      { ...configs[0], verification },
      { credentialXref: "b" },
      { credentialXref: "c", verification },
    ]);
  });

  it("names every state in plain words", () => {
    expect(formatVerificationStatus("OTHER_CERTIFICATE")).toBe(
      "Other certificate served",
    );
    expect(formatVerificationStatus("NOT_CHECKED")).toBe(
      "Could not be checked",
    );
  });
});
