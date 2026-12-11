// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import {
  checkName,
  cnsaNote,
  gradeCapText,
  keyExchangeKind,
  keyLabel,
  tlsLabel,
  endpointLabel,
  validateEndpointInput,
} from "./endpoint-format";
import {
  classicalEndpoint,
  completedCheck,
  notTestedEndpoint,
  unreachableEndpoint,
} from "@/test/fixtures/pqc-endpoints";

describe("endpoint format", () => {
  it("labels the TLS version, with 1.3 only when older versions are refused", () => {
    expect(tlsLabel(completedCheck)).toBe("1.3 only");
    expect(tlsLabel({ ...completedCheck, tls13Only: null })).toBe("1.3");
    expect(tlsLabel(classicalEndpoint.lastCheck)).toBe("1.2");
    expect(tlsLabel(unreachableEndpoint.lastCheck)).toBeNull();
    expect(tlsLabel(null)).toBeNull();
  });

  it("tells hybrid, classical and untested key exchange apart", () => {
    expect(keyExchangeKind(completedCheck)).toBe("hybrid");
    expect(keyExchangeKind(classicalEndpoint.lastCheck)).toBe("classical");
    expect(keyExchangeKind(notTestedEndpoint.lastCheck)).toBe("not-tested");
    expect(keyExchangeKind(unreachableEndpoint.lastCheck)).toBe("not-tested");
    expect(keyExchangeKind(null)).toBe("not-tested");
  });

  it("names keys by curve, by size, or by algorithm alone", () => {
    expect(
      keyLabel({ keyAlgorithm: "ECDSA", keyBits: 384, curve: "P-384" }),
    ).toBe("ECDSA P-384");
    expect(keyLabel({ keyAlgorithm: "RSA", keyBits: 3072, curve: null })).toBe(
      "RSA 3072",
    );
    expect(
      keyLabel({ keyAlgorithm: "ED25519", keyBits: 256, curve: null }),
    ).toBe("Ed25519");
    expect(keyLabel({ keyAlgorithm: null, keyBits: null, curve: null })).toBe(
      "Unknown key",
    );
  });

  it("shows the CNSA note only for interim keys", () => {
    expect(cnsaNote(completedCheck.certificate)).toMatch(/CNSA 1\.0/);
    expect(
      cnsaNote(classicalEndpoint.lastCheck?.certificate ?? null),
    ).toBeNull();
    expect(cnsaNote(null)).toBeNull();
  });

  it("explains a grade cap, falling back for an unknown cap", () => {
    expect(gradeCapText("C", "NO_PQ_KEY_EXCHANGE")).toBe(
      "Capped at C: no post-quantum key exchange yet.",
    );
    expect(gradeCapText("B", "SOMETHING_NEW")).toBe(
      "Capped at B: one failed check limits the grade.",
    );
    expect(gradeCapText("A", "CHAIN_TRUNCATED")).toBe(
      "Capped at A: the server does not send the full chain.",
    );
    expect(gradeCapText("A", null)).toBeNull();
  });

  it("names known checks and humanizes unknown ones", () => {
    expect(checkName("PQ_KEY_EXCHANGE")).toBe("Post-quantum key exchange");
    expect(checkName("NEW_CHECK")).toBe("New check");
  });

  it("brackets an IPv6 host in its label", () => {
    expect(endpointLabel({ host: "fd00::1", port: 8443 })).toBe(
      "[fd00::1]:8443",
    );
    expect(endpointLabel({ host: "example.com", port: 443 })).toBe(
      "example.com:443",
    );
  });

  describe("validateEndpointInput", () => {
    it.each([
      ["App.Example.com ", "", { host: "app.example.com", port: 443 }],
      ["10.0.0.5", "8443", { host: "10.0.0.5", port: 8443 }],
      ["[2001:db8::1]", "443", { host: "2001:db8::1", port: 443 }],
      ["intranet", "65535", { host: "intranet", port: 65535 }],
      ["bücher.example", "", { host: "bücher.example", port: 443 }],
      ["app.example.com:8443", "443", { host: "app.example.com", port: 8443 }],
      ["[::1]:8443", "", { host: "::1", port: 8443 }],
    ])("accepts %s:%s", (host, port, expected) => {
      expect(validateEndpointInput(host, port)).toEqual({ value: expected });
    });

    it.each([
      ["", "443", "Enter a host name or IP address."],
      [
        "https://example.com",
        "443",
        "Enter only the host, without https:// or a path.",
      ],
      [
        "example.com/path",
        "443",
        "Enter only the host, without https:// or a path.",
      ],
      [
        "*.example.com",
        "443",
        "Wildcard names cannot be checked. Enter one host.",
      ],
      ["a".repeat(254), "443", "The host name is too long."],
      ["bad host", "443", "This is not a valid host name or IP address."],
      ["fe80:zz::1", "443", "This is not a valid host name or IP address."],
    ])("rejects host %s", (host, port, message) => {
      expect(validateEndpointInput(host, port)).toEqual({
        errors: { host: message },
      });
    });

    it("rejects a port in the host that differs from the port field", () => {
      expect(validateEndpointInput("app.example.com:8443", "9443")).toEqual({
        errors: { port: "The host says port 8443. Use one port." },
      });
    });

    it.each(["0", "65536", "44.3", "abc", "-1"])("rejects port %s", (port) => {
      expect(validateEndpointInput("example.com", port)).toEqual({
        errors: { port: "Enter a port from 1 to 65535." },
      });
    });
  });
});
