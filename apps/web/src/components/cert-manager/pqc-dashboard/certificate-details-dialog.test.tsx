// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";
import { render, screen } from "@testing-library/react";

import type { PqcReadinessCertificate } from "@/types/cbom-pqc";
import { CertificateDetailsDialog } from "./certificate-details-dialog";

const CERTIFICATE: PqcReadinessCertificate = {
  certificateId: null,
  certificateXref: "cert-1",
  commonName: "api.example.com",
  keyAlgorithm: "RSA",
  keySize: 2048,
  curve: "",
  signatureAlgorithm: "SHA256withRSA",
  quantumStatus: "DEPRECATED_2030",
  hndlRisk: "HIGH",
  deprecationYear: 2030,
  disallowedYear: 2035,
  complianceRef: "NIST IR 8547",
  remediationAdvice: "Key-exchange fix. Move key establishment to ML-KEM.",
  source: "MANAGED",
  action: {
    kind: "MIGRATE_KEY_EXCHANGE",
    priority: "HIGH",
    deadline: "2030-12-31",
    deadlineReference: "NIST IR 8547: deprecated after 2030",
    federalDeadline: "2030-12-31",
    federalReference:
      "OMB M-26-15: post-quantum key establishment for high-value assets",
  },
};

describe("CertificateDetailsDialog", () => {
  it("shows the key's and the issuer signature's status separately", () => {
    render(
      <CertificateDetailsDialog
        certificate={{
          ...CERTIFICATE,
          keyAlgorithm: "ML-DSA-65",
          keySize: null,
          keyStatus: "PQC_COMPLIANT",
          signatureStatus: "DEPRECATED_2030",
        }}
        onOpenChange={jest.fn()}
      />,
    );

    expect(screen.getByText("Public key").nextSibling).toHaveTextContent(
      "PQC compliant",
    );
    expect(screen.getByText("Issuer signature").nextSibling).toHaveTextContent(
      "Deprecated 2030",
    );
  });

  it("says once that an algorithm is not recorded", () => {
    render(
      <CertificateDetailsDialog
        certificate={{
          ...CERTIFICATE,
          keyAlgorithm: "",
          keySize: null,
          keyStatus: "UNKNOWN",
          signatureAlgorithm: "",
          signatureStatus: "UNKNOWN",
        }}
        onOpenChange={jest.fn()}
      />,
    );

    for (const label of ["Public key", "Issuer signature"]) {
      expect(screen.getByText(label).nextSibling?.textContent).toBe(
        "Not recordedUnknown",
      );
    }
  });

  it("shows the certificate's action, priority and both deadlines", () => {
    render(
      <CertificateDetailsDialog
        certificate={CERTIFICATE}
        onOpenChange={jest.fn()}
      />,
    );

    expect(
      screen.getByText("Key-exchange fix · high priority"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("NIST IR 8547 deadline").nextSibling,
    ).toHaveTextContent("2030-12-31");
    expect(
      screen.getByText(/OMB M-26-15: post-quantum key establishment/),
    ).toBeInTheDocument();
  });

  it("names a signature-only certificate's fix and its 2031 federal deadline", () => {
    render(
      <CertificateDetailsDialog
        certificate={{
          ...CERTIFICATE,
          hndlRisk: "LOW",
          action: {
            kind: "MIGRATE_SIGNATURE",
            priority: "MEDIUM",
            deadline: "2030-12-31",
            deadlineReference: "NIST IR 8547: deprecated after 2030",
            federalDeadline: "2031-12-31",
            federalReference:
              "OMB M-26-15 Phase 4: post-quantum signatures in 2031",
          },
        }}
        onOpenChange={jest.fn()}
      />,
    );

    expect(
      screen.getByText("Certificate signature fix · medium priority"),
    ).toBeInTheDocument();
    expect(screen.getByText(/^2031-12-31/)).toBeInTheDocument();
  });

  it("leaves the action out for a server that does not send one", () => {
    render(
      <CertificateDetailsDialog
        certificate={{ ...CERTIFICATE, action: undefined, source: "IOT" }}
        onOpenChange={jest.fn()}
      />,
    );

    expect(screen.queryByText("NIST IR 8547 deadline")).not.toBeInTheDocument();
    expect(screen.getByText("IoT device certificate")).toBeInTheDocument();
  });
});
