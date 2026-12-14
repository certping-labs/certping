// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import {
  buildAlgorithmGroups,
  buildStatusBreakdown,
} from "@/components/cert-manager/pqc-dashboard/pqc-dashboard-model";
import type { PqcAlgorithmGroup } from "@/types/cbom-pqc";

const rsa4096: PqcAlgorithmGroup = {
  publicKeyAlgorithm: "RSA",
  keySize: 4096,
  curve: null,
  quantumStatus: "DISALLOWED_2035",
  deprecationYear: null,
  disallowedYear: 2035,
  certificates: 3,
};

describe("PQC dashboard model", () => {
  it("groups algorithms and keeps the earliest, most urgent milestone", () => {
    const groups = buildAlgorithmGroups([
      rsa4096,
      {
        ...rsa4096,
        keySize: 2048,
        quantumStatus: "DEPRECATED_2030",
        deprecationYear: 2030,
        certificates: 2,
      },
      {
        publicKeyAlgorithm: "ML-KEM",
        keySize: null,
        curve: "ML-KEM-768",
        quantumStatus: "PQC_COMPLIANT",
        deprecationYear: null,
        disallowedYear: null,
        certificates: 1,
      },
      {
        publicKeyAlgorithm: "EC",
        keySize: 256,
        curve: "prime256v1",
        quantumStatus: "DISALLOWED_2035",
        deprecationYear: null,
        disallowedYear: 2035,
        certificates: 4,
      },
      {
        publicKeyAlgorithm: null,
        keySize: null,
        curve: null,
        quantumStatus: "UNKNOWN",
        deprecationYear: null,
        disallowedYear: null,
        certificates: 1,
      },
    ]);

    expect(groups).toEqual([
      expect.objectContaining({
        algorithm: "ML-KEM",
        count: 1,
        keyDetails: "ML-KEM-768",
        quantumStatus: "PQC_COMPLIANT",
      }),
      expect.objectContaining({
        algorithm: "RSA",
        count: 5,
        deprecationYear: 2030,
        disallowedYear: 2035,
        keyDetails: "4096-bit, 2048-bit",
        quantumStatus: "DEPRECATED_2030",
      }),
      expect.objectContaining({
        algorithm: "ECDSA",
        count: 4,
        keyDetails: "prime256v1",
      }),
      expect.objectContaining({
        algorithm: "Unknown algorithm",
        keyDetails: "Key metadata unavailable",
        quantumStatus: "UNKNOWN",
      }),
    ]);
  });

  it("builds percentage breakdowns for the algorithm status chart", () => {
    const summary = {
      totalCertificates: 10,
      pqcCompliant: 4,
      deprecated2030: 3,
      disallowed2035: 2,
      unknown: 1,
      highHndlRisk: 2,
      disallowedNow: 0,
      hybridComposite: 0,
      pqcDraft: 0,
    };

    expect(buildStatusBreakdown(summary)).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: "Deprecated 2030", percentage: 30 }),
      ]),
    );
    expect(
      buildStatusBreakdown(undefined).every((item) => item.percentage === 0),
    ).toBe(true);
  });

  it("adds the final IR 8547 statuses to the breakdown only when certificates have them", () => {
    const summary = {
      totalCertificates: 10,
      pqcCompliant: 4,
      deprecated2030: 3,
      disallowed2035: 0,
      unknown: 0,
      highHndlRisk: 3,
      disallowedNow: 2,
      hybridComposite: 0,
      pqcDraft: 1,
    };

    expect(buildStatusBreakdown(summary).map((item) => item.status)).toEqual([
      "PQC_COMPLIANT",
      "DEPRECATED_2030",
      "DISALLOWED_2035",
      "UNKNOWN",
      "DISALLOWED_NOW",
      "PQC_DRAFT",
    ]);
    expect(buildStatusBreakdown(summary)).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: "Disallowed now", percentage: 20 }),
      ]),
    );
  });

  it("keeps the worst status when one algorithm has a disallowed-now certificate", () => {
    const groups = buildAlgorithmGroups([
      {
        publicKeyAlgorithm: "RSA",
        keySize: 2048,
        curve: null,
        quantumStatus: "DEPRECATED_2030",
        deprecationYear: 2030,
        disallowedYear: 2035,
        certificates: 3,
      },
      {
        publicKeyAlgorithm: "RSA",
        keySize: 1024,
        curve: null,
        quantumStatus: "DISALLOWED_NOW",
        deprecationYear: null,
        disallowedYear: null,
        certificates: 1,
      },
    ]);

    expect(groups).toEqual([
      expect.objectContaining({ count: 4, quantumStatus: "DISALLOWED_NOW" }),
    ]);
  });

  it("ranks the 2030 deadline above 2035, so a mixed algorithm shows 2030 and sorts before a 2035 one", () => {
    const groups = buildAlgorithmGroups([
      {
        publicKeyAlgorithm: "EC",
        keySize: 384,
        curve: "secp384r1",
        quantumStatus: "DISALLOWED_2035",
        deprecationYear: null,
        disallowedYear: 2035,
        certificates: 9,
      },
      {
        publicKeyAlgorithm: "RSA",
        keySize: 3072,
        curve: null,
        quantumStatus: "DISALLOWED_2035",
        deprecationYear: null,
        disallowedYear: 2035,
        certificates: 2,
      },
      {
        publicKeyAlgorithm: "RSA",
        keySize: 2048,
        curve: null,
        quantumStatus: "DEPRECATED_2030",
        deprecationYear: 2030,
        disallowedYear: 2035,
        certificates: 1,
      },
    ]);

    expect(
      groups.map((group) => [group.algorithm, group.quantumStatus]),
    ).toEqual([
      ["RSA", "DEPRECATED_2030"],
      ["ECDSA", "DISALLOWED_2035"],
    ]);
  });
});
