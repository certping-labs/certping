// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

jest.mock("@/lib/api", () => {
  const actual = jest.requireActual("@/lib/api");
  return {
    ...actual,
    apiClient: {
      get: jest.fn(),
    },
  };
});

import { apiClient, apiRoutes } from "@/lib/api";
import {
  countCsvRows,
  getCbomDocument,
  getPqcReadinessCertificates,
  getPqcReadinessCsv,
  getPqcReadinessReport,
} from "@/lib/backend/cbom-pqc";

const mockedApiClient = apiClient as unknown as {
  get: jest.Mock;
};

describe("cbom-pqc adapter", () => {
  beforeEach(() => {
    mockedApiClient.get.mockReset();
  });

  it("fetches and formats the CycloneDX CBOM document", async () => {
    mockedApiClient.get.mockResolvedValue({
      data: {
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components: [{ name: "example.com" }],
      },
    });

    const result = await getCbomDocument();

    expect(mockedApiClient.get).toHaveBeenCalledWith(
      apiRoutes.query.certs.cbom,
    );
    expect(result.text).toContain('"bomFormat": "CycloneDX"');
    expect(result.text).toContain('"specVersion": "1.6"');
  });

  it("parses CBOM string responses before rendering them", async () => {
    mockedApiClient.get.mockResolvedValue({
      data: '{"bomFormat":"CycloneDX","specVersion":"1.6"}',
    });

    const result = await getCbomDocument();

    expect(result.text).toBe(
      '{\n  "bomFormat": "CycloneDX",\n  "specVersion": "1.6"\n}',
    );
  });

  it("maps the typed PQC readiness summary to the dashboard model", async () => {
    const algorithms = [
      {
        publicKeyAlgorithm: "RSA",
        keySize: 2048,
        curve: null,
        quantumStatus: "DEPRECATED_2030",
        deprecationYear: 2030,
        disallowedYear: 2035,
        certificates: 2,
      },
    ];
    mockedApiClient.get.mockResolvedValue({
      data: {
        summary: {
          total: 2,
          pqcCompliant: 1,
          deprecated2030: 0,
          disallowed2035: 1,
          unknown: 0,
          highHndlRisk: 1,
        },
        algorithms,
      },
    });

    const result = await getPqcReadinessReport();

    expect(mockedApiClient.get).toHaveBeenCalledWith(
      apiRoutes.query.certs.pqcReadiness,
    );
    expect(result.summary).toEqual({
      totalCertificates: 2,
      pqcCompliant: 1,
      deprecated2030: 0,
      disallowed2035: 1,
      unknown: 0,
      highHndlRisk: 1,
      disallowedNow: 0,
      hybridComposite: 0,
      pqcDraft: 0,
    });
    expect(result.algorithms).toBe(algorithms);
  });

  it("reads a server that predates the final IR 8547 statuses as zero of each", async () => {
    mockedApiClient.get.mockResolvedValue({
      data: {
        summary: {
          total: 1,
          pqcCompliant: 0,
          deprecated2030: 1,
          disallowed2035: 0,
          unknown: 0,
          highHndlRisk: 1,
        },
        algorithms: [],
      },
    });

    const result = await getPqcReadinessReport();

    expect(result.summary).toEqual(
      expect.objectContaining({
        disallowedNow: 0,
        hybridComposite: 0,
        pqcDraft: 0,
      }),
    );
  });

  it("maps the final IR 8547 counters", async () => {
    mockedApiClient.get.mockResolvedValue({
      data: {
        summary: {
          total: 6,
          pqcCompliant: 1,
          deprecated2030: 1,
          disallowed2035: 0,
          unknown: 0,
          highHndlRisk: 1,
          disallowedNow: 2,
          hybridComposite: 1,
          pqcDraft: 1,
        },
        algorithms: [],
      },
    });

    const result = await getPqcReadinessReport();

    expect(result.summary).toEqual(
      expect.objectContaining({
        disallowedNow: 2,
        hybridComposite: 1,
        pqcDraft: 1,
      }),
    );
  });

  it("maps a page of PQC certificates and forwards the filter and page params", async () => {
    mockedApiClient.get.mockResolvedValue({
      data: {
        content: [
          {
            certificateXref: "cert-10",
            commonName: "api.example.com",
            signatureAlgorithm: "SHA256withRSA",
            publicKeyAlgorithm: "EC",
            keySize: 4096,
            curve: null,
            quantumStatus: "DISALLOWED_2035",
            hndlRisk: "HIGH",
            deprecationYear: null,
            disallowedYear: 2035,
            complianceRef: "NIST IR 8547",
            remediationAdvice: "Plan migration.",
          },
          {
            certificateXref: "cert-11",
            commonName: "legacy.example.com",
            signatureAlgorithm: "ML-DSA-65",
            publicKeyAlgorithm: null,
            keySize: null,
            curve: null,
            quantumStatus: "UNKNOWN",
            keyStatus: "UNKNOWN",
            signatureStatus: "PQC_COMPLIANT",
            hndlRisk: "UNKNOWN",
            deprecationYear: null,
            disallowedYear: null,
            complianceRef: null,
            remediationAdvice: "Reissue to collect algorithm metadata.",
          },
        ],
        totalElements: 40,
        totalPages: 3,
        size: 15,
        number: 1,
      },
    });

    const result = await getPqcReadinessCertificates({
      quantumStatus: "DISALLOWED_2035",
      page: 1,
      size: 15,
    });

    expect(mockedApiClient.get).toHaveBeenCalledWith(
      apiRoutes.query.certs.pqcReadinessCertificates,
      { params: { quantumStatus: "DISALLOWED_2035", page: 1, size: 15 } },
    );
    expect(result.totalElements).toBe(40);
    expect(result.number).toBe(1);
    expect(result.content[0]).toEqual(
      expect.objectContaining({
        certificateId: null,
        certificateXref: "cert-10",
        commonName: "api.example.com",
        keyAlgorithm: "ECDSA",
        quantumStatus: "DISALLOWED_2035",
        hndlRisk: "HIGH",
      }),
    );
    expect(result.content[1]).toEqual(
      expect.objectContaining({
        certificateXref: "cert-11",
        keyAlgorithm: "",
        signatureAlgorithm: "ML-DSA-65",
        complianceRef: "",
        keyStatus: "UNKNOWN",
        signatureStatus: "PQC_COMPLIANT",
      }),
    );
  });

  it("keeps the per-certificate action and an IoT source", async () => {
    const action = {
      kind: "MIGRATE_KEY_EXCHANGE",
      priority: "HIGH",
      deadline: "2030-12-31",
      deadlineReference: "NIST IR 8547: deprecated after 2030",
      federalDeadline: "2030-12-31",
      federalReference: "OMB M-26-15",
    };
    mockedApiClient.get.mockResolvedValue({
      data: {
        content: [
          {
            certificateXref: "iotc_1",
            commonName: "sensor-1",
            signatureAlgorithm: "SHA256withECDSA",
            publicKeyAlgorithm: "EC",
            keySize: 256,
            curve: "secp256r1",
            quantumStatus: "DEPRECATED_2030",
            hndlRisk: "HIGH",
            deprecationYear: 2030,
            disallowedYear: 2035,
            complianceRef: "NIST IR 8547",
            remediationAdvice: "Key-exchange fix.",
            source: "IOT",
            action,
          },
          {
            certificateXref: "old-server",
            commonName: "a.example.com",
            signatureAlgorithm: null,
            publicKeyAlgorithm: null,
            keySize: null,
            curve: null,
            quantumStatus: "UNKNOWN",
            hndlRisk: "UNKNOWN",
            deprecationYear: null,
            disallowedYear: null,
            complianceRef: null,
            remediationAdvice: "",
          },
        ],
        totalElements: 2,
        totalPages: 1,
        size: 15,
        number: 0,
      },
    });

    const result = await getPqcReadinessCertificates();

    expect(result.content[0]).toEqual(
      expect.objectContaining({ source: "IOT", action }),
    );
    expect(result.content[1].action).toBeNull();
  });

  it("downloads the readiness CSV with format=csv", async () => {
    const csv = "source,reference\r\nMANAGED,a\r\nIOT,b\r\n";
    mockedApiClient.get.mockResolvedValue({
      data: new Blob([csv], { type: "text/csv" }),
      headers: { "x-pqc-export-rows": "2" },
    });

    const result = await getPqcReadinessCsv();

    expect(mockedApiClient.get).toHaveBeenCalledWith(
      apiRoutes.query.certs.pqcReadiness,
      { params: { format: "csv" }, responseType: "blob" },
    );
    expect(result.fileName).toMatch(
      /^certping-pqc-readiness-\d{4}-\d{2}-\d{2}\.csv$/,
    );
  });

  it("refuses a CSV with fewer rows than the server announced", async () => {
    mockedApiClient.get.mockResolvedValue({
      data: new Blob(["source,reference\r\nMANAGED,a\r\n"]),
      headers: { "x-pqc-export-rows": "2" },
    });

    await expect(getPqcReadinessCsv()).rejects.toThrow(/ended before/);
  });

  it("counts CSV rows without splitting quoted line breaks", () => {
    expect(countCsvRows('h\r\n"a\r\nb",c\r\nd,e\r\n')).toBe(2);
    expect(countCsvRows("h\r\n")).toBe(0);
  });
});
