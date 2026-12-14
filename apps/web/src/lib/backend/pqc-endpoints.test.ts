// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

jest.mock("@/lib/api", () => {
  const actual = jest.requireActual("@/lib/api");
  return {
    ...actual,
    apiClient: { get: jest.fn(), post: jest.fn(), delete: jest.fn() },
  };
});

import { apiClient } from "@/lib/api";
import {
  addPqcEndpoint,
  checkPqcEndpoints,
  deletePqcEndpoint,
  getPqcEndpoint,
  listPqcEndpoints,
} from "@/lib/backend/pqc-endpoints";
import {
  endpointList,
  hybridDetail,
  neverCheckedEndpoint,
} from "@/test/fixtures/pqc-endpoints";

const mockedApiClient = apiClient as unknown as {
  get: jest.Mock;
  post: jest.Mock;
  delete: jest.Mock;
};

describe("pqc endpoints adapter", () => {
  it("lists endpoints with their summary", async () => {
    mockedApiClient.get.mockResolvedValue({ data: endpointList });

    await expect(listPqcEndpoints()).resolves.toEqual(endpointList);
    expect(mockedApiClient.get).toHaveBeenCalledWith(
      "/api/v1/pqc-readiness/endpoints",
    );
  });

  it("reads one endpoint by its encoded reference", async () => {
    mockedApiClient.get.mockResolvedValue({ data: hybridDetail });

    await expect(getPqcEndpoint("ept_a/b")).resolves.toEqual(hybridDetail);
    expect(mockedApiClient.get).toHaveBeenCalledWith(
      "/api/v1/pqc-readiness/endpoints/ept_a%2Fb",
    );
  });

  it("adds a host", async () => {
    mockedApiClient.post.mockResolvedValue({ data: neverCheckedEndpoint });

    await expect(
      addPqcEndpoint({ host: "new.example.com", port: 443 }),
    ).resolves.toEqual(neverCheckedEndpoint);
    expect(mockedApiClient.post).toHaveBeenCalledWith(
      "/api/v1/pqc-readiness/endpoints",
      { host: "new.example.com", port: 443 },
    );
  });

  it("deletes a host", async () => {
    mockedApiClient.delete.mockResolvedValue({ status: 204 });

    await deletePqcEndpoint("ept_never");
    expect(mockedApiClient.delete).toHaveBeenCalledWith(
      "/api/v1/pqc-readiness/endpoints/ept_never",
    );
  });

  it("checks chosen hosts, or every host with an empty body", async () => {
    mockedApiClient.post.mockResolvedValue({
      data: { requestIds: ["etp_1"], queued: 1 },
    });

    await expect(checkPqcEndpoints(["ept_1"])).resolves.toEqual({
      requestIds: ["etp_1"],
      queued: 1,
    });
    expect(mockedApiClient.post).toHaveBeenLastCalledWith(
      "/api/v1/pqc-readiness/endpoints/check",
      { endpointXrefs: ["ept_1"] },
    );

    await checkPqcEndpoints();
    expect(mockedApiClient.post).toHaveBeenLastCalledWith(
      "/api/v1/pqc-readiness/endpoints/check",
      {},
    );
  });
});
