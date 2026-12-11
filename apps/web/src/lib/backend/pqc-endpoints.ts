// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import { apiClient, apiRoutes } from "@/lib/api";
import type {
  AddPqcEndpointInput,
  PqcEndpoint,
  PqcEndpointCheckResult,
  PqcEndpointDetail,
  PqcEndpointList,
} from "@/types/pqc-endpoints";

export async function listPqcEndpoints(): Promise<PqcEndpointList> {
  const response = await apiClient.get<PqcEndpointList>(
    apiRoutes.query.certs.pqcReadinessEndpoints,
  );
  return response.data;
}

export async function getPqcEndpoint(
  endpointXref: string,
): Promise<PqcEndpointDetail> {
  const response = await apiClient.get<PqcEndpointDetail>(
    apiRoutes.query.certs.pqcReadinessEndpoint(endpointXref),
  );
  return response.data;
}

export async function addPqcEndpoint(
  input: AddPqcEndpointInput,
): Promise<PqcEndpoint> {
  const response = await apiClient.post<PqcEndpoint>(
    apiRoutes.query.certs.pqcReadinessEndpoints,
    input,
  );
  return response.data;
}

export async function deletePqcEndpoint(endpointXref: string): Promise<void> {
  await apiClient.delete(
    apiRoutes.query.certs.pqcReadinessEndpoint(endpointXref),
  );
}

/** No references checks every endpoint of the organization. */
export async function checkPqcEndpoints(
  endpointXrefs?: string[],
): Promise<PqcEndpointCheckResult> {
  const response = await apiClient.post<PqcEndpointCheckResult>(
    apiRoutes.query.certs.pqcReadinessEndpointsCheck,
    endpointXrefs?.length ? { endpointXrefs } : {},
  );
  return response.data;
}
