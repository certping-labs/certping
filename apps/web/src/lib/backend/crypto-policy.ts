// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import { apiClient, apiRoutes } from "@/lib/api";
import type { SpringPage } from "@/types/pagination";
import type {
  CreateCryptoPolicyRuleInput,
  CryptoPolicyEvaluation,
  CryptoPolicyPresetResult,
  CryptoPolicyRule,
  CryptoPolicyRuleList,
  CryptoPolicyViolation,
  UpdateCryptoPolicyRuleInput,
} from "@/types/crypto-policy";

const routes = apiRoutes.query.certs;

export async function listCryptoPolicyRules(): Promise<CryptoPolicyRuleList> {
  const response = await apiClient.get<CryptoPolicyRuleList>(
    routes.pqcPolicyRules,
  );
  return response.data;
}

export async function addCryptoPolicyRule(
  input: CreateCryptoPolicyRuleInput,
): Promise<CryptoPolicyRule> {
  const response = await apiClient.post<CryptoPolicyRule>(
    routes.pqcPolicyRules,
    input,
  );
  return response.data;
}

export async function updateCryptoPolicyRule(
  ruleXref: string,
  input: UpdateCryptoPolicyRuleInput,
): Promise<CryptoPolicyRule> {
  const response = await apiClient.patch<CryptoPolicyRule>(
    routes.pqcPolicyRule(ruleXref),
    input,
  );
  return response.data;
}

export async function deleteCryptoPolicyRule(ruleXref: string): Promise<void> {
  await apiClient.delete(routes.pqcPolicyRule(ruleXref));
}

export async function applyCryptoPolicyPreset(
  preset: "CNSA_2_0",
): Promise<CryptoPolicyPresetResult> {
  const response = await apiClient.post<CryptoPolicyPresetResult>(
    routes.pqcPolicyPreset(preset),
  );
  return response.data;
}

export interface CryptoPolicyViolationQuery {
  ruleXref?: string;
  page: number;
  size: number;
}

export async function listCryptoPolicyViolations({
  ruleXref,
  page,
  size,
}: CryptoPolicyViolationQuery): Promise<SpringPage<CryptoPolicyViolation>> {
  const response = await apiClient.get<SpringPage<CryptoPolicyViolation>>(
    routes.pqcPolicyViolations,
    { params: { ...(ruleXref ? { ruleXref } : {}), page, size } },
  );
  return response.data;
}

export async function evaluateCryptoPolicy(): Promise<CryptoPolicyEvaluation> {
  const response = await apiClient.post<CryptoPolicyEvaluation>(
    routes.pqcPolicyEvaluate,
  );
  return response.data;
}
