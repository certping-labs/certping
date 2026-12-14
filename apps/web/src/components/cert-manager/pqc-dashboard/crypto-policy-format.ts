// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import type {
  CryptoPolicyAssetType,
  CryptoPolicyParams,
  CryptoPolicyRuleKind,
} from "@/types/crypto-policy";

type RuleInput =
  | { type: "keySize" }
  | { type: "list"; placeholder: string; help: string }
  | { type: "choice"; options: readonly string[]; defaultValue: string };

export interface RuleKindOption {
  kind: CryptoPolicyRuleKind;
  label: string;
  input: RuleInput;
}

export const RULE_KIND_OPTIONS: readonly RuleKindOption[] = [
  {
    kind: "CERT_MIN_KEY_SIZE",
    label: "Certificates: minimum key size",
    input: { type: "keySize" },
  },
  {
    kind: "CERT_FORBIDDEN_QUANTUM_STATUS",
    label: "Certificates: forbidden quantum status",
    input: {
      type: "list",
      placeholder: "DISALLOWED_NOW, DEPRECATED_2030, DISALLOWED_2035",
      help: "Statuses from the readiness report, separated by commas.",
    },
  },
  {
    kind: "CERT_ALLOWED_KEY_ALGORITHMS",
    label: "Certificates: allowed key algorithms",
    input: {
      type: "list",
      placeholder: "ML-DSA-87, ML-DSA, ECDSA, P-384",
      help: "Families, parameter sets or curves, separated by commas.",
    },
  },
  {
    kind: "CERT_ALLOWED_SIGNATURE_ALGORITHMS",
    label: "Certificates: allowed signature algorithms",
    input: {
      type: "list",
      placeholder: "ML-DSA-87, ECDSA",
      help: "The issuer's signature: families or parameter sets, separated by commas.",
    },
  },
  {
    kind: "CERT_ALLOWED_SIGNATURE_HASHES",
    label: "Certificates: allowed signature hashes",
    input: {
      type: "list",
      placeholder: "SHA-384, SHA-512",
      help: "Signatures without a separate hash, such as ML-DSA, pass.",
    },
  },
  {
    kind: "ENDPOINT_PQ_KEY_EXCHANGE",
    label: "Endpoints: post-quantum key exchange",
    input: {
      type: "choice",
      options: ["HYBRID", "ML_KEM_1024"],
      defaultValue: "HYBRID",
    },
  },
  {
    kind: "ENDPOINT_MIN_TLS_VERSION",
    label: "Endpoints: minimum TLS version",
    input: {
      type: "choice",
      options: ["TLS 1.3", "TLS 1.2"],
      defaultValue: "TLS 1.3",
    },
  },
  {
    kind: "ENDPOINT_MIN_GRADE",
    label: "Endpoints: minimum grade",
    input: {
      type: "choice",
      options: ["A+", "A", "B", "C", "D"],
      defaultValue: "A",
    },
  },
  {
    kind: "ENDPOINT_ALLOWED_CIPHER_SUITES",
    label: "Endpoints: allowed cipher suites",
    input: {
      type: "list",
      placeholder: "TLS_AES_256_GCM_SHA384",
      help: "The suite each endpoint negotiated, separated by commas.",
    },
  },
];

export const CHOICE_LABEL: Record<string, string> = {
  HYBRID: "Any post-quantum hybrid",
  ML_KEM_1024: "ML-KEM-1024",
};

export const ASSET_TYPE_LABEL: Record<CryptoPolicyAssetType, string> = {
  CERTIFICATE: "Managed certificate",
  DISCOVERED: "Discovered certificate",
  IOT: "IoT device certificate",
  ENDPOINT: "Endpoint",
};

export interface RuleFormValues {
  family: "RSA" | "EC";
  minBits: string;
  list: string;
  choice: string;
}

/** The params for the kind, or an error to show under the form. */
export function ruleParams(
  option: RuleKindOption,
  values: RuleFormValues,
): { params: CryptoPolicyParams } | { error: string } {
  switch (option.input.type) {
    case "keySize": {
      const minBits = Number(values.minBits.trim());
      if (!Number.isInteger(minBits) || minBits <= 0) {
        return { error: "Enter the minimum key size in bits." };
      }
      return { params: { family: values.family, minBits } };
    }
    case "list": {
      const list = values.list
        .split(",")
        .map((value) => value.trim())
        .filter(Boolean);
      if (list.length === 0) {
        return { error: "List at least one value." };
      }
      return { params: { values: list } };
    }
    case "choice":
      return {
        params: { minimum: values.choice || option.input.defaultValue },
      };
  }
}
