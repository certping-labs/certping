// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import type {
  EndpointCheckStatus,
  EndpointLastCheck,
  EndpointLeafCertificate,
  EndpointOutcome,
} from "@/types/pqc-endpoints";

/** Shown when the server accepted a hybrid but did not say which. */
export const UNNAMED_HYBRID = "ML-KEM hybrid";

export const CLASSICAL_HELP =
  "Classical: the server accepted no ML-KEM hybrid, so traffic recorded today could be decrypted later by a quantum computer.";

export const OUTCOME_LABEL: Record<EndpointOutcome, string> = {
  HANDSHAKE_COMPLETED: "Checked",
  NO_ADDRESS: "Name does not resolve",
  NOT_ALLOWED: "Address not allowed",
  UNREACHABLE: "Unreachable",
  HANDSHAKE_FAILED: "TLS handshake failed",
};

export const CHECK_STATUS_COPY: Record<
  EndpointCheckStatus,
  {
    label: string;
    variant: "destructive" | "secondary" | "success" | "warning";
  }
> = {
  PASS: { label: "Pass", variant: "success" },
  WARN: { label: "Warning", variant: "warning" },
  FAIL: { label: "Fail", variant: "destructive" },
  INFO: { label: "Info", variant: "secondary" },
  NOT_TESTED: { label: "Not tested", variant: "secondary" },
};

const CHECK_NAME: Readonly<Record<string, string>> = {
  PQ_KEY_EXCHANGE: "Post-quantum key exchange",
  PQ_GROUPS: "Other post-quantum options",
  TLS13: "TLS 1.3",
  CIPHER: "Encryption cipher",
  TLS12_FALLBACK: "TLS 1.2 for older clients",
  TLS12_FORWARD_SECRECY: "TLS 1.2 forward secrecy",
  NO_LEGACY_TLS: "TLS 1.0 and 1.1 turned off",
  CERT_NAME: "Certificate name",
  CERT_CHAIN: "Certificate trusted",
  CERT_KEY_STRENGTH: "Certificate key",
  CA_KEY: "Issuer key",
  LEGACY_ALGORITHMS: "No outdated algorithms",
  CERT_SIGNATURE: "Signature",
  CERT_LIFETIME: "Validity",
};

export function checkName(id: string): string {
  if (CHECK_NAME[id]) return CHECK_NAME[id];
  const words = id.toLowerCase().replace(/_/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

const GRADE_CAP_REASON: Readonly<Record<string, string>> = {
  CA_KEY_DISTRUSTED: "browsers no longer trust the issuer key",
  CHAIN_TRUNCATED: "the server does not send the full chain",
  LEGACY_ALGORITHMS: "it still uses MD5, SHA-1 or an RSA key under 2048 bits",
  NAME_MISMATCH: "the certificate is for another name",
  NO_PQ_KEY_EXCHANGE: "no post-quantum key exchange yet",
  UNTRUSTED_CHAIN:
    "the certificate chain leads to no trusted root, or has expired or is invalid",
};

export function gradeCapText(
  grade: string | null,
  gradeCap: string | null,
): string | null {
  if (!gradeCap || !grade) return null;
  const reason =
    GRADE_CAP_REASON[gradeCap] ?? "one failed check limits the grade";
  return `Capped at ${grade}: ${reason}.`;
}

export function tlsLabel(check: EndpointLastCheck | null): string | null {
  if (!check?.tlsVersion) return null;
  const version = check.tlsVersion.replace(/^TLS\s*/i, "");
  return check.tls13Only ? `${version} only` : version;
}

export type KeyExchangeKind = "hybrid" | "classical" | "not-tested";

export function keyExchangeKind(
  check: EndpointLastCheck | null,
): KeyExchangeKind {
  if (check?.keyExchange || check?.postQuantumKeyExchange) return "hybrid";
  if (
    check?.outcome === "HANDSHAKE_COMPLETED" &&
    check.postQuantumKeyExchange === false
  ) {
    return "classical";
  }
  return "not-tested";
}

const KEY_ALGORITHM_LABEL: Readonly<Record<string, string>> = {
  ED25519: "Ed25519",
  ED448: "Ed448",
  OTHER: "Other",
};

export function keyLabel(key: {
  keyAlgorithm: string | null;
  keyBits: number | null;
  curve: string | null;
}): string {
  const algorithm = key.keyAlgorithm
    ? (KEY_ALGORITHM_LABEL[key.keyAlgorithm.toUpperCase()] ?? key.keyAlgorithm)
    : "Unknown key";
  if (key.curve) return `${algorithm} ${key.curve}`;
  if (key.keyBits && !KEY_ALGORITHM_LABEL[algorithm.toUpperCase()]) {
    return `${algorithm} ${key.keyBits}`;
  }
  return algorithm;
}

export function cnsaNote(
  certificate: EndpointLeafCertificate | null,
): string | null {
  return certificate?.cnsa10Interim && certificate.note
    ? certificate.note
    : null;
}

/** host:port, with an IPv6 host in brackets. */
export function endpointLabel(endpoint: {
  host: string;
  port: number;
}): string {
  const host = endpoint.host.includes(":")
    ? `[${endpoint.host}]`
    : endpoint.host;
  return `${host}:${endpoint.port}`;
}

const MAX_HOST_LENGTH = 253;
/** Catches what is plainly not a host; the server decides the rest, internationalized names included. */
const HOST_CHARACTERS = /^[^\s/?#@\\[\]:]+$/u;
const IPV6 = /^[0-9a-f:.]+$/i;
const WITH_PORT = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/;

export interface EndpointInputErrors {
  host?: string;
  port?: string;
}

export interface ValidEndpointInput {
  host: string;
  port: number;
}

/** Splits a typed host:port and catches typos; the server has the final say. */
export function validateEndpointInput(
  rawHost: string,
  rawPort: string,
): { errors: EndpointInputErrors } | { value: ValidEndpointInput } {
  const errors: EndpointInputErrors = {};
  let host = rawHost.trim().toLowerCase();
  let portText = rawPort.trim();
  const withPort = WITH_PORT.exec(host);
  if (withPort) {
    host = withPort[1] ?? withPort[2];
    if (portText === "" || portText === "443" || portText === withPort[3]) {
      portText = withPort[3];
    } else {
      errors.port = `The host says port ${withPort[3]}. Use one port.`;
    }
  }
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);

  if (!host) {
    errors.host = "Enter a host name or IP address.";
  } else if (/^[a-z][a-z0-9+.-]*:\/\//.test(host) || host.includes("/")) {
    errors.host = "Enter only the host, without https:// or a path.";
  } else if (host.includes("*")) {
    errors.host = "Wildcard names cannot be checked. Enter one host.";
  } else if (host.length > MAX_HOST_LENGTH) {
    errors.host = "The host name is too long.";
  } else if (
    host.includes(":")
      ? !IPV6.test(host) || host.split(":").length < 3
      : !HOST_CHARACTERS.test(host)
  ) {
    errors.host = "This is not a valid host name or IP address.";
  }

  const port = portText === "" ? 443 : Number(portText);
  if (
    !errors.port &&
    (!/^\d*$/.test(portText) ||
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535)
  ) {
    errors.port = "Enter a port from 1 to 65535.";
  }

  if (errors.host || errors.port) return { errors };
  return { value: { host, port } };
}
