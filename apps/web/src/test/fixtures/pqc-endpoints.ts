// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import type {
  EndpointLastCheck,
  PqcEndpoint,
  PqcEndpointDetail,
  PqcEndpointList,
} from "@/types/pqc-endpoints";

export const CNSA_NOTE =
  "Approved for now under NSA's interim CNSA 1.0 (classical, not post-quantum)";

export const completedCheck: EndpointLastCheck = {
  checkedAt: "2026-12-10T10:00:03Z",
  outcome: "HANDSHAKE_COMPLETED",
  tlsVersion: "TLS 1.3",
  tls13Only: true,
  keyExchange: "X25519MLKEM768",
  postQuantumKeyExchange: true,
  certificate: {
    keyAlgorithm: "ECDSA",
    keyBits: 384,
    curve: "P-384",
    trust: "TRUSTED",
    quantumStatus: "DISALLOWED_2035",
    quantumVulnerable: true,
    cnsa10Interim: true,
    note: CNSA_NOTE,
  },
  score: 95,
  grade: "A+",
  gradeCap: null,
  method: "pqc-score-v1",
};

export const hybridEndpoint: PqcEndpoint = {
  endpointXref: "ept_hybrid",
  host: "www.example.com",
  port: 443,
  source: "MANAGED",
  pending: false,
  lastCheck: completedCheck,
};

export const classicalEndpoint: PqcEndpoint = {
  endpointXref: "ept_classical",
  host: "legacy.example.com",
  port: 8443,
  source: "MANUAL",
  pending: false,
  lastCheck: {
    ...completedCheck,
    tlsVersion: "TLS 1.2",
    tls13Only: false,
    keyExchange: null,
    postQuantumKeyExchange: false,
    certificate: {
      keyAlgorithm: "RSA",
      keyBits: 2048,
      curve: null,
      trust: "TRUSTED",
      quantumStatus: "DEPRECATED_2030",
      quantumVulnerable: true,
      cnsa10Interim: false,
      note: null,
    },
    score: 48,
    grade: "C",
    gradeCap: "NO_PQ_KEY_EXCHANGE",
  },
};

export const notTestedEndpoint: PqcEndpoint = {
  endpointXref: "ept_not_tested",
  host: "api.example.com",
  port: 443,
  source: "MANAGED",
  pending: false,
  lastCheck: {
    ...completedCheck,
    tls13Only: null,
    keyExchange: null,
    postQuantumKeyExchange: null,
    score: 70,
    grade: "B",
  },
};

export const neverCheckedEndpoint: PqcEndpoint = {
  endpointXref: "ept_never",
  host: "new.example.com",
  port: 443,
  source: "MANUAL",
  pending: false,
  lastCheck: null,
};

export const pendingEndpoint: PqcEndpoint = {
  endpointXref: "ept_pending",
  host: "queued.example.com",
  port: 9443,
  source: "MANUAL",
  pending: true,
  lastCheck: null,
};

export const unreachableEndpoint: PqcEndpoint = {
  endpointXref: "ept_unreachable",
  host: "down.example.com",
  port: 443,
  source: "MANAGED",
  pending: false,
  lastCheck: {
    checkedAt: "2026-12-09T03:30:00Z",
    outcome: "UNREACHABLE",
    tlsVersion: null,
    tls13Only: null,
    keyExchange: null,
    postQuantumKeyExchange: null,
    certificate: null,
    score: null,
    grade: null,
    gradeCap: null,
    method: null,
  },
};

export const endpointList: PqcEndpointList = {
  endpoints: [
    hybridEndpoint,
    classicalEndpoint,
    notTestedEndpoint,
    neverCheckedEndpoint,
    pendingEndpoint,
    unreachableEndpoint,
  ],
  summary: {
    total: 6,
    checked: 4,
    postQuantumKeyExchange: 1,
    tls13Only: 1,
    averageScore: 71,
  },
};

const CHECK_IDS = [
  "PQ_KEY_EXCHANGE",
  "PQ_GROUPS",
  "TLS13",
  "CIPHER",
  "TLS12_FALLBACK",
  "TLS12_FORWARD_SECRECY",
  "NO_LEGACY_TLS",
  "CERT_NAME",
  "CERT_CHAIN",
  "CERT_KEY_STRENGTH",
  "CA_KEY",
  "LEGACY_ALGORITHMS",
  "CERT_SIGNATURE",
  "CERT_LIFETIME",
] as const;

export const hybridDetail: PqcEndpointDetail = {
  ...hybridEndpoint,
  checks: CHECK_IDS.map((id) => ({
    id,
    status: id === "PQ_GROUPS" ? "NOT_TESTED" : "PASS",
    points: id === "PQ_GROUPS" ? 0 : 5,
    maxPoints: id === "CA_KEY" ? 0 : 5,
    detail:
      id === "PQ_KEY_EXCHANGE" ? "The server accepted X25519MLKEM768." : null,
    value: id === "PQ_KEY_EXCHANGE" ? "X25519MLKEM768" : null,
  })),
  certificates: [
    {
      subject: "CN=www.example.com",
      issuer: "CN=Example Issuing CA",
      serialHex: "04ab",
      notBefore: "2026-11-01T00:00:00Z",
      notAfter: "2027-01-30T00:00:00Z",
      keyAlgorithm: "ECDSA",
      keyBits: 384,
      curve: "P-384",
      signatureAlgorithm: "SHA384withECDSA",
      sha256Fingerprint: "ab12",
      selfSigned: false,
      quantumStatus: "DISALLOWED_2035",
    },
    {
      subject: "CN=Example Issuing CA",
      issuer: "CN=Example Root CA",
      serialHex: "01",
      notBefore: "2024-01-01T00:00:00Z",
      notAfter: "2030-01-01T00:00:00Z",
      keyAlgorithm: "RSA",
      keyBits: 4096,
      curve: null,
      signatureAlgorithm: "SHA384withRSA",
      sha256Fingerprint: "cd34",
      selfSigned: false,
      quantumStatus: "DISALLOWED_2035",
    },
  ],
  history: [
    {
      checkedAt: "2026-12-10T10:00:03Z",
      outcome: "HANDSHAKE_COMPLETED",
      score: 95,
      grade: "A+",
      tlsVersion: "TLS 1.3",
      keyExchange: "X25519MLKEM768",
      postQuantumKeyExchange: true,
    },
    {
      checkedAt: "2026-12-09T03:30:00Z",
      outcome: "HANDSHAKE_COMPLETED",
      score: 60,
      grade: "C",
      tlsVersion: "TLS 1.2",
      keyExchange: null,
      postQuantumKeyExchange: false,
    },
    {
      checkedAt: "2026-12-08T03:30:00Z",
      outcome: "UNREACHABLE",
      score: null,
      grade: null,
      tlsVersion: null,
      keyExchange: null,
      postQuantumKeyExchange: null,
    },
  ],
};
