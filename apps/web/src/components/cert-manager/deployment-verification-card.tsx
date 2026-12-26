// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";

import { DeploymentVerificationBadge } from "@/components/cert-manager/deployment-verification-badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime } from "@/lib/utils";
import type { DeploymentVerification } from "@/types/cert-manager";

function summary(verification: DeploymentVerification): string {
  switch (verification.status) {
    case "VERIFIED":
      return "Every endpoint serves the certificate of this deployment.";
    case "SUPERSEDED":
      return "A newer deployment to this target replaced this check.";
    case "PENDING":
      return `CertPing keeps checking until ${formatDateTime(verification.retryUntil)}. The deployment itself is complete.`;
    default:
      return "The certificate was deployed, but CertPing could not confirm that every endpoint serves it.";
  }
}

export function DeploymentVerificationCard({
  verification,
}: {
  verification: DeploymentVerification;
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-3">
          Endpoint check
          <DeploymentVerificationBadge status={verification.status} />
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        <p className="text-muted-foreground">{summary(verification)}</p>
        <ul className="space-y-3">
          {verification.endpoints.map((endpoint) => (
            <li
              key={`${endpoint.host}:${endpoint.port}:${endpoint.serverName ?? ""}`}
              className="space-y-1 rounded-lg border p-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs break-all">
                  {endpoint.host.includes(":")
                    ? `[${endpoint.host}]`
                    : endpoint.host}
                  :{endpoint.port}
                  {endpoint.serverName ? ` (${endpoint.serverName})` : ""}
                </span>
                {verification.status === "SUPERSEDED" &&
                endpoint.status !== "VERIFIED" ? null : (
                  <DeploymentVerificationBadge status={endpoint.status} />
                )}
              </div>
              {endpoint.userMessage ? <p>{endpoint.userMessage}</p> : null}
              {endpoint.checkedAt ? (
                <p className="text-xs text-muted-foreground">
                  Last checked {formatDateTime(endpoint.checkedAt)}
                  {endpoint.servedExpiresAt
                    ? `. The certificate served expires ${formatDateTime(endpoint.servedExpiresAt)}`
                    : ""}
                </p>
              ) : null}
            </li>
          ))}
        </ul>
        {verification.endpoints.every((endpoint) => !endpoint.userMessage) &&
        verification.userMessage ? (
          <p>{verification.userMessage}</p>
        ) : null}
      </CardContent>
    </Card>
  );
}
