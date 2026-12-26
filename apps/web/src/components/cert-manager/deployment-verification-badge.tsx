// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";

import { Badge } from "@/components/ui/badge";
import {
  formatVerificationStatus,
  getVerificationBadgeVariant,
} from "@/lib/cert-manager/deployment-verification";
import type { DeploymentVerificationStatus } from "@/types/cert-manager";

export function DeploymentVerificationBadge({
  status,
}: {
  status: DeploymentVerificationStatus | undefined;
}) {
  return status ? (
    <Badge variant={getVerificationBadgeVariant(status)} textOnly>
      {formatVerificationStatus(status)}
    </Badge>
  ) : (
    <span className="text-muted-foreground">-</span>
  );
}
