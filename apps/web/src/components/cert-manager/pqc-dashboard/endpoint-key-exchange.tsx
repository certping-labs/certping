// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";

import { Badge } from "@/components/ui/badge";
import type { EndpointLastCheck } from "@/types/pqc-endpoints";
import {
  CLASSICAL_HELP,
  UNNAMED_HYBRID,
  keyExchangeKind,
} from "./endpoint-format";

export function KeyExchangeValue({
  check,
}: {
  check: EndpointLastCheck | null;
}) {
  const kind = keyExchangeKind(check);
  if (kind === "hybrid") {
    return (
      <Badge variant="success" includeDot>
        {check?.keyExchange ?? UNNAMED_HYBRID}
      </Badge>
    );
  }
  if (kind === "classical") {
    return (
      <Badge variant="warning" includeDot>
        <span>Classical</span>
        <span className="sr-only">. {CLASSICAL_HELP}</span>
      </Badge>
    );
  }
  if (check?.outcome !== "HANDSHAKE_COMPLETED") {
    return <span className="text-sm text-muted-foreground">-</span>;
  }
  return <span className="text-sm text-muted-foreground">Not tested</span>;
}
