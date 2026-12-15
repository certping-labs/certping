// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

"use client";

import React from "react";
import { toast } from "sonner";

import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  getApiErrorMessage,
  useUpdateOrganization,
} from "@/hooks/organizations";
import type { IssuanceKeyType } from "@/types/auth";

export const ISSUANCE_KEY_TYPES: readonly {
  value: IssuanceKeyType;
  label: string;
  description: string;
}[] = [
  {
    value: "ECDSA_P256",
    label: "ECDSA P-256",
    description:
      "Smaller and faster than RSA. Works with every deployment target except Azure Front Door, which does not accept ECDSA: certificates deployed there are issued with RSA 3072 instead, or RSA 2048 when they also deploy to a global Google Cloud load balancer.",
  },
  {
    value: "RSA_3072",
    label: "RSA 3072",
    description:
      "For clients that cannot use ECDSA keys. Works with every deployment target except global Google Cloud load balancers that use classic SSL certificates: certificates deployed there are issued with RSA 2048 instead, unless the load balancer uses a certificate map.",
  },
];

export function CertificateKeyTypeCard({
  organizationId,
  keyType,
  canManage,
  onSaved,
}: {
  organizationId: string;
  keyType?: IssuanceKeyType;
  canManage: boolean;
  onSaved?: () => Promise<unknown>;
}) {
  const updateOrganization = useUpdateOrganization();
  const current =
    ISSUANCE_KEY_TYPES.find((option) => option.value === keyType) ??
    ISSUANCE_KEY_TYPES[0];

  const save = async (value: IssuanceKeyType) => {
    if (value === current.value) return;
    try {
      await updateOrganization.mutateAsync({
        organizationId,
        payload: { issuanceKeyType: value },
      });
      toast.success("Certificate key type saved");
      await onSaved?.();
    } catch (error) {
      toast.error(
        getApiErrorMessage(error, "Failed to save the certificate key type"),
      );
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Certificate key type</CardTitle>
        <CardDescription>
          The key the agent generates for new and renewed certificates.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        {canManage ? (
          <Select
            value={current.value}
            onValueChange={(value) => void save(value as IssuanceKeyType)}
            disabled={updateOrganization.isPending}
          >
            <SelectTrigger
              aria-label="Certificate key type"
              className="w-full sm:w-64"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {ISSUANCE_KEY_TYPES.map((option) => (
                <SelectItem key={option.value} value={option.value}>
                  {option.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : (
          <p className="font-medium text-foreground">{current.label}</p>
        )}
        <p className="text-sm text-muted-foreground">{current.description}</p>
        <p className="text-sm text-muted-foreground">
          Certificates already deployed to AWS ACM, ELB, CloudFront or API
          Gateway keep the key they have when they renew or are issued again,
          because ACM cannot change a certificate&apos;s key. A domain&apos;s
          first certificate gets this key type. When another deployment target
          of the certificate cannot take that key, issuing or renewing it fails
          with an error that names the conflicting targets.
        </p>
        <p className="text-sm text-muted-foreground">
          Agents older than this release keep issuing RSA 2048 until they are
          updated.
        </p>
      </CardContent>
    </Card>
  );
}
