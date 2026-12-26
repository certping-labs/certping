// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

"use client";

import React, { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { splitList } from "@/components/cert-manager/discovery/connect-aws-organization-dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { CREDENTIALS_QUERY_KEY } from "@/hooks/credentials";
import { useTriggerDiscovery } from "@/hooks/discovery";
import { createDiscoveryCredentialReference } from "@/lib/backend/credentials";
import { getErrorMessage } from "@/lib/utils";

export interface TlsEndpointsForm {
  name: string;
  targets: string;
  tlsPorts: string;
  smtpPorts: string;
  imapPorts: string;
  approved: boolean;
}

const PORT_FIELDS = ["tlsPorts", "smtpPorts", "imapPorts"] as const;

function ports(value: string): number[] {
  return splitList(value).map(Number);
}

function isPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

/** Builds the discovery scope the agent reads. The server checks every target and the size of the scan. */
export function buildTlsEndpointsConfig(
  form: TlsEndpointsForm,
): Record<string, unknown> {
  const config: Record<string, unknown> = { targets: splitList(form.targets) };
  for (const field of PORT_FIELDS) {
    const list = ports(form[field]);
    if (list.length > 0) config[field] = list;
  }
  config.activeScanApproved = form.approved;
  return config;
}

const EMPTY_FORM: TlsEndpointsForm = {
  name: "TLS endpoints",
  targets: "",
  tlsPorts: "443",
  smtpPorts: "",
  imapPorts: "",
  approved: false,
};

export function ScanTlsEndpointsDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const queryClient = useQueryClient();
  const triggerDiscovery = useTriggerDiscovery();
  const [form, setForm] = useState<TlsEndpointsForm>(EMPTY_FORM);
  const [saving, setSaving] = useState(false);

  const set =
    (field: Exclude<keyof TlsEndpointsForm, "approved">) =>
    (event: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
      setForm((current) => ({ ...current, [field]: event.target.value }));

  const allPorts = PORT_FIELDS.flatMap((field) => ports(form[field]));
  const portsValid = allPorts.every(isPort);
  const canSave =
    form.approved &&
    form.name.trim().length > 0 &&
    splitList(form.targets).length > 0 &&
    allPorts.length > 0 &&
    portsValid;

  const handleSave = async () => {
    setSaving(true);
    try {
      const credential = await createDiscoveryCredentialReference({
        provider: "TLS_ENDPOINTS",
        description: form.name.trim(),
        configJson: buildTlsEndpointsConfig(form),
      });
      void queryClient.invalidateQueries({ queryKey: CREDENTIALS_QUERY_KEY });
      await triggerDiscovery.mutateAsync({
        targetType: "TLS_ENDPOINTS",
        credentialXref: credential.credentialXref,
      });
      setForm(EMPTY_FORM);
      onOpenChange(false);
    } catch (error) {
      toast.error(getErrorMessage(error, "Could not scan the TLS endpoints"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>Scan TLS endpoints</DialogTitle>
          <DialogDescription>
            The agent connects to every address and port you list and records
            the certificate each one serves. It does not sign in or send data.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4 py-2">
          <div className="space-y-1.5">
            <Label htmlFor="tls-endpoints-name">Name</Label>
            <Input
              id="tls-endpoints-name"
              value={form.name}
              onChange={set("name")}
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="tls-endpoints-targets">Hosts or ranges</Label>
            <Textarea
              id="tls-endpoints-targets"
              rows={4}
              placeholder={"www.example.com\n10.0.1.0/24"}
              value={form.targets}
              onChange={set("targets")}
            />
            <p className="text-xs text-muted-foreground">
              Host names, IP addresses or CIDR ranges, one per line.
            </p>
          </div>

          <div className="grid gap-4 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="tls-endpoints-tls">TLS ports</Label>
              <Input
                id="tls-endpoints-tls"
                placeholder="443, 8443"
                value={form.tlsPorts}
                onChange={set("tlsPorts")}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="tls-endpoints-smtp">SMTP ports</Label>
              <Input
                id="tls-endpoints-smtp"
                placeholder="25, 587"
                value={form.smtpPorts}
                onChange={set("smtpPorts")}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="tls-endpoints-imap">IMAP ports</Label>
              <Input
                id="tls-endpoints-imap"
                placeholder="143"
                value={form.imapPorts}
                onChange={set("imapPorts")}
              />
            </div>
          </div>
          {portsValid ? (
            <p className="text-xs text-muted-foreground">
              SMTP and IMAP ports use STARTTLS. One scan covers at most 1,024
              endpoints (addresses times ports).
            </p>
          ) : (
            <p className="text-xs text-destructive" role="alert">
              Ports are numbers from 1 to 65535.
            </p>
          )}

          <div className="flex items-start gap-2">
            <Checkbox
              id="tls-endpoints-approved"
              className="mt-0.5"
              checked={form.approved}
              onCheckedChange={(checked) =>
                setForm((current) => ({
                  ...current,
                  approved: checked === true,
                }))
              }
            />
            <Label
              htmlFor="tls-endpoints-approved"
              className="text-sm leading-5 font-normal"
            >
              I am allowed to scan these targets. The scan opens connections
              that their owners may see or block.
            </Label>
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            onClick={handleSave}
            disabled={!canSave || saving}
            isPending={saving}
          >
            Save and scan
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
