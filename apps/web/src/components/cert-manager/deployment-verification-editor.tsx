// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

"use client";

import React, { useId } from "react";
import { PlusIcon, TrashIcon } from "@phosphor-icons/react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useDeploymentCredentialConfig } from "@/hooks/deployments";
import {
  EMPTY_VERIFICATION_ENDPOINT,
  MAX_VERIFICATION_ENDPOINTS,
  MAX_VERIFICATION_RETRY_MINUTES,
  toVerificationDraft,
  type VerificationDraft,
} from "@/lib/cert-manager/deployment-verification";
import { isNotFoundError } from "@/lib/http-errors";
import type { DeploymentVerificationInput } from "@/types/cert-manager";

interface DeploymentVerificationEditorProps {
  /** Names the target when a form shows more than one. */
  targetLabel?: string;
  /** The saved setting, shown until the user changes it. */
  saved?: DeploymentVerificationInput | null;
  isLoading?: boolean;
  /** Why the saved setting could not be loaded; "not found" means that none is saved yet. */
  loadError?: unknown;
  /** The user's changes; undefined while there are none. */
  draft: VerificationDraft | undefined;
  onChange: (draft: VerificationDraft) => void;
}

export function DeploymentVerificationEditor({
  targetLabel,
  saved,
  isLoading = false,
  loadError,
  draft,
  onChange,
}: DeploymentVerificationEditorProps) {
  const id = useId();
  const loadFailed =
    !draft && Boolean(loadError) && !isNotFoundError(loadError);
  const value = draft ?? toVerificationDraft(saved);
  const setEndpoint = (
    index: number,
    change: Partial<VerificationDraft["endpoints"][number]>,
  ) =>
    onChange({
      ...value,
      endpoints: value.endpoints.map((endpoint, endpointIndex) =>
        endpointIndex === index ? { ...endpoint, ...change } : endpoint,
      ),
    });

  return (
    <div className="space-y-3">
      <div className="flex items-start gap-2">
        <Checkbox
          id={`${id}-enabled`}
          checked={value.enabled}
          disabled={isLoading || loadFailed}
          onCheckedChange={(checked) =>
            onChange({ ...value, enabled: checked === true })
          }
        />
        <div className="space-y-1">
          <Label htmlFor={`${id}-enabled`}>
            Check the endpoint after each deployment
            {targetLabel ? ` to ${targetLabel}` : ""}
          </Label>
          <p className="text-xs text-muted-foreground">
            Your agent connects to the endpoint and confirms that it serves the
            new certificate. You are told if it does not.
          </p>
          {loadFailed ? (
            <p className="text-xs text-destructive" role="alert">
              The saved setting could not be loaded, so it cannot be changed
              here now. It stays as it is.
            </p>
          ) : null}
        </div>
      </div>

      {value.enabled && !loadFailed ? (
        <div className="space-y-3 pl-6">
          {value.endpoints.map((endpoint, index) => (
            <div
              key={index}
              className="grid gap-2 sm:grid-cols-[minmax(0,1.4fr)_5.5rem_minmax(0,1.4fr)_auto] sm:items-end"
            >
              <div className="space-y-1">
                <Label htmlFor={`${id}-host-${index}`} className="text-xs">
                  Host
                </Label>
                <Input
                  id={`${id}-host-${index}`}
                  placeholder="www.example.com"
                  value={endpoint.host}
                  onChange={(event) =>
                    setEndpoint(index, { host: event.target.value })
                  }
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor={`${id}-port-${index}`} className="text-xs">
                  Port
                </Label>
                <Input
                  id={`${id}-port-${index}`}
                  inputMode="numeric"
                  value={endpoint.port}
                  onChange={(event) =>
                    setEndpoint(index, { port: event.target.value })
                  }
                />
              </div>
              <div className="space-y-1">
                <Label
                  htmlFor={`${id}-server-name-${index}`}
                  className="text-xs"
                >
                  Server name, if not the host
                </Label>
                <Input
                  id={`${id}-server-name-${index}`}
                  placeholder="Optional"
                  value={endpoint.serverName}
                  onChange={(event) =>
                    setEndpoint(index, { serverName: event.target.value })
                  }
                />
              </div>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label={`Remove endpoint ${index + 1}`}
                disabled={value.endpoints.length === 1}
                onClick={() =>
                  onChange({
                    ...value,
                    endpoints: value.endpoints.filter(
                      (_, endpointIndex) => endpointIndex !== index,
                    ),
                  })
                }
              >
                <TrashIcon className="h-4 w-4" />
              </Button>
            </div>
          ))}
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={value.endpoints.length >= MAX_VERIFICATION_ENDPOINTS}
            onClick={() =>
              onChange({
                ...value,
                endpoints: [...value.endpoints, EMPTY_VERIFICATION_ENDPOINT],
              })
            }
          >
            <PlusIcon className="h-4 w-4" />
            Add endpoint
          </Button>
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <Label htmlFor={`${id}-minutes`}>Keep checking for</Label>
            <Input
              id={`${id}-minutes`}
              className="w-20"
              inputMode="numeric"
              aria-describedby={`${id}-minutes-hint`}
              value={value.retryMinutes}
              onChange={(event) =>
                onChange({ ...value, retryMinutes: event.target.value })
              }
            />
            <span id={`${id}-minutes-hint`} className="text-muted-foreground">
              minutes (1 to {MAX_VERIFICATION_RETRY_MINUTES})
            </span>
          </div>
        </div>
      ) : null}
    </div>
  );
}

/** The editor for a target of an existing certificate; it loads the saved setting. */
export function SavedDeploymentVerificationEditor({
  certificateXref,
  credentialXref,
  ...editor
}: Omit<
  DeploymentVerificationEditorProps,
  "saved" | "isLoading" | "loadError"
> & {
  certificateXref?: string;
  credentialXref: string;
}) {
  const config = useDeploymentCredentialConfig(certificateXref, credentialXref);
  return (
    <DeploymentVerificationEditor
      {...editor}
      saved={config.data?.verification}
      isLoading={config.isLoading}
      loadError={config.error}
    />
  );
}
