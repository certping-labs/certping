// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React, { useState } from "react";
import { CircleNotchIcon } from "@phosphor-icons/react";

import { Button } from "@/components/ui/button";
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
import { useAddPqcEndpoint } from "@/hooks/use-pqc-endpoints";
import { getApiErrorCode, getApiErrorMessage } from "@/lib/backend/common";
import {
  type EndpointInputErrors,
  validateEndpointInput,
} from "./endpoint-format";

interface AddEndpointDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

const ENDPOINT_EXISTS: EndpointInputErrors = {
  host: "This host and port are already in the list.",
};

export function AddEndpointDialog({
  open,
  onOpenChange,
}: AddEndpointDialogProps) {
  const addEndpoint = useAddPqcEndpoint();
  const [host, setHost] = useState("");
  const [port, setPort] = useState("443");
  const [errors, setErrors] = useState<EndpointInputErrors>({});
  const [formError, setFormError] = useState<string | null>(null);

  const changeOpen = (next: boolean) => {
    if (!next && addEndpoint.isPending) return;
    if (!next) {
      setHost("");
      setPort("443");
      setErrors({});
      setFormError(null);
      addEndpoint.reset();
    }
    onOpenChange(next);
  };

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    setFormError(null);
    const result = validateEndpointInput(host, port);
    if ("errors" in result) {
      setErrors(result.errors);
      return;
    }
    setErrors({});
    addEndpoint.mutate(result.value, {
      onSuccess: () => changeOpen(false),
      onError: (error) => {
        const code = getApiErrorCode(error);
        if (code === "ENDPOINT_EXISTS") {
          setErrors(ENDPOINT_EXISTS);
        } else if (code === "INVALID_ENDPOINT") {
          setErrors({
            host: getApiErrorMessage(
              error,
              "The server did not accept this host or port.",
            ),
          });
        } else {
          setFormError(getApiErrorMessage(error, "Could not add the host."));
        }
      },
    });
  };

  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>Add host</DialogTitle>
          <DialogDescription>
            The agent checks the host from your network, so internal hosts work
            too.
          </DialogDescription>
        </DialogHeader>
        <form noValidate onSubmit={submit} className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="endpoint-host">Host</Label>
            <Input
              id="endpoint-host"
              value={host}
              placeholder="app.example.com"
              autoComplete="off"
              spellCheck={false}
              aria-invalid={Boolean(errors.host)}
              aria-describedby={errors.host ? "endpoint-host-error" : undefined}
              onChange={(event) => setHost(event.target.value)}
            />
            {errors.host ? (
              <p
                id="endpoint-host-error"
                className="text-xs text-danger-foreground"
              >
                {errors.host}
              </p>
            ) : null}
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="endpoint-port">Port</Label>
            <Input
              id="endpoint-port"
              value={port}
              inputMode="numeric"
              className="w-32"
              aria-invalid={Boolean(errors.port)}
              aria-describedby={errors.port ? "endpoint-port-error" : undefined}
              onChange={(event) => setPort(event.target.value)}
            />
            {errors.port ? (
              <p
                id="endpoint-port-error"
                className="text-xs text-danger-foreground"
              >
                {errors.port}
              </p>
            ) : null}
          </div>
          {formError ? (
            <p role="alert" className="text-sm text-danger-foreground">
              {formError}
            </p>
          ) : null}
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => changeOpen(false)}
              disabled={addEndpoint.isPending}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={addEndpoint.isPending}>
              {addEndpoint.isPending ? (
                <CircleNotchIcon aria-hidden="true" className="animate-spin" />
              ) : null}
              Add host
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
