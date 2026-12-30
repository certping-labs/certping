// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

"use client";

import React, { useState } from "react";
import { CircleNotchIcon } from "@phosphor-icons/react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  useAssignableCredentials,
  useSaveAgentGroup,
} from "@/hooks/agent-groups";
import type { AgentGroup } from "@/lib/backend/agent-groups";
import type { Agent } from "@/lib/backend/agents";
import { formatProviderLabel } from "@/lib/credential-providers";
import { getErrorMessage } from "@/lib/utils";

interface Choice {
  value: string;
  label: string;
  detail?: string;
}

function ChoiceList({
  legend,
  hint,
  choices,
  empty,
  selected,
  onChange,
}: {
  legend: string;
  hint: string;
  choices: Choice[];
  empty: string;
  selected: string[];
  onChange: (selected: string[]) => void;
}) {
  return (
    <fieldset className="space-y-1.5">
      <legend className="text-sm font-medium">{legend}</legend>
      <p className="text-xs text-muted-foreground">{hint}</p>
      <div className="max-h-56 space-y-2 overflow-y-auto rounded-md border border-border p-3">
        {choices.length === 0 ? (
          <p className="text-sm text-muted-foreground">{empty}</p>
        ) : (
          choices.map((choice) => (
            <label
              key={choice.value}
              className="flex items-center gap-2 text-sm"
            >
              <Checkbox
                checked={selected.includes(choice.value)}
                onCheckedChange={(checked) =>
                  onChange(
                    checked === true
                      ? [...selected, choice.value]
                      : selected.filter((value) => value !== choice.value),
                  )
                }
              />
              <span>{choice.label}</span>
              {choice.detail ? (
                <span className="text-xs text-muted-foreground">
                  {choice.detail}
                </span>
              ) : null}
            </label>
          ))
        )}
      </div>
    </fieldset>
  );
}

const TYPE_LABELS: Record<string, string> = {
  DNS: "DNS",
  CA: "Certificate authority",
  DEPLOYMENT: "Deployment and discovery",
  DISCOVERY: "Discovery",
};

function AgentGroupForm({
  group,
  groups,
  agents,
  onDone,
}: {
  group: AgentGroup | null;
  groups: AgentGroup[];
  agents: Agent[];
  onDone: () => void;
}) {
  const credentials = useAssignableCredentials(true);
  const save = useSaveAgentGroup();
  const [name, setName] = useState(group?.name ?? "");
  const [agentIds, setAgentIds] = useState(group?.agentIds ?? []);
  const [credentialXrefs, setCredentialXrefs] = useState(
    group?.credentials.map((credential) => credential.credentialXref) ?? [],
  );
  const [error, setError] = useState<string | null>(null);

  const groupOf = (credentialXref: string) =>
    groups.find(
      (other) =>
        other.id !== group?.id &&
        other.credentials.some((c) => c.credentialXref === credentialXref),
    );

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    try {
      await save.mutateAsync({
        id: group?.id ?? null,
        input: { name: name.trim(), agentIds, credentialXrefs },
      });
      toast.success(group ? "Agent group saved" : "Agent group created");
      onDone();
    } catch (cause) {
      setError(getErrorMessage(cause, "Could not save the agent group"));
    }
  };

  return (
    <form className="mt-6 space-y-5" onSubmit={submit}>
      <div className="space-y-1.5">
        <Label htmlFor="agent-group-name">Name</Label>
        <Input
          id="agent-group-name"
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder="For example Production"
          maxLength={100}
          required
        />
      </div>
      <ChoiceList
        legend="Agents"
        hint="An agent can be in several groups. All agents of a group must use the same secret store."
        choices={agents
          // A revoked agent never connects again; it is listed only to take it out.
          .filter(
            (agent) =>
              !agent.revoked || agentIds.includes(String(agent.agentId)),
          )
          .map((agent) => ({
            value: String(agent.agentId),
            label: agent.name,
            detail: agent.revoked ? "Revoked" : undefined,
          }))}
        empty="No agents yet."
        selected={agentIds}
        onChange={setAgentIds}
      />
      {credentials.isLoading ? (
        <p className="text-sm text-muted-foreground">Loading credentials...</p>
      ) : credentials.error ? (
        <p className="text-sm text-destructive">Could not load credentials.</p>
      ) : (
        <ChoiceList
          legend="Credentials"
          hint="Only agents of this group get the jobs of these credentials. A credential is in one group at most."
          choices={(credentials.data ?? []).map((credential) => {
            const other = groupOf(credential.credentialXref);
            return {
              value: credential.credentialXref,
              label: credential.description || credential.credentialXref,
              detail: [
                formatProviderLabel(credential.provider),
                TYPE_LABELS[credential.type] ?? credential.type,
                ...(other ? [`moves from ${other.name}`] : []),
              ].join(" · "),
            };
          })}
          empty="No credentials yet."
          selected={credentialXrefs}
          onChange={setCredentialXrefs}
        />
      )}
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}
      <Button
        type="submit"
        size="sm"
        disabled={save.isPending || !name.trim() || !credentials.data}
      >
        {save.isPending ? (
          <CircleNotchIcon className="h-4 w-4 animate-spin" />
        ) : null}
        {group ? "Save group" : "Create group"}
      </Button>
    </form>
  );
}

/** Creates a group ({@code group} null) or changes one. */
export function AgentGroupSheet({
  open,
  group,
  groups,
  agents,
  onClose,
}: {
  open: boolean;
  group: AgentGroup | null;
  groups: AgentGroup[];
  agents: Agent[];
  onClose: () => void;
}) {
  return (
    <Sheet
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
    >
      <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
        <SheetHeader className="space-y-2 pr-8 text-left">
          <SheetTitle>{group ? "Edit group" : "Add group"}</SheetTitle>
          <SheetDescription>
            A certificate can use credentials of several groups only if one
            agent is in all of them.
          </SheetDescription>
        </SheetHeader>
        {open ? (
          <AgentGroupForm
            key={group?.id ?? "new"}
            group={group}
            groups={groups}
            agents={agents}
            onDone={onClose}
          />
        ) : null}
      </SheetContent>
    </Sheet>
  );
}
