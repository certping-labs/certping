// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

"use client";

import React, { useState } from "react";
import { PlusIcon, WarningIcon } from "@phosphor-icons/react";
import { toast } from "sonner";

import { AgentGroupSheet } from "@/components/agents/agent-group-sheet";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useAgentGroups, useDeleteAgentGroup } from "@/hooks/agent-groups";
import type { AgentGroup, WaitingAgentJobs } from "@/lib/backend/agent-groups";
import type { Agent } from "@/lib/backend/agents";
import { getErrorMessage } from "@/lib/utils";

const waitingMessage = ({ groups, jobs }: WaitingAgentJobs) => {
  const waiting = jobs === 1 ? "1 job waits" : `${jobs} jobs wait`;
  return groups.length === 1
    ? `${waiting} for an agent in the group ${groups[0]}.`
    : `${waiting} for one agent that is in all of these groups: ${groups.join(", ")}.`;
};

/** The organization's agent groups, and the jobs none of its agents can take. */
export function AgentGroupsSection({ agents }: { agents: Agent[] }) {
  const { data, isLoading, error } = useAgentGroups();
  const deleteGroup = useDeleteAgentGroup();
  // undefined: closed; null: a new group.
  const [editing, setEditing] = useState<AgentGroup | null | undefined>();
  const [deleting, setDeleting] = useState<AgentGroup | null>(null);
  const groups = data?.groups ?? [];

  const agentNames = (group: AgentGroup) =>
    agents
      .filter((agent) => group.agentIds.includes(String(agent.agentId)))
      .map((agent) => (agent.revoked ? `${agent.name} (revoked)` : agent.name))
      .join(", ");

  const confirmDelete = async () => {
    if (!deleting) return;
    setDeleting(null);
    try {
      await deleteGroup.mutateAsync(deleting.id);
      toast.success("Agent group deleted");
    } catch (cause) {
      toast.error(getErrorMessage(cause, "Could not delete the agent group"));
    }
  };

  return (
    <section className="space-y-3" aria-labelledby="agent-groups-title">
      <div className="flex items-start justify-between gap-4">
        <div className="space-y-1">
          <h2 id="agent-groups-title" className="text-base font-semibold">
            Groups
          </h2>
          <p className="text-sm text-muted-foreground">
            Put a credential in a group to keep its jobs to the agents of that
            group. Any agent gets the jobs of credentials in no group.
          </p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="gap-2"
          onClick={() => setEditing(null)}
          disabled={!data}
        >
          <PlusIcon className="h-4 w-4" />
          Add group
        </Button>
      </div>

      {data?.waiting.length ? (
        <Alert variant="warning">
          <WarningIcon />
          <AlertTitle>No agent can take some jobs</AlertTitle>
          <AlertDescription>
            {data.waiting.map((waiting) => (
              <p key={waiting.groups.join("\n")}>{waitingMessage(waiting)}</p>
            ))}
          </AlertDescription>
        </Alert>
      ) : null}

      {isLoading ? (
        <p className="text-sm text-muted-foreground">Loading groups...</p>
      ) : error ? (
        <p className="text-sm text-destructive">Could not load agent groups.</p>
      ) : groups.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No groups. Every agent can get every job.
        </p>
      ) : (
        <Card className="overflow-x-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Group</TableHead>
                <TableHead>Agents</TableHead>
                <TableHead>Credentials</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {groups.map((group) => (
                <TableRow
                  key={group.id}
                  data-testid={`agent-group-row-${group.id}`}
                >
                  <TableCell className="font-medium">{group.name}</TableCell>
                  <TableCell>{agentNames(group) || "No agents"}</TableCell>
                  <TableCell>
                    {group.credentials
                      .map((c) => c.description || c.credentialXref)
                      .join(", ") || "No credentials"}
                  </TableCell>
                  <TableCell className="text-right whitespace-nowrap">
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      aria-label={`Edit ${group.name}`}
                      onClick={() => setEditing(group)}
                    >
                      Edit
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      aria-label={`Delete ${group.name}`}
                      onClick={() => setDeleting(group)}
                    >
                      Delete
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      )}

      <AgentGroupSheet
        open={editing !== undefined}
        group={editing ?? null}
        groups={groups}
        agents={agents}
        onClose={() => setEditing(undefined)}
      />
      <AlertDialog
        open={deleting !== null}
        onOpenChange={(open) => {
          if (!open) setDeleting(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete agent group</AlertDialogTitle>
            <AlertDialogDescription>
              Delete the group {deleting?.name}? Its agents stay connected. A
              group that still has credentials cannot be deleted.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={confirmDelete}>
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}
