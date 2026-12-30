// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.controller;

import com.certmanagement.audit.AuditEventType;
import com.certmanagement.audit.AuditFailure;
import com.certmanagement.exception.BadRequestException;
import com.certmanagement.security.OrgResolver;
import com.certmanagement.service.agent.AgentGroupService;
import com.certmanagement.service.agent.AgentGroupService.Group;
import com.certmanagement.service.agent.AgentGroupService.Overview;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

import static com.certmanagement.security.Permissions.ROLE_ORGANIZATION_ADMIN;
import static com.certmanagement.security.Permissions.ROLE_SUPER_ADMIN;

/**
 * Agent groups and what is assigned to them. Same access as the agent tokens: org admins manage their own
 * organization's, super admins pass {@code organizationId}.
 */
@RestController
@RequestMapping("/api/v1/agent-groups")
@PreAuthorize("hasRole('" + ROLE_SUPER_ADMIN + "') or hasRole('" + ROLE_ORGANIZATION_ADMIN + "')")
@Tag(name = "Agent Groups", description = "Keep credentials, deployment targets and discovery sources to some agents")
@RequiredArgsConstructor
public class AgentGroupController {

    /**
     * The whole group: agents and credentials left out of a change leave the group. {@code agentIds} are strings, as
     * the agents and groups are listed.
     */
    public record GroupRequest(String name, List<String> agentIds, List<String> credentialXrefs) {

        List<Long> agents() {
            try {
                return agentIds == null ? List.of() : agentIds.stream().map(Long::valueOf).toList();
            } catch (NumberFormatException e) {
                throw new BadRequestException("An agent in the list does not belong to this organization");
            }
        }
    }

    private final AgentGroupService groups;

    @GetMapping
    @Operation(summary = "Lists the agent groups, and the waiting jobs that no agent can take")
    public Overview list(@RequestParam(value = "organizationId", required = false) Long organizationId) {
        return groups.overview(OrgResolver.resolve(organizationId));
    }

    @PostMapping
    @AuditFailure(value = AuditEventType.AGENT_GROUP_CREATED, name = "#request.name")
    @Operation(summary = "Creates an agent group",
            description = "409 when a certificate would then need an agent of several groups and none is in all of them.")
    public ResponseEntity<Group> create(
            @RequestParam(value = "organizationId", required = false) Long organizationId,
            @RequestBody GroupRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(groups.create(OrgResolver.resolve(organizationId),
                request.name(), request.agents(), request.credentialXrefs()));
    }

    @PutMapping("/{groupId}")
    @AuditFailure(value = AuditEventType.AGENT_GROUP_UPDATED, target = "#groupId", name = "#request.name")
    @Operation(summary = "Replaces an agent group's name, agents and credentials",
            description = "409 when a certificate would then need an agent of several groups and none is in all of them.")
    public Group update(@PathVariable long groupId,
                        @RequestParam(value = "organizationId", required = false) Long organizationId,
                        @RequestBody GroupRequest request) {
        return groups.update(OrgResolver.resolve(organizationId), groupId, request.name(), request.agents(),
                request.credentialXrefs());
    }

    @DeleteMapping("/{groupId}")
    @AuditFailure(value = AuditEventType.AGENT_GROUP_DELETED, target = "#groupId")
    @Operation(summary = "Deletes an agent group", description = "409 while credentials are assigned to it.")
    public ResponseEntity<Void> delete(@PathVariable long groupId,
                                       @RequestParam(value = "organizationId", required = false) Long organizationId) {
        groups.delete(OrgResolver.resolve(organizationId), groupId);
        return ResponseEntity.noContent().build();
    }
}
