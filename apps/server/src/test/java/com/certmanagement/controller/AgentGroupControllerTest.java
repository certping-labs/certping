// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.controller;

import com.certmanagement.controller.AgentGroupController.GroupRequest;
import com.certmanagement.security.GatewayRequestContext;
import com.certmanagement.service.agent.AgentGroupService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

class AgentGroupControllerTest {

    private final AgentGroupService groups = mock(AgentGroupService.class);
    private final AgentGroupController controller = new AgentGroupController(groups);
    private final GroupRequest request = new GroupRequest("Edge", List.of(5L), List.of("cred"));

    @BeforeEach
    void orgAdmin() {
        GatewayRequestContext.set(1, "10", "req", "a@b.com");
    }

    @AfterEach
    void tearDown() {
        GatewayRequestContext.clear();
    }

    @Test
    void theRolesThatManageAgentsManageTheirGroups() {
        assertThat(AgentGroupController.class.getAnnotation(PreAuthorize.class).value())
                .isEqualTo(AgentTokenController.class.getAnnotation(PreAuthorize.class).value());
    }

    @Test
    void everyCallIsForTheCallersOrganization() {
        controller.list(null);
        verify(groups).overview(10L);
        assertThat(controller.create(null, request).getStatusCode()).isEqualTo(HttpStatus.CREATED);
        verify(groups).create(10L, "Edge", List.of(5L), List.of("cred"));
        controller.update(3L, null, request);
        verify(groups).update(10L, 3L, "Edge", List.of(5L), List.of("cred"));
        controller.delete(3L, null);
        verify(groups).delete(10L, 3L);
    }

    @Test
    void anOrgAdminCannotReachAnotherOrganization() {
        assertThatThrownBy(() -> controller.list(11L)).isInstanceOf(AccessDeniedException.class);
        assertThatThrownBy(() -> controller.create(11L, request)).isInstanceOf(AccessDeniedException.class);
        assertThatThrownBy(() -> controller.update(3L, 11L, request)).isInstanceOf(AccessDeniedException.class);
        assertThatThrownBy(() -> controller.delete(3L, 11L)).isInstanceOf(AccessDeniedException.class);
        verifyNoMoreInteractions(groups);
    }
}
