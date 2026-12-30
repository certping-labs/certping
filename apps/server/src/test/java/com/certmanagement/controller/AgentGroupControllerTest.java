// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.controller;

import com.certmanagement.controller.AgentGroupController.GroupRequest;
import com.certmanagement.exception.GlobalExceptionHandler;
import com.certmanagement.security.GatewayRequestContext;
import com.certmanagement.service.agent.AgentGroupService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.cfg.CoercionAction;
import tools.jackson.databind.cfg.CoercionInputShape;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.type.LogicalType;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AgentGroupControllerTest {

    private final AgentGroupService groups = mock(AgentGroupService.class);
    private final AgentGroupController controller = new AgentGroupController(groups);
    private final GroupRequest request = new GroupRequest("Edge", List.of("5"), List.of("cred"));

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

    /** The web app sends back the ids as the agents list has them: strings. */
    @Test
    void aGroupIsSavedWithTheAgentIdsTheApiReturns() throws Exception {
        MockMvc mvc = mvc();
        mvc.perform(put("/api/v1/agent-groups/3").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Edge\",\"agentIds\":[\"5\"],\"credentialXrefs\":[\"cred\"]}"))
                .andExpect(status().isOk());
        verify(groups).update(10L, 3L, "Edge", List.of(5L), List.of("cred"));

        mvc.perform(put("/api/v1/agent-groups/3").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Edge\",\"agentIds\":[\"x\"]}"))
                .andExpect(status().isBadRequest());
        verifyNoMoreInteractions(groups);
    }

    /** With the server's rule (JacksonConfig) that a quoted number is not a number. */
    private MockMvc mvc() {
        JsonMapper json = JsonMapper.builderWithJackson2Defaults()
                .withCoercionConfig(LogicalType.Integer,
                        cfg -> cfg.setCoercion(CoercionInputShape.String, CoercionAction.Fail)).build();
        return MockMvcBuilders.standaloneSetup(controller)
                .setMessageConverters(new JacksonJsonHttpMessageConverter(json))
                .setControllerAdvice(new GlobalExceptionHandler(json)).build();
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
