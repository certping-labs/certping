// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.controller;

import com.certmanagement.config.MethodSecurityConfig;
import com.certmanagement.dto.pqc.EndpointTls.AddRequest;
import com.certmanagement.dto.pqc.EndpointTls.CheckResponse;
import com.certmanagement.dto.pqc.EndpointTls.Endpoint;
import com.certmanagement.dto.pqc.EndpointTls.EndpointList;
import com.certmanagement.dto.pqc.EndpointTls.Summary;
import com.certmanagement.exception.EndpointTlsException;
import com.certmanagement.exception.GlobalExceptionHandler;
import com.certmanagement.exception.ResourceNotFoundException;
import com.certmanagement.repository.OrganizationRepository;
import com.certmanagement.repository.UserRepository;
import com.certmanagement.security.CustomPermissionEvaluator;
import com.certmanagement.security.GatewayRequestContext;
import com.certmanagement.security.JwtTokenProvider;
import com.certmanagement.security.PermissionGrantPolicy;
import com.certmanagement.service.endpoint.EndpointTlsService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.junit.jupiter.SpringJUnitConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;

import static com.certmanagement.security.Permissions.CERTIFICATE_DEPLOY;
import static com.certmanagement.security.Permissions.CERTIFICATE_READ;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The endpoints API: its permissions through real method security, and its statuses and error codes over HTTP. */
class EndpointTlsControllerTest {

    private static final long ORG_ID = 10L;
    private static final long OTHER_ORG_ID = 11L;
    private static final EndpointList EMPTY = new EndpointList(List.of(), new Summary(0, 0, 0, 0, null));

    private static void asMemberOf(long orgId, String... authorities) {
        GatewayRequestContext.set(5, String.valueOf(orgId), "req", "member@acme.com");
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                "user", null, AuthorityUtils.createAuthorityList(authorities)));
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        GatewayRequestContext.clear();
    }

    @Nested
    @SpringJUnitConfig(MethodSecurity.Config.class)
    class MethodSecurity {

        @Configuration
        @EnableMethodSecurity
        @Import({MethodSecurityConfig.class, CustomPermissionEvaluator.class})
        static class Config {
            @Bean
            OrganizationRepository organizationRepository() {
                return mock(OrganizationRepository.class);
            }

            @Bean
            UserRepository userRepository() {
                return mock(UserRepository.class);
            }

            @Bean
            PermissionGrantPolicy permissionGrantPolicy(UserRepository users, OrganizationRepository orgs) {
                return new PermissionGrantPolicy(users, orgs, mock(JwtTokenProvider.class));
            }

            @Bean
            EndpointTlsService endpointTlsService() {
                return mock(EndpointTlsService.class);
            }

            @Bean
            EndpointTlsController controller(EndpointTlsService service) {
                return new EndpointTlsController(service);
            }
        }

        @Autowired private EndpointTlsController controller;
        @Autowired private EndpointTlsService service;

        @BeforeEach
        void setUp() {
            reset(service);
            when(service.list(anyLong())).thenReturn(EMPTY);
            when(service.checkNow(anyLong(), any())).thenReturn(new CheckResponse(List.of(), 0));
        }

        @Test
        void aReaderListsAndReadsButCannotChangeOrCheck() {
            asMemberOf(ORG_ID, "ROLE_VIEWER", CERTIFICATE_READ);

            assertThat(controller.list().getBody()).isEqualTo(EMPTY);
            controller.detail("ept_a");
            assertThatThrownBy(() -> controller.add(new AddRequest("a.example.com", 443)))
                    .isInstanceOf(AccessDeniedException.class);
            assertThatThrownBy(() -> controller.delete("ept_a")).isInstanceOf(AccessDeniedException.class);
            assertThatThrownBy(() -> controller.check(null)).isInstanceOf(AccessDeniedException.class);
            verify(service, never()).add(anyLong(), any(), any());
            verify(service, never()).checkNow(anyLong(), any());
        }

        @Test
        void aMemberWhoMayDeployAddsDeletesAndChecks() {
            asMemberOf(ORG_ID, "ROLE_OPERATOR", CERTIFICATE_READ, CERTIFICATE_DEPLOY);

            assertThat(controller.add(new AddRequest("a.example.com", 443)).getStatusCode())
                    .isEqualTo(HttpStatus.CREATED);
            assertThat(controller.delete("ept_a").getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
            assertThat(controller.check(null).getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
            verify(service).checkNow(ORG_ID, null);
        }

        @Test
        void withoutReadNothingIsListed() {
            asMemberOf(ORG_ID, "ROLE_NONE");

            assertThatThrownBy(controller::list).isInstanceOf(AccessDeniedException.class);
            assertThatThrownBy(() -> controller.detail("ept_a")).isInstanceOf(AccessDeniedException.class);
        }

        @Test
        void everyCallActsOnTheCallersOwnOrganization() {
            asMemberOf(OTHER_ORG_ID, "ROLE_OPERATOR", CERTIFICATE_READ, CERTIFICATE_DEPLOY);

            controller.list();
            controller.detail("ept_a");
            controller.delete("ept_a");

            verify(service).list(OTHER_ORG_ID);
            verify(service).detail(OTHER_ORG_ID, "ept_a");
            verify(service).delete(OTHER_ORG_ID, "ept_a");
            verify(service, never()).list(ORG_ID);
        }
    }

    @Nested
    class OverHttp {

        private final EndpointTlsService service = mock(EndpointTlsService.class);
        private MockMvc mvc;

        @BeforeEach
        void setUp() {
            asMemberOf(ORG_ID, CERTIFICATE_READ, CERTIFICATE_DEPLOY);
            JsonMapper json = JsonMapper.builder().build();
            mvc = MockMvcBuilders.standaloneSetup(new EndpointTlsController(service))
                    .setMessageConverters(new JacksonJsonHttpMessageConverter(json))
                    .setControllerAdvice(new GlobalExceptionHandler(json))
                    .build();
        }

        @Test
        void addingReturns201WithTheItem() throws Exception {
            when(service.add(eq(ORG_ID), eq(new AddRequest("intranet.corp", 8443)), eq(5)))
                    .thenReturn(new Endpoint("ept_9a1b2c3d4e5f60718293a4b5", "intranet.corp", 8443, "MANUAL", false,
                            null, null));

            mvc.perform(post("/api/v1/pqc-readiness/endpoints").contentType(MediaType.APPLICATION_JSON)
                            .content("{\"host\":\"intranet.corp\",\"port\":8443}"))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.endpointXref").value("ept_9a1b2c3d4e5f60718293a4b5"))
                    .andExpect(jsonPath("$.source").value("MANUAL"))
                    .andExpect(jsonPath("$.lastCheck").doesNotExist());
        }

        @Test
        void anInvalidEndpointIs400WithItsCode() throws Exception {
            when(service.add(eq(ORG_ID), any(), any())).thenThrow(EndpointTlsException.invalid("Bad host."));

            mvc.perform(post("/api/v1/pqc-readiness/endpoints").contentType(MediaType.APPLICATION_JSON)
                            .content("{\"host\":\"*.example.com\"}"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_ENDPOINT"))
                    .andExpect(jsonPath("$.status").value(400))
                    .andExpect(jsonPath("$.path").value("/api/v1/pqc-readiness/endpoints"));
        }

        @Test
        void anExistingEndpointIs409() throws Exception {
            when(service.add(eq(ORG_ID), any(), any())).thenThrow(EndpointTlsException.exists());

            mvc.perform(post("/api/v1/pqc-readiness/endpoints").contentType(MediaType.APPLICATION_JSON)
                            .content("{\"host\":\"example.com\"}"))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.code").value("ENDPOINT_EXISTS"));
        }

        @Test
        void deletingAManagedEndpointIs409() throws Exception {
            org.mockito.Mockito.doThrow(EndpointTlsException.managed()).when(service).delete(ORG_ID, "ept_m");

            mvc.perform(delete("/api/v1/pqc-readiness/endpoints/ept_m"))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.code").value("ENDPOINT_MANAGED"));
        }

        @Test
        void deletingReturns204() throws Exception {
            mvc.perform(delete("/api/v1/pqc-readiness/endpoints/ept_x")).andExpect(status().isNoContent());
            verify(service).delete(ORG_ID, "ept_x");
        }

        @Test
        void anotherOrganizationsEndpointIs404() throws Exception {
            when(service.detail(ORG_ID, "ept_theirs")).thenThrow(new ResourceNotFoundException("Endpoint not found"));

            mvc.perform(get("/api/v1/pqc-readiness/endpoints/ept_theirs")).andExpect(status().isNotFound());
        }

        @Test
        void checkNowIs202_andWithoutAnAgent409() throws Exception {
            when(service.checkNow(ORG_ID, List.of("ept_a")))
                    .thenReturn(new CheckResponse(List.of("etp_3f2c00000000000000000000"), 1));
            when(service.checkNow(eq(ORG_ID), isNull())).thenThrow(EndpointTlsException.noAgent());

            mvc.perform(post("/api/v1/pqc-readiness/endpoints/check").contentType(MediaType.APPLICATION_JSON)
                            .content("{\"endpointXrefs\":[\"ept_a\"]}"))
                    .andExpect(status().isAccepted())
                    .andExpect(jsonPath("$.queued").value(1))
                    .andExpect(jsonPath("$.requestIds[0]").value("etp_3f2c00000000000000000000"));
            mvc.perform(post("/api/v1/pqc-readiness/endpoints/check"))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.code").value("NO_AGENT"));
        }

        @Test
        void checkNowWithNoAgentSeenRecentlyIs409AgentOffline() throws Exception {
            when(service.checkNow(eq(ORG_ID), isNull())).thenThrow(EndpointTlsException.agentOffline());

            mvc.perform(post("/api/v1/pqc-readiness/endpoints/check"))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.code").value("AGENT_OFFLINE"));
        }

        @Test
        void theListCarriesTheSummary() throws Exception {
            when(service.list(ORG_ID)).thenReturn(new EndpointList(List.of(), new Summary(12, 10, 4, 3, 78)));

            mvc.perform(get("/api/v1/pqc-readiness/endpoints"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.endpoints").isArray())
                    .andExpect(jsonPath("$.summary.total").value(12))
                    .andExpect(jsonPath("$.summary.averageScore").value(78));
        }
    }
}
