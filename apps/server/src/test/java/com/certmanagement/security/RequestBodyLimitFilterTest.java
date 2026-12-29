// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.security;

import com.certmanagement.exception.GlobalExceptionHandler;
import com.certmanagement.interceptor.RequestBodyCachingFilter;
import com.certmanagement.messaging.transport.TransportProperties;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.filter.FormContentFilter;
import tools.jackson.databind.json.JsonMapper;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class RequestBodyLimitFilterTest {

    private static final int API_LIMIT = 8;

    private final TransportProperties properties = new TransportProperties();
    private final RequestBodyLimitFilter filter = new RequestBodyLimitFilter(properties, API_LIMIT);
    private final FilterChain chain = mock(FilterChain.class);

    @ParameterizedTest
    @ValueSource(strings = {"/api/v1/agent-gateway/messages", "/api/v1/%61gent-gateway/messages",
            "/%61pi/v1/agent-gateway/messages", "/api/v1/agent-gateway;x=1/messages",
            "/api/v1/%61gent-gateway/messages/7/complete", "/api/v1/%61gent-gateway/messages/7/abandon",
            "/api/v1/%61gent-gateway/messages/7/dead-letter", "/api/v1/%61gent-gateway/messages/7/renew-lock"})
    void everySpellingOfTheGatewayPathIsCapped(String path) throws Exception {
        MockHttpServletResponse response = send(path);

        assertThat(response.getStatus()).isEqualTo(413);
        verify(chain, never()).doFilter(any(), any());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/v1/users", "/%61pi/v1/users", "/api;x=1/v1/users", "/api/auth/login",
            "/api/v1/agent-gateway-other"})
    void everyOtherApiPathHasTheGeneralLimit(String path) throws Exception {
        assertThat(send(path, "application/json", API_LIMIT + 1).getStatus()).isEqualTo(413);
        verify(chain, never()).doFilter(any(), any());

        assertThat(send(path, "application/json", API_LIMIT).getStatus()).isEqualTo(200);
        verify(chain).doFilter(any(), any());
    }

    /** Spring's FormContentFilter reads a whole PUT form on any path, before sign-in and past Tomcat's form limit. */
    @ParameterizedTest
    @ValueSource(strings = {"/.well-known/x", "/login/oauth2/code/x", "/oauth2/x", "/"})
    void aFormIsCappedOnEveryPath(String path) throws Exception {
        MockHttpServletRequest request = chunked(path, API_LIMIT + 1);
        request.setMethod("PUT");
        request.setContentType("application/x-www-form-urlencoded");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (req, res) -> new FormContentFilter().doFilter(req, res, chain));

        assertThat(response.getStatus()).isEqualTo(413);
        verify(chain, never()).doFilter(any(), any());
        assertThat(send(path, "application/x-www-form-urlencoded", API_LIMIT + 1).getStatus()).isEqualTo(413);
    }

    @Test
    void aLimitBelowOneIsRefusedAtStartup() {
        assertThatThrownBy(() -> new RequestBodyLimitFilter(properties, 0)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void multipartKeepsItsOwnLimitsAndIsNeverBuffered() throws Exception {
        MockHttpServletRequest request = chunked("/api/v1/users", API_LIMIT + 1);
        request.setContentType("Multipart/form-data; boundary=application/json");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (req, res) -> new RequestBodyCachingFilter().doFilter(req, res, chain));

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(request.getAttribute(RequestBodyCachingFilter.CACHED_BODY_ATTR)).isNull();
    }

    @Test
    void multipartToTheGatewayIsCapped() throws Exception {
        assertThat(send("/api/v1/agent-gateway/messages", "multipart/form-data; boundary=x", 5).getStatus())
                .isEqualTo(413);
    }

    /** Buffered by the caching filter, or read by Spring MVC when the type is spelled so that it is not. */
    @ParameterizedTest
    @ValueSource(strings = {"application/json", "Application/JSON", "application/merge-patch+json"})
    void aChunkedJsonBodyIs413WhoeverReadsIt(String contentType) throws Exception {
        JsonMapper json = JsonMapper.builder().build();
        MockMvc mvc = MockMvcBuilders.standaloneSetup(new EchoController())
                .setControllerAdvice(new GlobalExceptionHandler(json))
                .addFilters(filter, new RequestBodyCachingFilter())
                .build();
        MockHttpServletRequest request = chunked("/api/v1/users", 0);
        request.setContent("{\"name\":\"far over the limit\"}".getBytes());
        request.setContentType(contentType);

        assertThat(mvc.perform(context -> request).andReturn().getResponse().getStatus()).isEqualTo(413);
    }

    @RestController
    static class EchoController {
        @PostMapping("/api/v1/users")
        Map<String, String> create(@RequestBody Map<String, String> body) {
            return body;
        }
    }

    @Test
    void aChunkedBodyOnAnEncodedPathIsCutOffAtTheLimit() throws Exception {
        properties.setMaxRequestBodyBytes(4);
        MockHttpServletRequest request = chunked("/api/v1/%61gent-gateway/messages", 5);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (req, res) -> req.getInputStream().readAllBytes());

        assertThat(response.getStatus()).isEqualTo(413);
    }

    private static MockHttpServletRequest chunked(String path, int bytes) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", path) {
            @Override
            public int getContentLength() {
                return -1;
            }

            @Override
            public long getContentLengthLong() {
                return -1;
            }
        };
        request.setContent(new byte[bytes]);
        return request;
    }

    private MockHttpServletResponse send(String path) throws Exception {
        return send(path, null, 5);
    }

    private MockHttpServletResponse send(String path, String contentType, int bytes) throws Exception {
        properties.setMaxRequestBodyBytes(4);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", path);
        request.setContentType(contentType);
        request.setContent(new byte[bytes]);
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, chain);
        return response;
    }
}
