// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.filter;

import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class RequestBodyLimitFilterTest {

    @ParameterizedTest
    @ValueSource(strings = {"/scep/v1/e1", "/%73cep/v1/e1", "/scep;x=1/v1/e1", "/%73cep/v1/e1/pkiclient.exe",
            "/actuator/health", "/"})
    void anOversizedBodyIsRefusedHoweverThePathIsSpelled(String path) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", path);
        request.setContent(new byte[RequestBodyLimitFilter.MAX_BODY_BYTES + 1]);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        new RequestBodyLimitFilter().doFilter(request, response, chain);

        assertThat(response.getStatus()).isEqualTo(413);
        verify(chain, never()).doFilter(any(), any());
    }

    @Test
    void aChunkedBodyIsCutOffAtTheLimit() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/%73cep/v1/e1") {
            @Override
            public long getContentLengthLong() {
                return -1;
            }
        };
        request.setContent(new byte[RequestBodyLimitFilter.MAX_BODY_BYTES + 1]);

        assertThatThrownBy(() -> new RequestBodyLimitFilter().doFilter(request, new MockHttpServletResponse(),
                (req, res) -> req.getInputStream().readAllBytes())).isInstanceOf(IOException.class);
    }
}
