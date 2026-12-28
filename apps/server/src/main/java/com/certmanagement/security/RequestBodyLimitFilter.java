// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.security;

import com.certmanagement.messaging.transport.AgentGatewayHeaders;
import com.certmanagement.messaging.transport.TransportProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

/**
 * Caps every request body before anything reads it, so before sign-in: ahead of
 * {@link com.certmanagement.interceptor.RequestBodyCachingFilter}, which buffers JSON bodies, of Spring's
 * {@code FormContentFilter}, which buffers PUT, PATCH and DELETE forms on any path, and of Jackson.
 * A declared {@code Content-Length} over the limit is answered 413 at once; a chunked body is counted while it
 * is read and fails the same way at the limit. The agent gateway has its own limit
 * ({@link TransportProperties#getMaxRequestBodyBytes()}); multipart uploads elsewhere keep
 * {@code spring.servlet.multipart}'s.
 */
@Slf4j
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RequestBodyLimitFilter extends OncePerRequestFilter {

    private final TransportProperties gateway;
    private final long maxBodyBytes;

    public RequestBodyLimitFilter(TransportProperties gateway,
                                  @Value("${certping.max-request-body-bytes:2097152}") long maxBodyBytes) {
        if (maxBodyBytes < 1) {
            throw new IllegalStateException("certping.max-request-body-bytes must be at least 1");
        }
        this.gateway = gateway;
        this.maxBodyBytes = maxBodyBytes;
    }

    /** As Spring's multipart resolver decides it. */
    public static boolean isMultipart(HttpServletRequest request) {
        return StringUtils.startsWithIgnoreCase(request.getContentType(), "multipart/");
    }

    private static boolean isGateway(String path) {
        return path.equals(AgentGatewayHeaders.BASE_PATH) || path.startsWith(AgentGatewayHeaders.BASE_PATH + "/");
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return isMultipart(request) && !isGateway(RoutedPath.of(request));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        long limit = isGateway(RoutedPath.of(request)) ? gateway.getMaxRequestBodyBytes() : maxBodyBytes;
        if (request.getContentLengthLong() > limit) {
            log.warn("Request refused: declared body of {} bytes is over the {} byte limit",
                    request.getContentLengthLong(), limit);
            tooLarge(response);
            return;
        }
        try {
            chain.doFilter(new CappedBodyRequest(request, limit), response);
        } catch (BodyTooLargeException | ServletException e) {
            if (!(e instanceof BodyTooLargeException) && !causedByTooLarge(e)) {
                throw e;
            }
            log.warn("Request refused: body over the {} byte limit", limit);
            if (!response.isCommitted()) {
                response.resetBuffer();
                tooLarge(response);
            }
        }
    }

    public static boolean causedByTooLarge(Throwable e) {
        for (Throwable cause = e; cause != null; cause = cause.getCause()) {
            if (cause instanceof BodyTooLargeException) {
                return true;
            }
        }
        return false;
    }

    private static void tooLarge(HttpServletResponse response) throws IOException {
        response.setStatus(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write("{\"status\":413,\"error\":\"Content Too Large\",\"message\":\"request body is too large\"}");
    }

    /** Thrown by the capped stream once more than the limit has been read. */
    static final class BodyTooLargeException extends IOException {
        BodyTooLargeException() {
            super("request body is over the limit");
        }
    }

    private static final class CappedBodyRequest extends HttpServletRequestWrapper {
        private final long limit;
        private ServletInputStream stream;

        CappedBodyRequest(HttpServletRequest request, long limit) {
            super(request);
            this.limit = limit;
        }

        @Override
        public ServletInputStream getInputStream() throws IOException {
            if (stream == null) {
                stream = new CappedInputStream(super.getInputStream(), limit);
            }
            return stream;
        }

        @Override
        public BufferedReader getReader() throws IOException {
            String encoding = getCharacterEncoding();
            Charset charset = encoding == null ? StandardCharsets.UTF_8 : Charset.forName(encoding);
            return new BufferedReader(new InputStreamReader(getInputStream(), charset));
        }
    }

    private static final class CappedInputStream extends ServletInputStream {
        private final ServletInputStream delegate;
        private final long limit;
        private long read;

        CappedInputStream(ServletInputStream delegate, long limit) {
            this.delegate = delegate;
            this.limit = limit;
        }

        @Override
        public int read() throws IOException {
            int b = delegate.read();
            if (b != -1) {
                count(1);
            }
            return b;
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            int n = delegate.read(buffer, offset, length);
            if (n > 0) {
                count(n);
            }
            return n;
        }

        private void count(int n) throws BodyTooLargeException {
            read += n;
            if (read > limit) {
                throw new BodyTooLargeException();
            }
        }

        @Override
        public boolean isFinished() {
            return delegate.isFinished();
        }

        @Override
        public boolean isReady() {
            return delegate.isReady();
        }

        @Override
        public void setReadListener(ReadListener listener) {
            delegate.setReadListener(listener);
        }
    }
}
