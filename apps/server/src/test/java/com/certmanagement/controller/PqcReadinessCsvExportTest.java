// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.controller;

import com.certmanagement.audit.AuditEventRow;
import com.certmanagement.audit.AuditRecorder;
import com.certmanagement.audit.AuditedRead;
import com.certmanagement.audit.AuditedReadAspect;
import com.certmanagement.audit.AuditedReads;
import com.certmanagement.dto.pqc.PqcReadinessReport;
import com.certmanagement.exception.GlobalExceptionHandler;
import com.certmanagement.security.GatewayRequestContext;
import com.certmanagement.service.cbom.PqcReadinessService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.EnableAspectJAutoProxy;
import org.springframework.http.HttpHeaders;
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.json.JsonMapper;

import java.io.Writer;
import java.util.function.LongConsumer;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * {@code GET /api/v1/pqc-readiness?format=csv}: routed to the CSV export, under the report's own permission, and
 * recorded in the Access view as {@code access.pqc_readiness_exported} through the real {@link AuditedRead} proxy;
 * the JSON report is not recorded.
 */
class PqcReadinessCsvExportTest {

    private static final long ORG_ID = 7L;
    private static final PqcReadinessReport EMPTY = new PqcReadinessReport(
            new PqcReadinessReport.Summary(0, 0, 0, 0, 0, 0, 0, 0, 0), List.of());

    private AnnotationConfigApplicationContext context;
    private AuditRecorder recorder;
    private PqcReadinessService service;

    @Configuration
    @EnableAspectJAutoProxy(proxyTargetClass = true)
    static class Wiring {
        @Bean AuditRecorder auditRecorder() { return mock(AuditRecorder.class); }
        @Bean PqcReadinessService pqcReadinessService() { return mock(PqcReadinessService.class); }
        @Bean AuditedReads auditedReads(AuditRecorder recorder) {
            return new AuditedReads(recorder, Clock.fixed(Instant.parse("2026-12-14T10:00:00Z"), ZoneOffset.UTC));
        }
        @Bean AuditedReadAspect auditedReadAspect(AuditedReads reads) { return new AuditedReadAspect(reads); }
        @Bean PqcReadinessController controller(PqcReadinessService service) {
            return new PqcReadinessController(service);
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        context = new AnnotationConfigApplicationContext(Wiring.class);
        recorder = context.getBean(AuditRecorder.class);
        service = context.getBean(PqcReadinessService.class);
        reset(recorder);
        GatewayRequestContext.set(5, String.valueOf(ORG_ID), "req-1", null);
        when(service.summary(ORG_ID)).thenReturn(EMPTY);
        doAnswer(call -> {
            LongConsumer onTotal = call.getArgument(2);
            onTotal.accept(0);
            Writer out = call.getArgument(1);
            out.write(String.join(",", PqcReadinessService.CSV_HEADER) + "\r\n");
            return 0L;
        }).when(service).writeCsv(eq(ORG_ID), any(), any());
    }

    @AfterEach
    void tearDown() {
        GatewayRequestContext.clear();
        context.close();
    }

    @Test
    void theCsvExportIsRecordedAsAnAccessEvent() throws Exception {
        PqcReadinessController controller = context.getBean(PqcReadinessController.class);
        MockHttpServletResponse response = new MockHttpServletResponse();

        controller.exportCsv(response);

        ArgumentCaptor<AuditEventRow> row = ArgumentCaptor.forClass(AuditEventRow.class);
        verify(recorder).recordAsync(row.capture());
        assertThat(row.getValue().event()).isEqualTo("access.pqc_readiness_exported");
        assertThat(row.getValue().category()).isEqualTo("ACCESS");
        assertThat(row.getValue().organizationId()).isEqualTo(ORG_ID);
        assertThat(row.getValue().actorUserId()).isEqualTo(5);
        assertThat(row.getValue().summary()).isEqualTo("Exported the PQC readiness list (CSV)");
        assertThat(response.getContentType()).isEqualTo("text/csv;charset=UTF-8");
        assertThat(response.getHeader(HttpHeaders.CONTENT_DISPOSITION))
                .isEqualTo("attachment; filename=\"pqc-readiness.csv\"");
        assertThat(response.getHeader("X-Pqc-Export-Rows")).isEqualTo("0");
        assertThat(response.getContentAsString()).startsWith("source,reference,name,quantumStatus,action,priority");
    }

    @Test
    void theJsonReportIsNotRecorded() {
        context.getBean(PqcReadinessController.class).getPqcReadiness(null);

        verify(recorder, never()).recordAsync(any());
    }

    @Test
    void aFailedExportRecordsNothing() throws Exception {
        doAnswer(call -> { throw new IllegalStateException("the stream broke"); })
                .when(service).writeCsv(anyLong(), any(), any());

        try {
            context.getBean(PqcReadinessController.class).exportCsv(new MockHttpServletResponse());
        } catch (IllegalStateException expected) {
            // the failure propagates
        }

        verify(recorder, never()).recordAsync(any());
    }

    @Test
    void theExportNeedsTheSamePermissionAsTheReport() throws Exception {
        PreAuthorize report = PqcReadinessController.class.getMethod("getPqcReadiness", String.class)
                .getAnnotation(PreAuthorize.class);
        PreAuthorize export = PqcReadinessController.class.getMethod("exportCsv",
                jakarta.servlet.http.HttpServletResponse.class).getAnnotation(PreAuthorize.class);

        assertThat(export.value()).isEqualTo(report.value()).contains("certificate:read");
    }

    @Test
    void formatCsvIsRoutedToTheExportAndEveryOtherValueGetsTheJson() throws Exception {
        PqcReadinessService plain = mock(PqcReadinessService.class);
        when(plain.summary(ORG_ID)).thenReturn(EMPTY);
        JsonMapper json = JsonMapper.builder().build();
        MockMvc mvc = MockMvcBuilders.standaloneSetup(new PqcReadinessController(plain))
                .setMessageConverters(new JacksonJsonHttpMessageConverter(json))
                .setControllerAdvice(new GlobalExceptionHandler(json))
                .build();

        mvc.perform(get("/api/v1/pqc-readiness").param("format", "csv"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CONTENT_TYPE, "text/csv;charset=UTF-8"));
        verify(plain).writeCsv(eq(ORG_ID), any(), any());

        mvc.perform(get("/api/v1/pqc-readiness"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summary.total").value(0));
        mvc.perform(get("/api/v1/pqc-readiness").param("format", "json"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith("application/json"));
        // Unknown values keep the pre-CSV behaviour (JSON), so the change stays additive.
        mvc.perform(get("/api/v1/pqc-readiness").param("format", "xml"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith("application/json"));
    }
}
