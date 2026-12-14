// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.controller;

import com.certmanagement.annotation.FeatureGated;
import com.certmanagement.audit.AuditEventType;
import com.certmanagement.audit.AuditedRead;
import com.certmanagement.constants.FeatureFlags;
import com.certmanagement.constants.Paths;
import com.certmanagement.dto.pqc.PqcReadinessReport;
import com.certmanagement.dto.pqc.PqcReadinessReport.CertDetail;
import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.exception.BadRequestException;
import com.certmanagement.security.OrgResolver;
import com.certmanagement.service.cbom.PqcReadinessService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;

import static com.certmanagement.security.Permissions.CERTIFICATE_READ;

@Slf4j
@RestController
@FeatureGated(FeatureFlags.PQC_READINESS)
@RequiredArgsConstructor
@Tag(name = "PQC Readiness", description = "Post-Quantum Cryptography readiness assessment for organisation certificates")
public class PqcReadinessController {

    private final PqcReadinessService pqcReadinessService;

    static final String CSV = "csv";
    static final String CSV_CONTENT_TYPE = "text/csv;charset=UTF-8";
    /** The CSV's row count, sent before the rows (as the audit export's {@code X-Audit-Export-Rows}). */
    static final String ROWS_HEADER = "X-Pqc-Export-Rows";

    @GetMapping(Paths.PQC_READINESS)
    @PreAuthorize("hasPermission(null, '" + CERTIFICATE_READ + "')")
    @Operation(summary = "Get the PQC readiness summary for the organisation's certificates",
               description = "JSON by default (format=json). format=csv exports every certificate of the list "
                           + "instead, each with its action, deadline and priority.")
    public ResponseEntity<PqcReadinessReport> getPqcReadiness(
            @Parameter(description = "json (default) or csv") @RequestParam(required = false) String format) {
        if (format != null && !format.isBlank() && !"json".equalsIgnoreCase(format.trim())) {
            // format=csv (lower case) is routed to exportCsv; anything else is not a format.
            throw new BadRequestException("Invalid format: use format=json or format=csv (lower case)");
        }
        Long organizationId = OrgResolver.fromJwt();
        log.info("Generating PQC readiness summary for organization: {}", organizationId);
        return ResponseEntity.ok(pqcReadinessService.summary(organizationId));
    }

    /**
     * The certificate list as CSV: every managed, discovered and IoT certificate with its quantum status, action,
     * IR 8547 and US federal deadlines, priority and advice. Same permission as the report; recorded in the
     * Access view as {@code access.pqc_readiness_exported} once the file is written.
     */
    @GetMapping(value = Paths.PQC_READINESS, params = "format=" + CSV, produces = CSV_CONTENT_TYPE)
    @AuditedRead(AuditEventType.ACCESS_PQC_READINESS_EXPORTED)
    @PreAuthorize("hasPermission(null, '" + CERTIFICATE_READ + "')")
    @Operation(summary = "Export the PQC readiness certificate list as CSV",
               description = "One row per certificate (managed, discovered and IoT) with its action "
                           + "(MIGRATE_KEY_EXCHANGE, MIGRATE_SIGNATURE, REPLACE_NOW, ...), priority, NIST IR 8547 "
                           + "deadline and US federal deadline. Recorded in the audit log's Access view.")
    public void exportCsv(HttpServletResponse response) throws IOException {
        Long organizationId = OrgResolver.fromJwt();
        log.info("Exporting PQC readiness CSV for organization: {}", organizationId);
        response.setContentType(CSV_CONTENT_TYPE);
        response.setHeader(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"pqc-readiness.csv\"");
        Writer out = new BufferedWriter(new OutputStreamWriter(response.getOutputStream(), StandardCharsets.UTF_8));
        pqcReadinessService.writeCsv(organizationId, out, rows -> response.setHeader(ROWS_HEADER, Long.toString(rows)));
        out.flush();
    }

    @GetMapping(Paths.PQC_READINESS_CERTIFICATES)
    @PreAuthorize("hasPermission(null, '" + CERTIFICATE_READ + "')")
    @Operation(summary = "List the organisation's certificates with their PQC classification, paged")
    public ResponseEntity<Page<CertDetail>> listCertificates(
            @RequestParam(required = false) QuantumStatus quantumStatus,
            @PageableDefault(size = 15, sort = "createdAt", direction = Sort.Direction.DESC) Pageable pageable) {
        Long organizationId = OrgResolver.fromJwt();
        return ResponseEntity.ok(pqcReadinessService.certificates(organizationId, quantumStatus, pageable));
    }
}
