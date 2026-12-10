// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.endpoint;

import jakarta.validation.constraints.NotNull;
import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/** {@code certping.endpoint-tls}: the daily recheck of endpoint TLS readiness and how long a probe job waits. */
@Data
@Component
@Validated
@ConfigurationProperties(prefix = "certping.endpoint-tls")
public class EndpointTlsProperties {

    /** Off stops the daily recheck only; members can still add hosts and check them now. */
    private boolean enabled = true;

    /** Read by the scheduler through its placeholder; kept here so the property is bound and documented. */
    @NotNull
    private String dailyCron = "0 30 3 * * *";

    /** How long a probe job waits on the queue for an agent; its targets show as pending for as long. */
    @NotNull
    private Duration probeTtl = Duration.ofMinutes(30);
}
