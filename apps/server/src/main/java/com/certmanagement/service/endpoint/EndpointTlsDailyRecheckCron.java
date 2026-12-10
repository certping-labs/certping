// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.endpoint;

import com.certmanagement.service.scheduler.CronJobFor;
import com.certmanagement.service.scheduler.DrainableCron;
import com.certmanagement.service.scheduler.SchedulerExecutionPolicy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayDeque;
import java.util.Deque;

/**
 * Once a day, per organization: sync the MANAGED targets from its current managed certificates, then queue a
 * probe of every target. One organization per drain iteration. Two replicas may both run it: the sync inserts
 * with {@code ON CONFLICT DO NOTHING} and the probe claim skips targets another run has just queued.
 */
@Slf4j
@Service
@CronJobFor(EndpointTlsDailyRecheckCron.JOB)
public class EndpointTlsDailyRecheckCron implements DrainableCron {

    public static final String JOB = "endpoint-tls-daily-recheck";

    private final EndpointTlsService service;
    private final EndpointTlsStore store;
    private final EndpointTlsProperties properties;
    private final SchedulerExecutionPolicy executionPolicy;

    private Deque<Long> pending;

    public EndpointTlsDailyRecheckCron(EndpointTlsService service, EndpointTlsStore store,
                                       EndpointTlsProperties properties, SchedulerExecutionPolicy executionPolicy) {
        this.service = service;
        this.store = store;
        this.properties = properties;
        this.executionPolicy = executionPolicy;
    }

    @Override
    public boolean tryProcessOneEligible() {
        if (!properties.isEnabled()) {
            pending = null;
            return false;
        }
        if (pending == null) {
            pending = new ArrayDeque<>(store.organizationsToRecheck());
            log.info("[EndpointTlsDailyRecheck] {} organization(s) to recheck", pending.size());
        }
        Long organizationId = pending.poll();
        if (organizationId == null) {
            pending = null;
            return false;
        }
        if (!executionPolicy.canProcessForOrg(JOB, organizationId)) {
            return true;
        }
        try {
            service.syncManaged(organizationId);
            int queued = service.queueDaily(organizationId);
            log.info("[EndpointTlsDailyRecheck] organizationId={} queued={}", organizationId, queued);
        } catch (Exception e) {
            // One organization's failure must not abandon the rest of the drain.
            log.error("[EndpointTlsDailyRecheck] organizationId={} failed: {}", organizationId, e.getMessage(), e);
        }
        return true;
    }
}
