// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.deployment.verification;

import com.certmanagement.service.scheduler.CronJobFor;
import com.certmanagement.service.scheduler.DrainableCron;
import com.certmanagement.service.scheduler.SchedulerExecutionPolicy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.util.ArrayDeque;
import java.util.Deque;

/** Moves every due deployment check one step. Replicas may both run it: a check is locked while it moves. */
@Slf4j
@Service
@RequiredArgsConstructor
@CronJobFor(DeploymentVerificationCron.JOB)
public class DeploymentVerificationCron implements DrainableCron {

    public static final String JOB = "deployment-verification";

    private final DeploymentVerificationService service;
    private final DeploymentVerificationStore store;
    private final SchedulerExecutionPolicy executionPolicy;
    private final Clock clock;

    private Deque<DeploymentVerificationStore.Due> pending;

    /** Most installations check nothing, and this job runs every 15 seconds. */
    @Override
    public boolean nothingToDo() {
        if (pending == null) {
            pending = new ArrayDeque<>(store.due(OffsetDateTime.now(clock)));
        }
        if (pending.isEmpty()) {
            pending = null;
            return true;
        }
        return false;
    }

    @Override
    public boolean tryProcessOneEligible() {
        if (pending == null) {
            pending = new ArrayDeque<>(store.due(OffsetDateTime.now(clock)));
        }
        DeploymentVerificationStore.Due due = pending.poll();
        if (due == null) {
            pending = null;
            return false;
        }
        if (executionPolicy.canProcessForOrg(JOB, due.organizationId())) {
            try {
                service.advance(due.id());
            } catch (Exception e) {
                // One check's failure must not hold up the rest; it is still due at the next run.
                log.error("[DeploymentVerification] check {} failed: {}", due.id(), e.getMessage(), e);
            }
        }
        return true;
    }
}
