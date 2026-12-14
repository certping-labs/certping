// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.policy;

import com.certmanagement.repository.CryptoPolicyRuleRepository;
import com.certmanagement.service.scheduler.CronJobFor;
import com.certmanagement.service.scheduler.DrainableCron;
import com.certmanagement.service.scheduler.SchedulerExecutionPolicy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayDeque;
import java.util.Deque;

/**
 * Every hour, evaluates the crypto policy of each organization with an enabled rule, one organization per drain
 * iteration, so certificate and endpoint changes since the last run raise their alerts. Two replicas may both run
 * it: an organization another one is evaluating is skipped.
 */
@Slf4j
@Service
@CronJobFor(CryptoPolicyEvaluationCron.JOB)
public class CryptoPolicyEvaluationCron implements DrainableCron {

    public static final String JOB = "crypto-policy-evaluation";

    private final CryptoPolicyEvaluator evaluator;
    private final CryptoPolicyRuleRepository rules;
    private final SchedulerExecutionPolicy executionPolicy;

    private Deque<Long> pending;

    public CryptoPolicyEvaluationCron(CryptoPolicyEvaluator evaluator, CryptoPolicyRuleRepository rules,
                                      SchedulerExecutionPolicy executionPolicy) {
        this.evaluator = evaluator;
        this.rules = rules;
        this.executionPolicy = executionPolicy;
    }

    @Override
    public boolean tryProcessOneEligible() {
        if (pending == null) {
            pending = new ArrayDeque<>(rules.findOrganizationsWithEnabledRules());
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
            evaluator.evaluate(organizationId);
        } catch (Exception e) {
            // One organization's failure must not abandon the rest of the drain.
            log.error("[CryptoPolicyEvaluation] organizationId={} failed: {}", organizationId, e.getMessage(), e);
        }
        return true;
    }
}
