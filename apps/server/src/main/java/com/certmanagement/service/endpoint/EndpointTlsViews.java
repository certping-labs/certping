// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.endpoint;

import com.certmanagement.dto.pqc.EndpointTls.Certificate;
import com.certmanagement.dto.pqc.EndpointTls.Detail;
import com.certmanagement.dto.pqc.EndpointTls.Endpoint;
import com.certmanagement.dto.pqc.EndpointTls.HistoryEntry;
import com.certmanagement.dto.pqc.EndpointTls.LastCheck;
import com.certmanagement.dto.pqc.EndpointTls.Summary;
import com.certmanagement.dto.pqc.PqcReadinessReport.QuantumStatus;
import com.certmanagement.dto.pqc.PqcScoring.Check;
import com.certmanagement.entity.EndpointTlsCheckEntity;
import com.certmanagement.entity.EndpointTlsTargetEntity;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Handshake;
import com.certmanagement.messaging.model.EndpointTlsProbeResponse.Result;
import com.certmanagement.service.cbom.PqcReadinessService;
import com.certmanagement.service.pqc.PqcScore;
import org.springframework.stereotype.Component;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/** Turns stored targets and checks into the API's views. */
@Component
class EndpointTlsViews {

    static final String CNSA_NOTE = "Approved for now under NSA's interim CNSA 1.0 (classical, not post-quantum)";
    static final String COMPLETED = "HANDSHAKE_COMPLETED";

    private final PqcReadinessService readiness;
    private final ObjectMapper objectMapper;

    EndpointTlsViews(PqcReadinessService readiness, ObjectMapper objectMapper) {
        this.readiness = readiness;
        this.objectMapper = objectMapper;
    }

    Endpoint endpoint(EndpointTlsTargetEntity target, EndpointTlsCheckEntity last, OffsetDateTime now) {
        return new Endpoint(target.getEndpointXref(), target.getHost(), target.getPort(), target.getSource(),
                target.isPending(now), lastCheck(last), target.getAgentErrorCode());
    }

    /** {@code history} is newest first. */
    Detail detail(EndpointTlsTargetEntity target, List<EndpointTlsCheckEntity> history, OffsetDateTime now) {
        EndpointTlsCheckEntity last = history.isEmpty() ? null : history.get(0);
        List<Check> checks = last == null || last.getChecksJson() == null ? List.of()
                : objectMapper.convertValue(last.getChecksJson(), new TypeReference<List<Check>>() { });
        return new Detail(target.getEndpointXref(), target.getHost(), target.getPort(), target.getSource(),
                target.isPending(now), lastCheck(last), checks, chain(last),
                history.stream().map(c -> new HistoryEntry(c.getCheckedAt().toInstant().toString(), c.getOutcome(),
                        c.getScore(), c.getGrade(), c.getTlsVersion(),
                        COMPLETED.equals(c.getOutcome()) ? PqcScore.keyExchangeGroup(result(c)) : null,
                        c.getPostQuantumKeyExchange())).toList());
    }

    static Summary summary(List<Endpoint> endpoints) {
        List<LastCheck> checked = endpoints.stream().map(Endpoint::lastCheck).filter(Objects::nonNull).toList();
        List<Integer> scores = checked.stream().map(LastCheck::score).filter(Objects::nonNull).toList();
        Integer average = scores.isEmpty() ? null
                : (int) Math.round(scores.stream().mapToInt(Integer::intValue).average().orElse(0));
        return new Summary(endpoints.size(), checked.size(),
                (int) checked.stream().filter(c -> Boolean.TRUE.equals(c.postQuantumKeyExchange())).count(),
                (int) checked.stream().filter(c -> Boolean.TRUE.equals(c.tls13Only())).count(), average);
    }

    LastCheck lastCheck(EndpointTlsCheckEntity check) {
        if (check == null) {
            return null;
        }
        Result result = result(check);
        boolean completed = COMPLETED.equals(check.getOutcome());
        return new LastCheck(check.getCheckedAt().toInstant().toString(), check.getOutcome(),
                check.getTlsVersion(), tls13Only(result),
                completed ? PqcScore.keyExchangeGroup(result) : null, completed ? check.getPostQuantumKeyExchange() : null,
                completed ? leaf(result) : null, check.getScore(), check.getGrade(), check.getGradeCap(),
                check.getMethod(), completed ? null : result.getErrorCode(), completed ? null : result.getErrorMessage());
    }

    /**
     * True for TLS 1.3 with TLS 1.2 and TLS 1.0/1.1 both refused; false when either was accepted (or TLS 1.2 was
     * the best the server had); null when either was not tested or the handshake did not complete.
     */
    static Boolean tls13Only(Result r) {
        if (!COMPLETED.equals(r.getOutcome())) {
            return null;
        }
        if (!PqcScore.TLS_13.equals(r.getTlsVersion()) || accepted(r.getTls12()) || accepted(r.getLegacyTls())) {
            return false;
        }
        return refused(r.getTls12()) && refused(r.getLegacyTls()) ? Boolean.TRUE : null;
    }

    Certificate leaf(Result result) {
        if (result.getCertificates() == null || result.getCertificates().isEmpty()) {
            return null;
        }
        var leaf = result.getCertificates().get(0);
        QuantumStatus status = quantumStatus(leaf.getKeyAlgorithm(), leaf.getKeyBits(), leaf.getCurve());
        boolean cnsa = cnsa10Interim(leaf.getKeyAlgorithm(), leaf.getKeyBits(), leaf.getCurve());
        return new Certificate(leaf.getKeyAlgorithm(), leaf.getKeyBits(), leaf.getCurve(), result.getChainTrust(),
                status, status.quantumVulnerable(),
                cnsa, cnsa ? CNSA_NOTE : null);
    }

    /** NSA's interim CNSA 1.0 approves ECDSA on P-384 and RSA of 3072 bits or more; it is still classical. */
    static boolean cnsa10Interim(String keyAlgorithm, Integer keyBits, String curve) {
        if ("ECDSA".equals(keyAlgorithm)) {
            return curve != null ? "P-384".equals(curve) : Integer.valueOf(384).equals(keyBits);
        }
        return "RSA".equals(keyAlgorithm) && keyBits != null && keyBits >= 3072;
    }

    QuantumStatus quantumStatus(String keyAlgorithm, Integer keyBits, String curve) {
        String algorithm = keyAlgorithm == null ? null : switch (keyAlgorithm) {
            case "RSA" -> "RSA";
            case "ECDSA" -> "EC";
            case "ED25519" -> "Ed25519";
            case "ED448" -> "Ed448";
            default -> null;
        };
        return readiness.classify(algorithm, keyBits, curve);
    }

    private List<JsonNode> chain(EndpointTlsCheckEntity check) {
        if (check == null || !check.getResultJson().path("certificates").isArray()) {
            return List.of();
        }
        List<JsonNode> chain = new ArrayList<>();
        for (JsonNode certificate : check.getResultJson().path("certificates")) {
            if (!certificate.isObject()) {
                continue;
            }
            ObjectNode copy = ((ObjectNode) certificate).deepCopy();
            JsonNode bits = certificate.path("keyBits");
            QuantumStatus status = quantumStatus(textOrNull(certificate.path("keyAlgorithm")),
                    bits.isNumber() ? bits.asInt() : null, textOrNull(certificate.path("curve")));
            copy.put("quantumStatus", status.name());
            chain.add(copy);
        }
        return chain;
    }

    Result result(EndpointTlsCheckEntity check) {
        return objectMapper.treeToValue(check.getResultJson(), Result.class);
    }

    private static String textOrNull(JsonNode node) {
        return node.isString() ? node.asString() : null;
    }

    private static boolean accepted(Handshake handshake) {
        return handshake != null && PqcScore.ACCEPTED.equals(handshake.getAcceptance());
    }

    private static boolean refused(Handshake handshake) {
        return handshake != null && PqcScore.REFUSED.equals(handshake.getAcceptance());
    }
}
