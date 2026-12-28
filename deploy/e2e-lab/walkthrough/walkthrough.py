#!/usr/bin/env python3
# Copyright Seaionl Inc. and CertPing contributors
# SPDX-License-Identifier: Apache-2.0

"""The walkthrough in docs/walkthrough.md, run and checked against the end-to-end lab by run.sh."""
import base64
import json
import os
import ssl
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import e2e  # noqa: E402
from e2e import HERE, compose, http, kubectl, step, wait_for  # noqa: E402

TLS = os.path.join(HERE, ".work", "tls")
TLS_IP = "172.30.0.60"
NAMESPACE = "shop"
# Certificate, and the workload that mounts it (None: only stored).
SECRETS = {"shop": "storefront", "api": "checkout-api", "billing": "billing", "legacy": "legacy-portal",
           "vault": None, "signer": None}
ENDPOINTS = {"shop.lab.test": 443, "api.lab.test": 8443, "billing.lab.test": 9443}


def read(name):
    with open(os.path.join(TLS, name)) as f:
        return f.read()


@step("Six certificates CertPing did not issue are in the cluster, four of them in use")
def existing_certificates():
    wait_for("k3s API", lambda: "Ready" in kubectl("get", "nodes"), timeout=120, interval=2)
    items = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NAMESPACE}}]
    for name, workload in SECRETS.items():
        items.append({"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
                      "metadata": {"name": f"{name}-tls", "namespace": NAMESPACE},
                      "stringData": {"tls.crt": read(f"{name}.crt"), "tls.key": read(f"{name}.key")}})
        if workload:
            items.append({
                "apiVersion": "apps/v1", "kind": "Deployment",
                "metadata": {"name": workload, "namespace": NAMESPACE},
                "spec": {"replicas": 1, "selector": {"matchLabels": {"app": workload}},
                         "template": {"metadata": {"labels": {"app": workload}}, "spec": {
                             "containers": [{"name": "web", "image": "rancher/mirrored-pause:3.6",
                                             "volumeMounts": [{"name": "tls", "mountPath": "/tls"}]}],
                             "volumes": [{"name": "tls", "secret": {"secretName": f"{name}-tls"}}]}}}})
    role = [{"apiGroups": [""], "resources": ["secrets"],
             "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
            {"apiGroups": [""], "resources": ["services", "pods"], "verbs": ["get", "list"]},
            {"apiGroups": ["networking.k8s.io"], "resources": ["ingresses"], "verbs": ["get", "list"]},
            {"apiGroups": ["apps"], "resources": ["deployments", "replicasets", "statefulsets", "daemonsets"],
             "verbs": ["get", "list"]},
            {"apiGroups": ["batch"], "resources": ["jobs", "cronjobs"], "verbs": ["get", "list"]}]
    items += [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "certping", "namespace": NAMESPACE}},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
         "metadata": {"name": "certping", "namespace": NAMESPACE}, "rules": role},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
         "metadata": {"name": "certping", "namespace": NAMESPACE},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "certping"},
         "subjects": [{"kind": "ServiceAccount", "name": "certping", "namespace": NAMESPACE}]}]
    kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))


@step("The cluster is connected")
def connect_cluster(token):
    sa_token = kubectl("-n", NAMESPACE, "create", "token", "certping", "--duration=24h").strip()
    ca = compose("exec", "-T", "k3s", "cat", "/var/lib/rancher/k3s/server/tls/server-ca.crt")
    return http("POST", "/api/v1/credentials/deployment", token, {
        "provider": "KUBERNETES_SECRETS", "description": "Shop cluster",
        "configJson": {"authMethod": "SA_TOKEN", "clusterName": "shop-cluster", "namespaces": [NAMESPACE]},
        "credJson": {"apiServer": "https://k3s:6443", "bearerToken": sa_token, "caCertPem": ca},
    })["credentialXref"]


@step("Discovery finds all six, not managed by CertPing, and names the workloads that use them")
def discover(token, k8s_xref):
    scan(token, k8s_xref)

    def found():
        items = http("GET", "/api/v1/discovery/certs?size=100", token).get("content") or []
        return items if len(items) >= len(SECRETS) else None

    items = wait_for("the discovered certificates", found, timeout=180, interval=2)
    if any(item.get("managed") for item in items):
        raise RuntimeError("a certificate CertPing did not issue is marked managed")
    for name, workload in SECRETS.items():
        used_by = next(i["inUseBy"] for i in items if i["domain"] == f"{name}.lab.test")
        if workload and not any(workload in user for user in used_by):
            raise RuntimeError(f"{name} is used by {workload}, but discovery says {used_by}")


@step("Endpoint checks tell the three key exchanges apart")
def check_endpoints(token):
    for host in ENDPOINTS:
        dns("POST", {"recordType": "A", "host": host.split(".")[0], "value": TLS_IP, "ttl": 60})
    # CoreDNS reloads the zone file about once a second.
    for host in ENDPOINTS:
        wait_for(f"{host} in DNS", lambda: TLS_IP in compose("exec", "-T", "certping", "getent", "hosts", host,
                                                             check=False), timeout=30, interval=1)
    for host, port in ENDPOINTS.items():
        http("POST", "/api/v1/pqc-readiness/endpoints", token, {"host": host, "port": port})
    http("POST", "/api/v1/pqc-readiness/endpoints/check", token, {})

    def checked():
        rows = http("GET", "/api/v1/pqc-readiness/endpoints", token)["endpoints"]
        rows = {r["host"]: r["lastCheck"] for r in rows if r["host"] in ENDPOINTS and not r["pending"]}
        return rows if len(rows) == 3 and all(rows.values()) else None

    rows = wait_for("the endpoint checks", checked, timeout=180, interval=2)
    for host, row in rows.items():
        print(f"    {host}: {row['outcome']} {row['tlsVersion']} {row['keyExchange'] or 'classical'} "
              f"score {row['score']} grade {row['grade']}")
    if rows["shop.lab.test"]["keyExchange"] != "X25519MLKEM768" or rows["api.lab.test"]["postQuantumKeyExchange"]:
        raise RuntimeError(f"unexpected key exchange: {rows}")


@step("The PQC readiness report rates every certificate, with the right harvest-now risk")
def readiness(token):
    rows = {r["commonName"]: r for r in
            http("GET", "/api/v1/pqc-readiness/certificates?size=50", token)["content"]}
    for name, r in sorted(rows.items()):
        print(f"    {name}: {r['publicKeyAlgorithm']} {r['keySize'] or ''} {r['quantumStatus']} "
              f"HNDL {r['hndlRisk']} -> {r['action']['kind']} ({r['action']['priority']})")
    expected = {"legacy.lab.test": ("DISALLOWED_NOW", None), "vault.lab.test": ("PQC_COMPLIANT", None),
                "signer.lab.test": ("DEPRECATED_2030", None), "shop.lab.test": ("DEPRECATED_2030", "LOW"),
                "api.lab.test": ("DEPRECATED_2030", "HIGH"), "billing.lab.test": ("DEPRECATED_2030", "HIGH")}
    for name, (status, hndl) in expected.items():
        row = rows.get(name) or {}
        if row.get("quantumStatus") != status or (hndl and row.get("hndlRisk") != hndl):
            raise RuntimeError(f"{name}: expected {status} {hndl}, got {row}")


@step("The CBOM lists the same six certificates")
def cbom(token):
    bom = http("GET", "/api/v1/cbom", token)
    certificates = [c for c in bom["components"]
                    if c.get("cryptoProperties", {}).get("assetType") == "certificate"]
    if len(certificates) != len(SECRETS):
        raise RuntimeError(f"{len(certificates)} certificates in the CBOM")


@step("A policy rule flags the endpoints without a hybrid key exchange")
def policy(token):
    http("POST", "/api/v1/pqc-readiness/policy/rules", token,
         {"kind": "ENDPOINT_PQ_KEY_EXCHANGE", "params": {"minimum": "HYBRID"}, "severity": "CRITICAL"})
    http("POST", "/api/v1/pqc-readiness/policy/rules", token,
         {"kind": "CERT_MIN_KEY_SIZE", "params": {"family": "RSA", "minBits": 2048}, "severity": "CRITICAL"})

    def flagged():
        rules = http("GET", "/api/v1/pqc-readiness/policy/rules", token)["rules"]
        counts = {r["kind"]: r["violations"] for r in rules}
        return counts if counts == {"ENDPOINT_PQ_KEY_EXCHANGE": 2, "CERT_MIN_KEY_SIZE": 1} else None

    wait_for("the violations", flagged, timeout=90, interval=2)


@step("The disallowed certificate is replaced through ACME and deployed over the old Secret")
def replace(token, k8s_xref):
    dns_xref = e2e.dns_credential(token)
    http("POST", "/api/v1/certs/issue", token, {
        "domain": "legacy.lab.test", "wildcard": False, "san": False, "caProvider": "LETS_ENCRYPT",
        "dnsCredentialXref": dns_xref, "deploymentTargets": [k8s_xref],
        "deploymentTargetConfigs": [{"deploymentCredentialXref": k8s_xref,
                                     "config": {"nsSecretMap": [{NAMESPACE: "legacy-tls"}],
                                                "allowTakeover": True}}]})
    old = ssl.PEM_cert_to_DER_cert(read("legacy.crt"))

    def replaced():
        raw = kubectl("-n", NAMESPACE, "get", "secret", "legacy-tls", "-o", "jsonpath={.data.tls\\.crt}")
        pem = base64.b64decode(raw).decode().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
        return ssl.PEM_cert_to_DER_cert(pem) != old

    wait_for("the new certificate in the Secret", replaced, timeout=300, interval=3)


@step("A new scan shows the new certificate as managed, and the RSA key size rule passes")
def rescan(token, k8s_xref):
    scan(token, k8s_xref)

    def managed():
        items = http("GET", "/api/v1/discovery/certs?size=100", token).get("content") or []
        return any(i["domain"] == "legacy.lab.test" and i["managed"] for i in items)

    wait_for("the managed certificate in discovery", managed, timeout=180, interval=2)
    http("POST", "/api/v1/pqc-readiness/policy/evaluate", token, {})

    def passes():
        rules = http("GET", "/api/v1/pqc-readiness/policy/rules", token)["rules"]
        return [r["violations"] for r in rules if r["kind"] == "CERT_MIN_KEY_SIZE"] == [0]

    wait_for("the RSA key size rule to pass", passes, timeout=90, interval=2)


def scan(token, k8s_xref):
    http("POST", "/api/v1/discovery/trigger", token,
         {"targetType": "KUBERNETES_SECRETS", "credentialXref": k8s_xref})


def dns(method, record):
    """Add a record to the lab zone, as the agent does."""
    script = ("import json,sys,urllib.request as u;u.urlopen(u.Request("
              "'http://localhost:8080/api/v1/domains/token-api/dns/zones/lab.test/records',"
              f"method='{method}',data=sys.stdin.buffer.read(),"
              "headers={'Authorization':'Bearer cpk_live_walkthrough'}))")
    subprocess.run(["docker", "compose", "exec", "-T", "dnsapi", "python", "-c", script], cwd=HERE,
                   input=json.dumps(record), text=True, check=True, capture_output=True)


def main():
    token = e2e.sign_in()
    if "--replace" in sys.argv:
        clusters = http("GET", "/api/v1/credentials?type=DEPLOYMENT", token)["items"]
        k8s_xref = next(c["credentialXref"] for c in clusters if c["provider"] == "KUBERNETES_SECRETS")
        replace(token, k8s_xref)
        rescan(token, k8s_xref)
        e2e.summary()
        return
    existing_certificates()
    k8s_xref = connect_cluster(token)
    discover(token, k8s_xref)
    check_endpoints(token)
    readiness(token)
    cbom(token)
    policy(token)
    e2e.summary()


if __name__ == "__main__":
    main()
