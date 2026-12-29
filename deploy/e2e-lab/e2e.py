#!/usr/bin/env python3
# Copyright Seaionl Inc. and CertPing contributors
# SPDX-License-Identifier: Apache-2.0

"""CertPing end-to-end check against the local lab (docker-compose.yml in this folder).

Drives the same API the web app uses, and checks every result where it really lands:
sign-in, password change, DNS and Kubernetes credentials, issuance through a real ACME DNS-01
challenge, deployment into Kubernetes, discovery of that certificate and of what TLS endpoints serve, renewal and redeployment,
the check that an endpoint serves the new certificate, agent groups, and email. Exits non-zero on the first failure. Run it through run.sh.
"""
import base64
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

BASE = os.environ.get("CERTPING_E2E_URL", "http://localhost:8090")
MAILPIT = os.environ.get("CERTPING_E2E_MAILPIT", "http://localhost:8025")
HERE = os.path.dirname(os.path.abspath(__file__))
DOMAIN = "app.lab.test"
NAMESPACE = "lab"
SECRET_NAME = "app-lab-test-tls"
results = []


def compose(*args, check=True):
    out = subprocess.run(["docker", "compose", *args], cwd=HERE, capture_output=True, text=True)
    if check and out.returncode != 0:
        raise RuntimeError(f"docker compose {' '.join(args)} failed: {out.stderr.strip()}")
    return out.stdout


def kubectl(*args, stdin=None):
    out = subprocess.run(["docker", "compose", "exec", "-T", "k3s", "kubectl", *args],
                         cwd=HERE, capture_output=True, text=True, input=stdin)
    if out.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {out.stderr.strip()}")
    return out.stdout


def http(method, path, token=None, body=None, base=BASE, ok=(200, 201, 202, 204)):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read()
        status = e.code
    payload = json.loads(raw) if raw else None
    if status not in ok:
        raise RuntimeError(f"{method} {path} -> {status}: {raw[:500].decode(errors='replace')}")
    return payload


def step(name):
    def wrap(fn):
        def run(*a, **kw):
            started = time.time()
            print(f"... {name}", flush=True)
            try:
                value = fn(*a, **kw)
            except Exception as e:
                results.append((name, False, str(e)))
                print(f"FAIL {name}: {e}", flush=True)
                summary()
                sys.exit(1)
            results.append((name, True, f"{time.time() - started:.0f}s"))
            print(f"PASS {name} ({time.time() - started:.0f}s)", flush=True)
            return value
        return run
    return wrap


def wait_for(what, fn, timeout=300, interval=5):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(interval)
    raise RuntimeError(f"timed out after {timeout}s waiting for {what}")


def serial_of_pem(pem):
    out = subprocess.run(["openssl", "x509", "-noout", "-serial"], input=pem,
                         capture_output=True, text=True, check=True).stdout
    return out.strip().split("=", 1)[1].upper().lstrip("0")


def norm_serial(value):
    return re.sub(r"[^0-9A-F]", "", (value or "").upper()).lstrip("0")


@step("First admin signs in with the generated password and must change it")
def sign_in():
    # The log never shows the password; certping-admin reads it from the volume's config.env.
    details = compose("exec", "-T", "certping", "certping-admin")
    match = re.search(r"Password:\s+(\S+)", details)
    if not match:
        raise RuntimeError("no generated password from certping-admin")
    old = match.group(1)
    login = http("POST", "/api/auth/login", body={"identifier": "admin", "password": old}, ok=(200, 401))
    if login is None or "token" not in login:
        # Already changed by an earlier run of this script on the same volume.
        new = open(os.path.join(HERE, ".work", "admin-password")).read().strip()
        return http("POST", "/api/auth/login", body={"identifier": "admin", "password": new})["token"]
    if not login.get("mustChangePassword"):
        raise RuntimeError("mustChangePassword should be true for the generated password")
    new = "Lab-" + secrets.token_urlsafe(18) + "9a!"
    http("POST", "/api/auth/change-password", login["token"],
         {"currentPassword": old, "newPassword": new, "confirmPassword": new})
    with open(os.path.join(HERE, ".work", "admin-password"), "w") as f:
        f.write(new)
    again = http("POST", "/api/auth/login", body={"identifier": "admin", "password": new})
    if again.get("mustChangePassword"):
        raise RuntimeError("mustChangePassword still true after the change")
    return again["token"]


@step("DNS credential (CertPing DNS API) is accepted")
def dns_credential(token):
    key = "cpk_live_lab12345" + secrets.token_hex(12)
    cred = http("POST", "/api/v1/credentials/dns", token, {
        "provider": "CERTPING",
        "description": "Lab DNS",
        "credJson": {"apiKey": key},
        "configJson": {"tokenId": 1, "tokenPrefix": "cpk_live_lab12345",
                       "expiresAt": "2030-01-01T00:00:00Z"},
    })
    return cred["credentialXref"]


@step("Kubernetes deployment credential (service account token) is accepted")
def k8s_credential(token):
    wait_for("k3s API", lambda: "Ready" in kubectl("get", "nodes"), timeout=120)
    manifest = f"""
apiVersion: v1
kind: Namespace
metadata: {{name: {NAMESPACE}}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {{name: certping, namespace: {NAMESPACE}}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {{name: certping-secrets, namespace: {NAMESPACE}}}
rules:
- apiGroups: [""]
  resources: [secrets]
  verbs: [get, list, watch, create, update, patch, delete]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {{name: certping-secrets, namespace: {NAMESPACE}}}
roleRef: {{apiGroup: rbac.authorization.k8s.io, kind: Role, name: certping-secrets}}
subjects: [{{kind: ServiceAccount, name: certping, namespace: {NAMESPACE}}}]
"""
    kubectl("apply", "-f", "-", stdin=manifest)
    sa_token = kubectl("-n", NAMESPACE, "create", "token", "certping", "--duration=24h").strip()
    ca = compose("exec", "-T", "k3s", "cat", "/var/lib/rancher/k3s/server/tls/server-ca.crt")
    cred = http("POST", "/api/v1/credentials/deployment", token, {
        "provider": "KUBERNETES_SECRETS",
        "description": "Lab cluster",
        "configJson": {"authMethod": "SA_TOKEN", "clusterName": "lab", "namespaces": [NAMESPACE]},
        "credJson": {"apiServer": "https://k3s:6443", "bearerToken": sa_token, "caCertPem": ca},
    })
    return cred["credentialXref"]


def get_cert(token, xref):
    return http("GET", f"/api/v1/certs/{xref}", token)


def cert_status(cert):
    return (cert.get("status") or cert.get("certStatus") or "").upper()


def secret_serial():
    # The certificate can turn active a moment before the agent writes the secret, so a missing
    # secret is "not yet" for wait_for, not a failure.
    try:
        raw = kubectl("-n", NAMESPACE, "get", "secret", SECRET_NAME, "-o", "jsonpath={.data.tls\\.crt}")
    except RuntimeError as e:
        if "NotFound" in str(e):
            return None
        raise
    return serial_of_pem(base64.b64decode(raw).decode()) if raw else None


@step("Certificate is issued through a real ACME DNS-01 challenge and deployed to Kubernetes")
def issue(token, dns_xref, k8s_xref):
    resp = http("POST", "/api/v1/certs/issue", token, {
        "domain": DOMAIN, "wildcard": False, "san": False, "caProvider": "LETS_ENCRYPT",
        "dnsCredentialXref": dns_xref,
        "deploymentTargets": [k8s_xref],
        "deploymentTargetConfigs": [{
            "deploymentCredentialXref": k8s_xref,
            "config": {"nsSecretMap": [{NAMESPACE: SECRET_NAME}]},
        }],
    })
    xref = resp.get("certXref") or resp.get("certificateXref") or (resp.get("certificate") or {}).get("certXref")
    if not xref:
        raise RuntimeError(f"no certXref in issue response: {resp}")

    def issued():
        cert = get_cert(token, xref)
        status = cert_status(cert)
        if status in ("FAILED", "ERROR"):
            raise RuntimeError(f"issuance failed: {json.dumps(cert)[:600]}")
        return cert if status in ("ACTIVE", "ISSUED") else None

    cert = wait_for("issuance", issued, timeout=420)
    deployed = wait_for("the Kubernetes secret", lambda: secret_serial(), timeout=300)
    api_serial = norm_serial(cert.get("serialNumber") or cert.get("serial"))
    if api_serial and api_serial != deployed:
        raise RuntimeError(f"secret serial {deployed} differs from the issued serial {api_serial}")
    return xref, deployed


SECRET_FIELD = re.compile(r"(secret|password|private.?key|api.?key|key.?value|pem|credjson)", re.I)


def secret_fields(node, path=""):
    """Every field name in the response that could carry key material ("keyType" is allowed)."""
    found = []
    if isinstance(node, dict):
        for key, value in node.items():
            if SECRET_FIELD.search(key):
                found.append(f"{path}.{key}")
            found += secret_fields(value, f"{path}.{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            found += secret_fields(value, f"{path}[{i}]")
    return found


@step("Certificate authorities show the agent's ACME account (Pebble, CUSTOM) and no key material")
def certificate_authorities(token):
    def account_reported():
        resp = http("GET", "/api/v1/certificate-authorities", token)
        le = next((a for a in resp.get("authorities", []) if a.get("id") == "LETS_ENCRYPT"), None)
        if not le or le.get("status") != "CONFIGURED":
            return None
        for agent in le.get("agents") or []:
            acme = agent.get("acme") or {}
            if acme.get("environment") == "CUSTOM" and acme.get("accountUrl"):
                return resp
        return None

    # The agent reports a new account with its next heartbeat tick, a few seconds after issuance.
    resp = wait_for("the ACME account in the certificate authorities", account_reported, timeout=120)
    body = json.dumps(resp)
    for marker in ("-----BEGIN", "PRIVATE KEY"):
        if marker in body:
            raise RuntimeError(f"certificate authorities response contains {marker!r}")
    leaked = secret_fields(resp)
    if leaked:
        raise RuntimeError(f"certificate authorities response has secret-like fields: {leaked}")
    ids = [a.get("id") for a in resp["authorities"]]
    if ids != ["LETS_ENCRYPT", "DIGICERT", "GLOBALSIGN"]:
        raise RuntimeError(f"unexpected authorities: {ids}")


@step("Agents page shows the bundled agent online with what it reports, and no secrets")
def agents_page(token):
    def bundled_online():
        resp = http("GET", "/api/v1/agents", token)
        for agent in resp.get("agents") or []:
            if agent.get("bundled") is True and agent.get("status") == "ONLINE" and agent.get("version"):
                return resp, agent
        return None

    # The agent sends its info with the next heartbeat after it starts.
    resp, agent = wait_for("the bundled agent online on the Agents page", bundled_online, timeout=180)
    problems = []
    if agent.get("secretStore") != "LOCAL":
        problems.append(f"secretStore={agent.get('secretStore')!r}")
    if agent.get("maxConcurrentJobs") != 8:
        problems.append(f"maxConcurrentJobs={agent.get('maxConcurrentJobs')!r}")
    caps = agent.get("capabilities") or {}
    for kind in ("deploymentTargets", "discoveryTargets", "dnsProviders"):
        if not caps.get(kind):
            problems.append(f"no {kind}")
    if problems:
        raise RuntimeError(f"bundled agent reports {problems}: {agent}")
    body = json.dumps(resp)
    for marker in ("-----BEGIN", "PRIVATE KEY"):
        if marker in body:
            raise RuntimeError(f"agents response contains {marker!r}")
    # Only the token prefix (cpa_ and six characters) may appear, never a whole token.
    if re.search(r"cpa_[A-Za-z0-9_-]{7,}", body):
        raise RuntimeError("agents response contains an agent token")
    # secretStore names the provider (LOCAL), not a secret.
    leaked = [f for f in secret_fields(resp) if not f.endswith(".secretStore")]
    if leaked:
        raise RuntimeError(f"agents response has secret-like fields: {leaked}")
    return agent


@step("Agent keeps its keys apart: the Agents page says so and the server refuses a download")
def keys_apart(token, xref):
    agent = next(a for a in http("GET", "/api/v1/agents", token)["agents"] if a.get("bundled"))
    if agent.get("separateKeyStore") is not True:
        raise RuntimeError(f"the bundled agent does not report a separate key store: {agent}")
    for fmt in ("PRIVATE_KEY_PEM", "FULLCHAIN_PEM"):
        refused = http("POST", f"/api/v1/certs/{xref}/export", token, {"format": fmt}, ok=(409,))
        if refused.get("reason") != "KEPT_BY_AGENT":
            raise RuntimeError(f"download of {fmt} was not refused as expected: {refused}")


@step("Kubernetes discovery finds the deployed certificate and marks it managed")
def discover(token, k8s_xref, serial):
    http("POST", "/api/v1/discovery/trigger", token,
         {"targetType": "KUBERNETES_SECRETS", "credentialXref": k8s_xref})

    def found():
        page = http("GET", "/api/v1/discovery/certs?size=100", token)
        items = page.get("content") or page.get("items") or []
        for item in items:
            if norm_serial(item.get("serialNumber")) == serial:
                return item
        return None

    item = wait_for("the discovered certificate", found, timeout=300)
    if item.get("managed") is not True:
        raise RuntimeError(f"discovered certificate is not marked managed: {item}")

    def scans_finished():
        configs = http("GET", "/api/v1/discovery/trigger", token) or []
        configs = configs if isinstance(configs, list) else configs.get("items", [])
        running = [c for c in configs if (c.get("status") or "").upper() in ("STARTED", "IN_PROGRESS")]
        return not running

    wait_for("the scan status to show complete (not stuck as running)", scans_finished, timeout=120)


class OutsideAgent(threading.Thread):
    """A second agent of the organization: its own token, polling its queue the way the agent does."""

    def __init__(self, agent_token):
        super().__init__(daemon=True)
        self.token, self.jobs, self.polls, self.error, self.stopped = agent_token, [], 0, None, False

    def run(self):
        try:
            while not self.stopped:
                self.jobs += http("GET", "/api/v1/agent-gateway/messages?queue=inbound&max=5&waitSeconds=2", self.token)
                self.polls += 1
        except Exception as e:
            self.error = e

    def received(self, message_type):
        if self.error:
            raise RuntimeError(f"the second agent could not poll: {self.error}")
        return [j for j in self.jobs if j["applicationProperties"].get("MessageType") == message_type]


@step("Agent groups: only the agents of a credential's group get its jobs and may answer them")
def agent_groups(token, bundled, k8s_xref):
    created = http("POST", "/api/v1/agent-tokens", token, {"name": "outside", "serverUrl": BASE})
    outside_id = str(created["token"]["id"])
    outside = OutsideAgent(created["value"])

    def assign(group, agent_ids, credentials):
        body = {"name": "Kubernetes", "agentIds": agent_ids, "credentialXrefs": credentials}
        path = "/api/v1/agent-groups" + (f"/{group}" if group else "")
        return http("PUT" if group else "POST", path, token, body)["id"]

    def scan(ok=(200, 201, 202)):
        http("POST", "/api/v1/discovery/trigger", token,
             {"targetType": "KUBERNETES_SECRETS", "credentialXref": k8s_xref}, ok=ok)
        return psql("SELECT request_id || ' ' || status FROM discovery_scan WHERE target_type = 'KUBERNETES_SECRETS' "
                    "ORDER BY requested_at DESC LIMIT 1").split()[0]

    def scan_status(request_id):
        return psql(f"SELECT status FROM discovery_scan WHERE request_id = '{request_id}'")

    # A group without an agent: the scan is refused, not left waiting.
    group = assign(None, [], [k8s_xref])
    scan(ok=(409,))

    # The second agent alone in the group gets the scan, and the bundled agent never does.
    assign(group, [outside_id], [k8s_xref])
    outside.start()
    request_id = scan()
    job = wait_for("the scan at the agent in the group",
                   lambda: outside.received("CERT_DISCOVERY"), timeout=60, interval=1)[0]
    if request_id not in job["body"]:
        raise RuntimeError(f"the second agent got another scan: {job['body']}")
    holder = psql(f"SELECT claimed_by_agent_token_id FROM message_queue WHERE id = {job['id']}")
    if holder != outside_id:
        raise RuntimeError(f"the scan is held by agent {holder}, not {outside_id}")

    # Out of the group, it hands the job back: only the bundled agent is given it again.
    assign(group, [bundled], [k8s_xref])
    outside.jobs.clear()
    http("POST", f"/api/v1/agent-gateway/messages/{job['id']}/abandon?queue=inbound", outside.token,
         {"lockToken": job["lockToken"]})
    wait_for("the scan from the bundled agent", lambda: scan_status(request_id) == "COMPLETE", timeout=120, interval=2)

    # An answer to a job the agent was not given changes nothing.
    request_id = scan()
    http("POST", "/api/v1/agent-gateway/messages", outside.token, {
        "queue": "outbound", "applicationProperties": {"MessageType": "AGENT_ERROR"},
        "body": json.dumps({"requestId": request_id, "originalMessageType": "CERT_DISCOVERY",
                            "errorCode": "FORGED", "errorDetail": "forged"})})
    wait_for("the forged answer in the dead letters", lambda: psql(
        "SELECT count(*) FROM message_queue WHERE status = 'DEAD' AND dead_reason = 'JobNotGiven' "
        f"AND body LIKE '%{request_id}%'") == "1", timeout=60, interval=1)
    wait_for("the scan from the bundled agent", lambda: scan_status(request_id) == "COMPLETE", timeout=120, interval=2)
    polls = outside.polls
    wait_for("two more polls of the second agent", lambda: outside.polls >= polls + 2, timeout=30, interval=1)
    if outside.received("CERT_DISCOVERY"):
        raise RuntimeError(f"the agent outside the group was given its job: {outside.jobs}")

    outside.stopped = True
    outside.join(timeout=10)
    assign(group, [], [])
    http("DELETE", f"/api/v1/agent-groups/{group}", token)
    http("DELETE", f"/api/v1/agent-tokens/{outside_id}", token)


@step("Renewal issues a new certificate and redeploys it to Kubernetes")
def renew(token, xref, old_serial):
    http("POST", f"/api/v1/certs/{xref}/renew", token, {})
    new = wait_for("the renewed certificate in Kubernetes",
                   lambda: (s := secret_serial()) != old_serial and s, timeout=420)
    return new


@step("A Secret another tool manages is refused, and replaced only with explicit takeover")
def secret_ownership(token, xref, k8s_xref, serial):
    name = "foreign-tls"
    made = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                           "-subj", "/CN=other-tool", "-keyout", "-", "-out", "-"],
                          capture_output=True, text=True, check=True).stdout
    kubectl("apply", "-f", "-", stdin=json.dumps({
        "apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
        "metadata": {"name": name, "namespace": NAMESPACE,
                     "annotations": {"cert-manager.io/certificate-name": "web"}},
        "stringData": {"tls.crt": made[made.index("-----BEGIN CERTIFICATE"):],
                       "tls.key": made[:made.index("-----BEGIN CERTIFICATE")]}}))

    def held():
        raw = kubectl("-n", NAMESPACE, "get", "secret", name, "-o", "jsonpath={.data.tls\\.crt}")
        return serial_of_pem(base64.b64decode(raw).decode())

    before = held()

    def deploy(**extra):
        http("POST", f"/api/v1/certs/{xref}/deploy", token, {
            "deploymentCredentialXref": k8s_xref, "targetType": "KUBERNETES_SECRETS", "useDefault": False,
            "config": [{NAMESPACE: name}], **extra})

    deploy()
    wait_for("the refusal in the deployment history",
             lambda: "CertPing does not manage it" in json.dumps(
                 http("GET", f"/api/v1/deployments?certificateXref={xref}&size=20", token)), timeout=180)
    if held() != before:
        raise RuntimeError("the refused deployment changed the other tool's Secret")

    deploy(allowTakeover=True)
    wait_for("the issued certificate in the Secret after takeover", lambda: held() == serial, timeout=180)

    # Later renewals go to the lab's own Secret again.
    http("POST", f"/api/v1/certs/{xref}/deploy", token, {
        "deploymentCredentialXref": k8s_xref, "targetType": "KUBERNETES_SECRETS", "useDefault": False,
        "config": [{NAMESPACE: SECRET_NAME}]})


# Two TLS servers on the cluster node that serve the deployed Secret. nginx reads a certificate only when it
# starts or reloads: the first one reloads, the second never does, like a pod that needs a restart.
RELOADING_PORT, STALE_PORT = 18443, 18444
TLS_SERVERS = "".join(f"""
apiVersion: v1
kind: ConfigMap
metadata: {{name: {name}, namespace: {NAMESPACE}}}
data:
  default.conf: |
    server {{ listen {port} ssl; ssl_certificate /tls/tls.crt; ssl_certificate_key /tls/tls.key; }}
---
apiVersion: v1
kind: Pod
metadata: {{name: {name}, namespace: {NAMESPACE}}}
spec:
  hostNetwork: true
  containers:
  - name: nginx
    image: nginx:1.29-alpine
    command: ["sh", "-c", "{command}"]
    volumeMounts:
    - {{name: tls, mountPath: /tls}}
    - {{name: conf, mountPath: /etc/nginx/conf.d}}
  volumes:
  - {{name: tls, secret: {{secretName: {SECRET_NAME}}}}}
  - {{name: conf, configMap: {{name: {name}}}}}
---
""" for name, port, command in (
    ("tls-reloading", RELOADING_PORT, "(while sleep 5; do nginx -s reload; done) & exec nginx -g 'daemon off;'"),
    ("tls-stale", STALE_PORT, "exec nginx -g 'daemon off;'")))


def served_serial(port):
    out = subprocess.run(["docker", "compose", "exec", "-T", "certping", "sh", "-c",
                          f"openssl s_client -connect k3s:{port} -servername {DOMAIN} </dev/null 2>/dev/null"],
                         cwd=HERE, capture_output=True, text=True).stdout
    return serial_of_pem(out) if "BEGIN CERTIFICATE" in out else None


@step("TLS endpoint discovery finds what nginx and an SMTP server with STARTTLS serve")
def discover_endpoints(token, serial):
    scope = {"targets": ["k3s", "mailpit"], "tlsPorts": [RELOADING_PORT], "smtpPorts": [1025], "activeScanApproved": True}

    def save(expected=(200, 201), **changes):
        return http("POST", "/api/v1/credentials/discovery", token, {
            "provider": "TLS_ENDPOINTS", "description": "Lab endpoints", "configJson": {**scope, **changes}}, ok=expected)

    save((400,), activeScanApproved=False)
    save((400,), targets=["10.0.0.0/16"])
    save((400,), targets=["169.254.169.254"])

    xref = save()["credentialXref"]
    http("POST", "/api/v1/discovery/trigger", token, {"targetType": "TLS_ENDPOINTS", "credentialXref": xref})

    def scanned():
        configs = http("GET", "/api/v1/discovery/trigger", token)
        configs = configs if isinstance(configs, list) else configs.get("items", [])
        return next((c for c in configs if c.get("credentialXref") == xref
                     and c.get("status") not in ("READY", "STARTED", "IN_PROGRESS")), None)

    scan = wait_for("the endpoint scan to finish", scanned, timeout=180)
    # Every target is tried on every port, so the two pairs nobody listens on are reported.
    unread = sorted(s.get("scopeId") for s in scan.get("failedScopes") or [])
    if scan["status"] != "PARTIAL" or unread != ["k3s:1025", f"mailpit:{RELOADING_PORT}"]:
        raise RuntimeError(f"unexpected scan result: {scan}")

    rows = {r["resourceId"]: r for r in http("GET", "/api/v1/discovery/certs?size=100", token)["content"]
            if r["targetType"] == "TLS_ENDPOINTS"}
    nginx, smtp = f"tls://k3s:{RELOADING_PORT}", "tls://mailpit:1025"
    if sorted(rows) != [nginx, smtp]:
        raise RuntimeError(f"unexpected endpoints in the inventory: {sorted(rows)}")
    if norm_serial(rows[nginx]["serialNumber"]) != serial or rows[nginx]["managed"] is not True:
        raise RuntimeError(f"nginx serves CertPing's certificate, but the inventory says: {rows[nginx]}")
    if rows[smtp]["domain"] != "mailpit" or rows[smtp]["managed"] is not False or not rows[smtp]["notAfter"]:
        raise RuntimeError(f"unexpected certificate of the SMTP server: {rows[smtp]}")
    for resource, protocol in ((nginx, "TLS"), (smtp, "SMTP_STARTTLS")):
        served = http("GET", f"/api/v1/discovery/certs/{rows[resource]['id']}", token)["providerData"]
        print(f"    {resource}: {served['tlsVersion']}, {served['keyExchangeGroup']}, {served['chainTrust']}", flush=True)
        if served["protocol"] != protocol or served["tlsVersion"] != "TLS 1.3" or not served["keyExchangeGroup"] \
                or not served["chain"]:
            raise RuntimeError(f"unexpected endpoint details: {served}")

    report = http("GET", "/api/v1/pqc-readiness/certificates?size=100", token)["content"]
    if not any(c.get("commonName") == "mailpit" and c.get("hndlRisk") in ("LOW", "HIGH") for c in report):
        raise RuntimeError(f"the SMTP server's certificate is not rated in the PQC report: {report}")
    cbom = http("GET", "/api/v1/cbom", token)["components"]
    protocols = [c["name"] for c in cbom if c["cryptoProperties"]["assetType"] == "protocol"]
    if not {f"TLS k3s:{RELOADING_PORT}", "TLS mailpit:1025"} <= set(protocols):
        raise RuntimeError(f"the CBOM misses an endpoint: {protocols}")
    if not any("mailpit" in json.dumps(c) for c in cbom if c["cryptoProperties"]["assetType"] == "certificate"):
        raise RuntimeError("the CBOM misses the SMTP server's certificate")


def check_endpoint(token, k8s_xref, *ports, minutes=5):
    http("PUT", f"/api/v1/certs/domains/{DOMAIN}/credential-config/deployment-targets/{k8s_xref}", token, {
        "verification": {"endpoints": [{"host": "k3s", "port": p, "serverName": DOMAIN} for p in ports],
                         "retryMinutes": minutes}})


def endpoint_check(token, serial):
    """The endpoint check of the deployment that installed the certificate with this serial number."""
    items = http("GET", "/api/v1/deployments?size=50", token)["items"]
    found = [d for d in items if norm_serial(d.get("serialNumber")) == serial and d.get("verification")]
    if found and found[0]["status"] != "SUCCESS":
        raise RuntimeError(f"the check changed the deployment's result: {found[0]}")
    return found[0]["verification"] if found else None


def finished_check(token, serial):
    check = wait_for("the endpoint check to finish",
                     lambda: (c := endpoint_check(token, serial)) and c["status"] != "PENDING" and c, timeout=480)
    print(f"    {check['status']} after {check['attempts']} attempt(s): {check['userMessage']}", flush=True)
    return check


@step("TLS endpoints serve the deployed Secret, and the target checks one after each deployment")
def serve_secret(token, k8s_xref, serial):
    kubectl("apply", "-f", "-", stdin=TLS_SERVERS)
    for port in (RELOADING_PORT, STALE_PORT):
        wait_for(f"the deployed certificate on port {port}", lambda: served_serial(port) == serial)
    check_endpoint(token, k8s_xref, RELOADING_PORT)


@step("The endpoint serves the new certificate after the renewal, and the deployment shows it verified")
def endpoint_verified(token, serial):
    check = finished_check(token, serial)
    if check["status"] != "VERIFIED" or served_serial(RELOADING_PORT) != serial:
        raise RuntimeError(f"the endpoint was not verified: {check}")


@step("An endpoint that keeps the old certificate is reported once, and the deployment stays successful")
def endpoint_not_switched(token, k8s_xref, first_serial):
    check_endpoint(token, k8s_xref, STALE_PORT, minutes=1)
    serial = secret_serial()
    cert_xref = next(d["certificateXref"] for d in http("GET", "/api/v1/deployments?size=50", token)["items"]
                     if norm_serial(d.get("serialNumber")) == serial)
    http("POST", f"/api/v1/certs/{cert_xref}/deploy", token, {
        "deploymentCredentialXref": k8s_xref, "targetType": "KUBERNETES_SECRETS", "useDefault": False,
        "config": [{NAMESPACE: SECRET_NAME}]})

    def reported():
        items = http("GET", "/api/v1/deployments?size=50", token)["items"]
        return next((d for d in items if (d.get("verification") or {}).get("status") == "OTHER_CERTIFICATE"), None)

    deployment = wait_for("the check to report the old certificate", reported, timeout=300)
    print(f"    {deployment['verification']['userMessage']}", flush=True)
    if deployment["status"] != "SUCCESS" or served_serial(STALE_PORT) != first_serial:
        raise RuntimeError(f"unexpected deployment or served certificate: {deployment}")

    def notices():
        page = http("GET", "/api/v1/messages", base=MAILPIT)
        return [m for m in page.get("messages", []) if "not confirmed" in m.get("Subject", "")]

    wait_for("the email about the endpoint", notices, timeout=120)
    time.sleep(45)  # three more runs of the check's job
    if len(notices()) != 1:
        raise RuntimeError(f"expected one email about the endpoint, got {len(notices())}")
    check_endpoint(token, k8s_xref)

def psql(sql):
    return compose("exec", "-T", "certping", "su", "postgres", "-c",
                   f"psql -d certping -v ON_ERROR_STOP=1 -tAc \"{sql}\"").strip()


@step("Expiry alert email is sent for a certificate inside the 14-day window")
def expiry_alert():
    # Pebble certificates last ten days, so the 14-day alert is due at the next job run (every minute here).
    def alert():
        page = http("GET", "/api/v1/messages", base=MAILPIT)
        subjects = [m.get("Subject", "") for m in page.get("messages", [])]
        return [s for s in subjects if "expir" in s.lower()] or None

    return wait_for("an expiry alert email", alert, timeout=240)


@step("Scheduler renews a due certificate on its own and redeploys it")
def auto_renew(xref, old_serial):
    # Move the renewal date to now, as if the certificate had aged; the renewal job runs every minute.
    # Renewal moves the schedule to the new certificate record, so target the live schedule row.
    changed = psql("UPDATE renewal_schedule SET renewal_eligible_at = now() - interval '1 minute' "
                   "WHERE enabled AND NOT is_deleted RETURNING certificate_xref")
    if not changed:
        raise RuntimeError("no active renewal schedule to move")
    return wait_for("the scheduler's renewal in Kubernetes",
                    lambda: (s := secret_serial()) != old_serial and s, timeout=300)


@step("Locked-out admin recovers with certping-admin reset-password (no email needed)")
def admin_reset():
    out = compose("exec", "-T", "certping", "certping-admin", "reset-password", "admin")
    match = re.search(r"token=(\S+)", out)
    if not match:
        raise RuntimeError(f"no reset link in: {out}")
    new = "Reset-" + secrets.token_urlsafe(18) + "7b!"
    http("PUT", f"/api/auth/reset-password/{match.group(1)}", body={"newPassword": new, "confirmPassword": new})
    token = http("POST", "/api/auth/login", body={"identifier": "admin", "password": new})["token"]
    with open(os.path.join(HERE, ".work", "admin-password"), "w") as f:
        f.write(new)
    return token


@step("Reset links never reach the notification list or the stored records")
def reset_links_hidden(token):
    email_address = psql("SELECT email FROM users WHERE lower(username) = 'admin' AND NOT is_deleted LIMIT 1")
    if not email_address:
        raise RuntimeError("no email for the admin user")
    http("POST", "/api/auth/forgot-password", body={"email": email_address})

    def reset_mail():
        page = http("GET", "/api/v1/messages", base=MAILPIT)
        return [m for m in page.get("messages", []) if "reset" in (m.get("Subject") or "").lower()] or None

    wait_for("the forgot-password email", reset_mail, timeout=180)

    def reset_record():
        page = http("GET", "/api/notifications?size=100", token)
        rows = (page or {}).get("data") or []
        return page if any((r.get("templateName") or "") == "reset-password" for r in rows) else None

    page = wait_for("the reset-password record in the notification list", reset_record, timeout=120)
    listed = json.dumps(page)
    leaks = [marker for marker in ("token=", "payloadJson", "reset-password?", "eyJ") if marker in listed]
    if leaks:
        raise RuntimeError(f"notification list exposes {leaks}: {listed[:600]}")
    stored = psql("SELECT count(*) FROM notification_records WHERE payload_json ~ 'token=' "
                  "OR payload_json ~ '\\\"resetLink\\\":\\\"http'")
    if stored != "0":
        raise RuntimeError(f"{stored} notification records still store a reset link or token")


@step("Value summary counts the work CertPing did (hours saved, renewals, deployments)")
def value_summary(token):
    v = http("GET", "/api/v1/certs/value-summary", token)
    expected = {"issuances": 1, "renewals": 2, "scheduledRenewals": 1, "automatedDeployments": 3}
    wrong = {k: v.get(k) for k, n in expected.items() if (v.get(k) or 0) < n}
    if wrong or v.get("minutesSaved", 0) <= 0:
        raise RuntimeError(f"value summary is short: {v}")
    return v


@step("Email reaches the mailbox")
def email():
    def any_mail():
        page = http("GET", "/api/v1/messages", base=MAILPIT)
        return page if page.get("total", 0) > 0 else None

    page = wait_for("an email in Mailpit", any_mail, timeout=180)
    return [m.get("Subject") for m in page.get("messages", [])]


def summary():
    print("\n=== End-to-end summary ===")
    for name, passed, detail in results:
        print(f"{'PASS' if passed else 'FAIL'}  {name}  ({detail})")


def main():
    os.makedirs(os.path.join(HERE, ".work"), exist_ok=True)
    token = sign_in()
    dns_xref = dns_credential(token)
    k8s_xref = k8s_credential(token)
    xref, serial = issue(token, dns_xref, k8s_xref)
    certificate_authorities(token)
    bundled = agents_page(token)
    if os.environ.get("CERTPING_SEPARATE_AGENT_KEYS") == "true":
        keys_apart(token, xref)
    discover(token, k8s_xref, serial)
    agent_groups(token, bundled["agentId"], k8s_xref)
    secret_ownership(token, xref, k8s_xref, serial)
    serve_secret(token, k8s_xref, serial)
    discover_endpoints(token, serial)
    renewed = renew(token, xref, serial)
    endpoint_verified(token, renewed)
    endpoint_not_switched(token, k8s_xref, serial)
    subjects = email()
    expiry_alert()
    auto_renew(xref, renewed)
    token = admin_reset()
    reset_links_hidden(token)
    value = value_summary(token)
    print("Value summary:", {k: value[k] for k in ("minutesSaved", "renewals", "scheduledRenewals",
                                                   "automatedDeployments", "renewedBeforeExpiry")})
    summary()
    print("Emails:", subjects)


if __name__ == "__main__":
    main()
