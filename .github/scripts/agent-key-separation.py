#!/usr/bin/env python3
# Copyright Seaionl Inc. and CertPing contributors
# SPDX-License-Identifier: Apache-2.0
"""Checks what the install kits render for the bundled agent's separate key store: with it on, only
the agent gets the volume and the encryption key. Run by `make helm-lint`; reads no real secret."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy/charts/certping"
COMPOSE = ROOT / "deploy/compose/docker-compose.yml"
KEY = "CERTPING_AGENT_KEY_STORE_KEY"
KEYS_PATH = "/var/lib/certping/agent-keys"
failures = []


def check(ok, what):
    if not ok:
        failures.append(what)


def helm(*args):
    return subprocess.run(["helm", "template", "certping", str(CHART), "--set", "url=https://certping.example.com",
                           *args], capture_output=True, text=True)


def containers(manifests):
    """name -> its YAML text, for the containers of the server Deployment."""
    server = next(doc for doc in manifests.split("\n---") if "kind: Deployment" in doc
                  and re.search(r"^  name: \S*-?server$", doc, re.M))
    body = server.split("\n      containers:\n", 1)[1].split("\n      volumes:\n", 1)[0]
    parts = re.split(r"^        - name: (\S+)$", body, flags=re.M)[1:]
    return dict(zip(parts[::2], parts[1::2]))


def check_chart():
    off = helm()
    check(off.returncode == 0, f"chart does not render: {off.stderr}")
    check("agent-keys" not in off.stdout and KEY not in off.stdout, "chart: the default render mentions the key store")

    on = helm("--set", "bundledAgent.separateKeyStore.enabled=true")
    check(on.returncode == 0, f"chart does not render with separateKeyStore: {on.stderr}")
    pod = containers(on.stdout)
    server, agent = pod["server"], pod["agent"]
    check(KEYS_PATH not in server and "agent-keys" not in server, "chart: the server container mounts the key store")
    check(f'- name: {KEY}\n              value: ""' in server, f"chart: {KEY} is not blanked on the server")
    check("mountPath: /tmp" in server and "- name: agent-tmp" not in server, "chart: the server mounts the agent's /tmp")
    check(f"mountPath: {KEYS_PATH}" in agent, "chart: the agent does not mount the key store")
    check(f"secretKeyRef: {{ name: certping-agent-keys, key: {KEY} }}" in agent, "chart: the agent does not get the key")
    check("- name: agent-tmp\n              mountPath: /tmp" in agent, "chart: the agent shares /tmp with the server")
    for name in ("server", "agent"):
        check('- name: CERTPING_SEPARATE_AGENT_KEYS\n              value: "true"' in pod[name], f"chart: {name} is not told")
    check(on.stdout.count("name: certping-agent-keys\n") >= 1 and "kind: PersistentVolumeClaim" in on.stdout,
          "chart: no volume claim for the key store")

    same = helm("--set", "bundledAgent.separateKeyStore.enabled=true",
                "--set", "bundledAgent.separateKeyStore.existingSecret=certping")
    check(same.returncode != 0, "chart: accepts the server's own Secret for the agent's key")


def check_compose(work):
    # The real layout: the key is in .env, which the server and the notifier load whole.
    env = work / ".env"
    env.write_text(f"CERTPING_SEPARATE_AGENT_KEYS=true\n{KEY}=placeholder\nREDIS_PASSWORD=x\nCERTPING_URL=http://localhost\n")
    for name in ("docker-compose.yml", "java-entrypoint.sh", "Caddyfile", "no-extra-ca.pem"):
        shutil.copy(COMPOSE.parent / name, work / name)
    clean = {k: v for k, v in os.environ.items() if not k.startswith("CERTPING_")}
    out = subprocess.run(["docker", "compose", "-f", str(work / "docker-compose.yml"), "config", "--format", "json"],
                         capture_output=True, text=True, env=clean)
    if out.returncode != 0:
        failures.append(f"compose does not render: {out.stderr}")
        return
    services = json.loads(out.stdout)["services"]
    for name, service in services.items():
        if name in ("agent", "volume-init"):
            continue
        check(not (service.get("environment") or {}).get(KEY), f"compose: {name} gets {KEY}")
        check(all(v.get("source") != "agent-keys" for v in service.get("volumes", [])), f"compose: {name} mounts agent-keys")
    agent = services["agent"]
    check(agent["environment"].get(KEY) == "placeholder", "compose: the agent does not get the key")
    check(any(v.get("source") == "agent-keys" and v["target"] == KEYS_PATH for v in agent["volumes"]),
          "compose: the agent does not mount agent-keys")
    check(services["server"]["environment"].get("CERTPING_SEPARATE_AGENT_KEYS") == "true", "compose: the server is not told")


def main():
    done = []
    if shutil.which("helm"):
        check_chart()
        done.append("chart")
    if shutil.which("docker"):
        with tempfile.TemporaryDirectory() as work:
            check_compose(Path(work))
        done.append("compose")
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print(f"agent key separation: {', '.join(done) or 'nothing to check'} ok")


if __name__ == "__main__":
    main()
