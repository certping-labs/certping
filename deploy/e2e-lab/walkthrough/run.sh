#!/usr/bin/env bash
# Copyright Seaionl Inc. and CertPing contributors
# SPDX-License-Identifier: Apache-2.0

# The end-to-end walkthrough (docs/walkthrough.md) on a fresh lab: certificates CertPing did not
# issue are discovered, mapped to workloads, assessed for post-quantum readiness, and replaced.
#   ./run.sh            fresh lab, run the walkthrough, leave it running
#   ./run.sh --down     stop the lab and remove its data
# Like the lab's own run.sh, a fresh run removes the previous lab's data.
set -euo pipefail
cd "$(dirname "$0")/.."

export COMPOSE_FILE=docker-compose.yml:walkthrough/docker-compose.yml
image="${CERTPING_IMAGE:-certping-allinone:dev}"

docker compose down -v --remove-orphans >/dev/null 2>&1 || true
rm -rf .work
[[ "${1:-}" == "--down" ]] && exit 0
if ! docker image inspect "$image" >/dev/null 2>&1; then
  echo "Image $image not found. Run make images, or set CERTPING_IMAGE to a released image." >&2
  exit 2
fi
mkdir -p .work/tls

# Certificates from a company CA that CertPing knows nothing about.
docker run --rm -i -v "$PWD/.work/tls:/tls" -w /tls --entrypoint sh nginx:1.29-alpine -eu <<'SH'
apk add --no-cache openssl >/dev/null
openssl req -x509 -newkey rsa:4096 -nodes -days 3650 -keyout ca.key -out ca.crt -subj "/O=Example Corp/CN=Example Corp Root CA" 2>/dev/null
openssl req -x509 -newkey mldsa65 -nodes -days 3650 -keyout pqca.key -out pqca.crt -subj "/O=Example Corp/CN=Example Corp PQC Root CA" 2>/dev/null
issue() { # name, CA, days, key options
  name=$1 ca=$2 days=$3; shift 3
  printf 'subjectAltName=DNS:%s.lab.test\n' "$name" > ext
  openssl req -new -newkey "$@" -nodes -keyout "$name.key" -out csr -subj "/O=Example Corp/CN=$name.lab.test" 2>/dev/null
  openssl x509 -req -in csr -CA "$ca.crt" -CAkey "$ca.key" -days "$days" -extfile ext -out "$name.crt" 2>/dev/null
}
issue shop ca 60 ec -pkeyopt ec_paramgen_curve:P-256
issue api ca 45 rsa:2048
issue billing ca 20 rsa:2048
issue legacy ca 12 rsa:1024
issue vault pqca 90 mldsa65
issue signer ca 90 mldsa65
rm -f csr ext *.srl
chmod 644 ./*
SH

echo "Starting DNS, test CA, mailbox and the TLS servers"
docker compose up -d dnsapi coredns pebble mailpit tls
for _ in $(seq 1 30); do
  docker compose cp pebble:/test/certs/pebble.minica.pem .work/pebble-ca.pem >/dev/null 2>&1 && break
  sleep 1
done
# CertPing trusts the company CA too, so its endpoint checks see a private CA, not an unknown one.
cat .work/tls/ca.crt >> .work/pebble-ca.pem
echo "Starting Kubernetes (k3s) and CertPing"
docker compose up -d k3s certping
for _ in $(seq 1 150); do
  curl -fsS -o /dev/null http://localhost:8090/api/v1/deployment-info 2>/dev/null && break
  sleep 2
done

python3 -u walkthrough/walkthrough.py
echo
echo "CertPing: http://localhost:8090 (user admin, password in deploy/e2e-lab/.work/admin-password)"
