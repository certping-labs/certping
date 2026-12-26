#!/usr/bin/env bash
# Copyright Seaionl Inc. and CertPing contributors
# SPDX-License-Identifier: Apache-2.0

# The end-to-end walkthrough (docs/walkthrough.md) on a fresh lab: certificates CertPing did not
# issue are discovered, mapped to workloads, assessed for post-quantum readiness, and replaced.
#   ./run.sh            fresh lab, run every step before the replacement, leave it running
#   ./run.sh --replace  replace the weakest certificate in the running lab
#   ./run.sh --down     stop the lab and remove its data
# Uses the image in CERTPING_IMAGE (default certping-allinone:dev, built by make images).
# Like the lab's own run.sh, a fresh run removes the previous lab's data.
set -euo pipefail
cd "$(dirname "$0")/.."

export COMPOSE_FILE=docker-compose.yml:walkthrough/docker-compose.yml
image="${CERTPING_IMAGE:-certping-allinone:dev}"

case "${1:-}" in
  "") ;;
  --replace) exec python3 -u walkthrough/walkthrough.py --replace ;;
  --down)
    docker compose down -v --remove-orphans
    rm -rf .work
    exit 0 ;;
  *) echo "Unknown option $1: use --replace or --down" >&2; exit 2 ;;
esac

# Before anything is removed: a missing image must not cost an earlier lab its data.
if ! docker image inspect "$image" >/dev/null 2>&1; then
  if [[ -z "${CERTPING_IMAGE:-}" ]]; then
    echo "Image $image not found. Run make images, or set CERTPING_IMAGE to a released image." >&2
    exit 2
  fi
  docker pull "$image"
fi
docker compose down -v --remove-orphans
rm -rf .work
mkdir -p .work/tls

# Certificates from a company CA that CertPing knows nothing about.
docker run --rm -i -v "$PWD/.work/tls:/tls" -w /tls --entrypoint sh nginx:1.29-alpine -eu <<'SH'
# openssl prints progress on stderr: show it only when a command fails.
exec 3>&2 2>/tmp/log
trap '[ $? -eq 0 ] || cat /tmp/log >&3' EXIT
apk add --no-cache openssl >/dev/null
openssl req -x509 -newkey rsa:4096 -nodes -days 3650 -keyout ca.key -out ca.crt -subj "/O=Example Corp/CN=Example Corp Root CA"
openssl req -x509 -newkey mldsa65 -nodes -days 3650 -keyout pqca.key -out pqca.crt -subj "/O=Example Corp/CN=Example Corp PQC Root CA"
issue() { # name, CA, days, key options
  name=$1 ca=$2 days=$3; shift 3
  printf 'subjectAltName=DNS:%s.lab.test\n' "$name" > ext
  openssl req -new -newkey "$@" -nodes -keyout "$name.key" -out csr -subj "/O=Example Corp/CN=$name.lab.test"
  openssl x509 -req -in csr -CA "$ca.crt" -CAkey "$ca.key" -days "$days" -extfile ext -out "$name.crt"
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
if [[ ! -s .work/pebble-ca.pem ]]; then
  echo "The test CA (pebble) did not start; see docker compose logs pebble" >&2
  exit 1
fi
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
