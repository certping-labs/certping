#!/usr/bin/env bash
# Copyright Seaionl Inc. and CertPing contributors
# SPDX-License-Identifier: Apache-2.0

# Creates the Kubernetes Secret the certping chart reads, with fresh random keys.
#
#   ./create-secret.sh certping.example.com [namespace] [secret-name]
#
# Uses the same generator as the Compose install. The Secret holds the database and Valkey
# passwords (DB_PASSWORD, REDIS_PASSWORD), the password pepper, the JWT signing key, the agent
# gateway and secret-store keys and the first Platform Super Admin (BOOTSTRAP_SUPER_ADMIN_*, with
# a generated password). The server reads every key through envFrom. Back it up:
# without it the database's encrypted values cannot be read.
#
# A second Secret, <secret-name>-agent-keys, holds the key of the bundled agent's own key store
# (bundledAgent.separateKeyStore). The server never gets it. For an installation that has the first
# Secret already, only the second one is created.
set -euo pipefail

domain="${1:?usage: create-secret.sh <domain> [namespace] [secret-name]}"
namespace="${2:-default}"
name="${3:-certping}"
here="$(cd "$(dirname "$0")" && pwd)"

command -v kubectl >/dev/null || { echo "kubectl is required" >&2; exit 1; }
agent_name="$name-agent-keys"
exists() { kubectl -n "$namespace" get secret "$1" >/dev/null 2>&1; }
if exists "$name" && exists "$agent_name"; then
  echo "Secrets $namespace/$name and $agent_name already exist; not replacing them (their keys must not change)." >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
CERTPING_ENV_FILE="$work/env" "$here/../../compose/setup.sh" "$domain" >/dev/null

# setup.sh single-quotes every value for shells and Compose; kubectl takes them literally.
grep -E "^[A-Z0-9_]+=" "$work/env" | sed -E "s/^([A-Z0-9_]+)='(.*)'$/\1=\2/" > "$work/plain"

grep '^CERTPING_AGENT_KEY_STORE_KEY=' "$work/plain" > "$work/agent"
grep -vE '^CERTPING_(AGENT_KEY_STORE_KEY|SEPARATE_AGENT_KEYS)=' "$work/plain" > "$work/server"
exists "$agent_name" || kubectl -n "$namespace" create secret generic "$agent_name" --from-env-file="$work/agent"
if exists "$name"; then
  echo "Secret $namespace/$name already exists and was not changed."
  exit 0
fi
kubectl -n "$namespace" create secret generic "$name" --from-env-file="$work/server"
admin_user="$(sed -nE "s/^BOOTSTRAP_SUPER_ADMIN_USERNAME=(.*)$/\1/p" "$work/plain")"
cat <<MSG
Created Secret $namespace/$name.

The server creates the first Platform Super Admin from this Secret at its first start:
  username: $admin_user
  password: kubectl -n $namespace get secret $name \\
              -o jsonpath='{.data.BOOTSTRAP_SUPER_ADMIN_PASSWORD}' | base64 -d; echo
You are asked to choose a new password at the first sign-in.
MSG
