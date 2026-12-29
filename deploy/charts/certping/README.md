# certping Helm chart

Installs CertPing on Kubernetes: the server, the web app, the notifier and,
by default, a bundled agent. For agents in other clusters or networks, use the
[certping-agent](../certping-agent/README.md) chart.

## Install

You need Helm 3, `kubectl`, `openssl`, an Ingress controller and a DNS name.

### Create the bootstrap Secret

Use the source tree for the same release as the chart. The bootstrap script uses the
Compose secret generator from that tree.

```bash
git clone --depth 1 --branch v0.1.0-beta.2 https://github.com/certping-labs/certping.git
cd certping
kubectl get namespace certping || kubectl create namespace certping
./deploy/charts/certping/create-secret.sh certping.example.com certping
```

You can also download and unpack **Source code (zip)** or **Source code (tar.gz)** from
the release and run the last two commands from the extracted repository.

### Install the chart

```bash
helm install certping oci://ghcr.io/certping-labs/charts/certping \
  --version 0.1.0-beta.2 -n certping \
  --set url=https://certping.example.com
```

With the chart downloaded from the release, use its path, such as
`./certping-0.1.0-beta.2.tgz`, in place of the OCI reference and omit `--version`.
To test a chart from your checkout, use `./deploy/charts/certping`.

`create-secret.sh <domain> [namespace] [secret-name]` creates the Secret
`certping` (or the name you pass). It refuses to replace a Secret that exists,
because its keys must never change. It holds the database and Valkey
passwords, the password pepper, the JWT signing key, the agent gateway and
secret-store keys, and the first admin's password. The server reads every key.
It also creates `certping-agent-keys` (`<secret-name>-agent-keys`), which only
the option [Keep keys away from the server](#keep-keys-away-from-the-server)
uses.

Sign in as `admin`. The first password is never logged; read it from the
Secret:

```bash
kubectl -n certping get secret certping \
  -o jsonpath='{.data.BOOTSTRAP_SUPER_ADMIN_PASSWORD}' | base64 -d; echo
```

You choose a new password at the first sign-in.

## Required values

| Value | Purpose |
| --- | --- |
| `url` | Public URL people and remote agents use. The Ingress serves this host. |
| `existingSecret` | The Secret from `create-secret.sh`. Default `certping`. |

Common optional values:

| Value | Default | Purpose |
| --- | --- | --- |
| `image.tag` | the chart's `appVersion` | Image version. Pin it, or pin digests. |
| `ingress.className`, `ingress.annotations`, `ingress.tlsSecretName` | empty | Ingress settings and the TLS Secret for the host. |
| `notifier.mail.host`, `.port`, `.username`, `.from` | empty, `587` | SMTP. Put the password in the Secret as `MAIL_PASSWORD`. |
| `notifier.mail.starttls`, `notifier.mail.smtpAuth` | `true`, `true` | `MAIL_STARTTLS` and `MAIL_SMTP_AUTH`. Set both `false` for a relay without TLS or sign-in. |
| `sso.oidc.*` | empty | One OpenID Connect provider. Put the client secret in the Secret as `CERTPING_OIDC_CLIENT_SECRET`. See [docs/self-hosting.md](../../../docs/self-hosting.md#single-sign-on-openid-connect). |
| `bundledAgent.enabled` | `true` | The agent beside the server, with the `LOCAL` secret store on a ReadWriteOnce volume. Turn it off when every agent runs elsewhere. While it is on, `server.replicas` must stay at 1 (the chart refuses more). |
| `bundledAgent.separateKeyStore.enabled`, `bundledAgent.separateKeyStore.existingSecret` | `false`, `certping-agent-keys` | [Keep keys away from the server](#keep-keys-away-from-the-server). |
| `bundledAgent.acme.directoryUrl`, `bundledAgent.acme.accountEmail` | Let's Encrypt production, empty | The bundled agent's ACME CA and account contact. |
| `bundledAgent.acme.eab.keyId` | empty | External account binding for a CA that requires it (ZeroSSL, Google Trust Services, SSL.com). Add the HMAC key to the Secret as `ACME_EAB_HMAC_KEY`. |
| `extraCaCerts.configMap` or `extraCaCerts.secret`, `extraCaCerts.key` | empty, `ca.crt` | A PEM file of extra CA certificates trusted by the server, notifier and bundled agent. |
| `server.extraEnv`, `web.extraEnv`, `notifier.extraEnv`, `bundledAgent.extraEnv` (and `extraEnvFrom` for each) | empty | Any other variable for that container. |
| `bootstrapAgentOrganization` | empty | Organization slug of the bundled agent; empty means the first one. |

`values.yaml` documents every value.

## Keep keys away from the server

By default the server container mounts the bundled agent's key volume and has
its encryption key, so it can read the private keys. This gives the agent
container a volume (`<release>-agent-keys`) and a key of its own, which the
server container does not get.

Your values file must hold all your settings, `url` included. If you installed
with `--set` and have no such file, write one first:

```bash
helm get values certping -n certping -o yaml > your-values.yaml
```

Add the option to that file, then upgrade:

```yaml
# your-values.yaml
bundledAgent:
  separateKeyStore:
    enabled: true
```

```bash
helm upgrade certping . -n certping -f your-values.yaml
```

> **Set this in your values file, not with `--set`, and keep it there.**
> `helm upgrade -f` uses only that file and forgets what an earlier command set with `--set`, so the
> next upgrade would turn the option off. The agent then refuses to start, and because it runs in the
> server's pod, the server becomes unready and CertPing is down. Helm still reports `deployed`, even
> with `--wait`.
>
> The pod shows `CrashLoopBackOff`, and `kubectl -n certping logs deploy/certping-server -c agent`
> says that the keys are in the separate key store. They are still there: put the setting back in your
> values file and run the same `helm upgrade` again.

The key comes from the Secret `certping-agent-keys`, which `create-secret.sh`
makes. If you installed with an older version, create it once:

```bash
kubectl -n certping create secret generic certping-agent-keys \
  --from-literal=CERTPING_AGENT_KEY_STORE_KEY="$(openssl rand -base64 32)"
```

Never put that key in the `certping` Secret: the server reads all of it. Back
the new Secret up; without it the keys cannot be read.

Read [what changes](../../../docs/architecture.md#keep-the-bundled-agents-keys-away-from-the-server)
first. In short: certificates can no longer be downloaded from CertPing, keys
you already have are moved at the agent's next start, it cannot be turned off
again, and it does not protect against a cluster administrator or someone who
controls the server.

## PostgreSQL

The chart's own PostgreSQL (`postgres.enabled: true`) is a single pod for
evaluation. **For production, use an external PostgreSQL 14 or newer**: a
managed database or one run by an operator, with backups you have tested.

```yaml
postgres:
  enabled: false
database:
  host: postgres.example.internal
  port: 5432
  name: certping
  username: certping
# DB_PASSWORD comes from the Secret.
```

Size `max_connections` for `server.replicas` x `server.dbPoolSize` (default
40), plus 10 per notifier replica, plus headroom.

## Valkey

The bundled store is Valkey (Redis compatible) and requires the
`REDIS_PASSWORD` key of the Secret. To use your own Redis or Valkey, set
`redis.host` and `redis.enabled: false`; the value names keep the word redis.

## NetworkPolicy

`networkPolicy.enabled` is `true` by default. It needs a CNI that enforces
NetworkPolicy. It limits inbound traffic only:

- PostgreSQL 5432 from the server and the notifier;
- Valkey 6379 from the server;
- the server's internal gRPC port 50051 from the notifier only (it has no
  caller authentication);
- the notifier 8080 from the server;
- the server 8080 and web 3000 from `networkPolicy.ingressFrom`, the web pods
  and the notifier. With `ingressFrom` empty, from anywhere.

Set `ingressFrom` to your ingress controller, for example:

```yaml
networkPolicy:
  ingressFrom:
    - namespaceSelector:
        matchLabels: { kubernetes.io/metadata.name: ingress-nginx }
```

Egress is not restricted, because the server and agents call CAs, DNS
providers, cloud APIs and SMTP servers that cannot be listed in advance.

## Upgrade

1. Read the release notes for every version between yours and the target.
2. Back up the database, the Secret and the bundled agent's secrets volume
   (with separate keys, also its `-agent-keys` volume and Secret).
3. `helm upgrade certping . -n certping -f your-values.yaml --set image.tag=<version>`

`your-values.yaml` must hold every other setting: Helm forgets what an earlier
command set with `--set`. If you [keep keys away from the server](#keep-keys-away-from-the-server)
and the file lacks that setting, the server goes down.

The server runs database migrations at startup. They are forward-only, so the
rollback is a restore of the backup with the old images. Keep the same Secret
across upgrades.

A Secret made by an older `create-secret.sh` may lack `REDIS_PASSWORD`. Add it
before upgrading:

```bash
kubectl -n certping patch secret certping --type merge \
  -p "{\"stringData\":{\"REDIS_PASSWORD\":\"$(openssl rand -hex 32)\"}}"
```

More in [docs/self-hosting.md](../../../docs/self-hosting.md#upgrading).
