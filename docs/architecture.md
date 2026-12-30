# Architecture

One rule shapes the rest of CertPing's design: nothing connects into an agent. The server keeps
the records and decides what should happen. Agents do every job that reaches outside (CAs, DNS,
clouds, clusters) and keep the private keys. Agents only make outgoing HTTPS calls to the server,
so they work behind firewalls, and the keys stay in the agent's secret store. This page explains
the pieces, how they connect, and what that design costs. The ideas behind organizations, agents
and credentials are in [Concepts](#concepts).

## The pieces

| Piece | Folder | What it does | Listens on |
| --- | --- | --- | --- |
| Web | `apps/web` | The screens. No data of its own | 3000 (internal) |
| Server | `apps/server` | API, sign-in, certificate records, scheduler, job queue, agent gateway, audit log, PQC readiness | 8080 (internal), gRPC 50051 (internal) |
| Agent | `apps/agent` | CA and ACME orders, DNS challenges, deployments, discovery scans, endpoint TLS checks. Generates and stores private keys | Nothing |
| Notifier | `apps/notifier` | Email delivery, with retries. Slack, Teams, PagerDuty and ServiceNow are called by the server | Nothing |
| PostgreSQL | | All data, including the job queue | 5432 (internal) |
| Valkey (Redis compatible) | | Signed-out tokens and short caches. Password required. CertPing keeps working if it is down | 6379 (internal) |
| Caddy | `deploy/all-in-one` | HTTPS front door; sends `/api/*` to the server and everything else to the web app | 80, 443 |

## How they connect

```mermaid
flowchart LR
  user([Browser]) -->|HTTPS 443| caddy[Caddy]
  caddy -->|/api/*| server[Server]
  caddy -->|other paths| web[Web]
  server --> pg[(PostgreSQL<br/>data and job queue)]
  server --> redis[(Valkey)]
  notifier[Notifier] -->|HTTPS: get messages| server
  notifier -->|gRPC: is this alert muted?| server
  notifier --> out([Your SMTP server])
  server --> chat([Slack, Teams, PagerDuty, ServiceNow])
  agent[Agent] -->|HTTPS long poll: get jobs, send results| server
  agent --> keys[(Agent secret store<br/>local folder or AWS, Azure, GCP)]
  agent --> ca([CAs: ACME, DigiCert, GlobalSign])
  agent --> dns([DNS providers])
  agent --> targets([Targets: AWS, Azure, GCP, Kubernetes,<br/>F5, Akamai, Cloudflare])
```

| From | To | How | Why |
| --- | --- | --- | --- |
| Browser | Caddy | HTTPS 443 | Use the app |
| Caddy | Web, Server | HTTP inside the install | Routing |
| Server | PostgreSQL | 5432 | Data and the job queue |
| Server | Valkey | 6379 with a password | Token sign-out list, caches |
| Agent | Server agent gateway | HTTPS with an agent token; each poll asks to wait 20 seconds for work, and the server caps a poll at 25 seconds | Get jobs, return results |
| Notifier | Server agent gateway | HTTPS with the internal token | Get messages to deliver |
| Notifier | Server | gRPC 50051 with the internal token, internal network only | Check whether an organization muted an alert |
| Server | Notifier HTTP API | HTTP 8080 with the internal token, internal network only | Hand over notifications, list sent ones |
| Agent | CAs, DNS, clouds, clusters | HTTPS (Kubernetes API on 6443) | The certificate work |
| Server | Slack, Teams, PagerDuty, ServiceNow | HTTPS | Only for the integrations an organization adds |
| Server | Your OpenID Connect provider | HTTPS | Only when single sign-on is set up |
| Server | CertPing project | HTTPS | Only when the opt-in usage report is on |

## The job queue

Work between the server and agents goes through the `message_queue` table in PostgreSQL. There is
no separate queue server, and this is the only transport.

The server writes one row per job: issue, renew, deploy, discover. An agent takes the next job
with `FOR UPDATE SKIP LOCKED`, so many agents and server replicas can pull at once and each job
goes to exactly one of them. While an agent works it renews its hold on the job, for up to 30
minutes, so a slow DNS check never makes a second agent start the same job. Finished jobs are
deleted. A job that fails 10 times is set aside as dead and kept 14 days for inspection, and
sending the same job twice is ignored. A job for a credential in an agent group is given only to an
agent of that group ([Trust model of agent tokens](#trust-model-of-agent-tokens)). A new job
reaches a waiting agent in about half a second, and each agent runs 8 jobs at once by default (`CERTPING_AGENT_MAX_CONCURRENT_JOBS`).

Using the database the server already needs means a complete installation is one server, one
PostgreSQL, one Valkey and any number of agents. There is no broker to install, secure, back up or
upgrade, and a job is in the same backup as the certificate it belongs to. The price is in
throughput and delivery semantics. Throughput is limited by PostgreSQL and by how many long polls the server can hold, and
idle agents are not free: in the lab load test each idle agent caused about 0.8 database queries a
second. The design target is thousands of agents, not tens of thousands. Delivery is at least once,
so every job handler has to be idempotent.

Long-polled HTTPS asks nothing of the network between an agent and the server beyond ordinary
HTTPS and proxies that allow a 60-second read timeout. A gRPC or WebSocket stream could replace it
later without changing the queue.

How a failed job is retried depends on the failure. A permanent failure (a rejected credential, bad
input, a CA's `INVALID` verdict) would fail the same way again, so the job is set aside at once and
reported. A retryable failure carries a time from the provider, such as an ACME `Retry-After` or a
`429`, and the job is rescheduled for then. A transient failure (a network error, a `5xx`) is
retried on a backoff from 30 seconds up to 24 hours. Every failure carries a code such as
`DNS_PROPAGATION_TIMEOUT`; [operations.md](operations.md#troubleshooting) lists the common ones.

## Internal gRPC

The server serves one internal gRPC service, `certping.internal.v1.NotificationPolicyService`. The
notifier calls it before it emails an organization, to ask whether that organization turned the
notification off. The contract is
`apps/server/src/main/proto/certping/internal/v1/notification_policy.proto`; the notifier keeps an
unedited copy.

The port is `50051` (`INTERNAL_GRPC_PORT`), and `INTERNAL_GRPC_ENABLED=false` turns it off. The
notifier finds it through `CERT_MANAGER_GRPC_ADDR` (table below).

Every call must carry the internal token (`CERTPING_INTERNAL_TOKEN`) as the metadata
`authorization: Bearer <token>`. Health checks and reflection included, a call without it is
closed with `UNAUTHENTICATED`, and with no token configured every call is refused.

The port opens only on `INTERNAL_GRPC_BIND_ADDRESS`, never on every interface by default:

| Install | Bind address | Notifier dials |
| --- | --- | --- |
| All-in-one | `127.0.0.1` (the default) | `127.0.0.1:50051` |
| Compose | `server-grpc`, the server's alias on the internal `notifier` network | `server-grpc:50051` |
| Helm | The pod IP, plus a NetworkPolicy that admits only the notifier | `<release>-server-grpc:50051` |

Keep `networkPolicy.enabled: true` in Helm, use a CNI that enforces NetworkPolicies, and never
expose this port.

Plaintext gRPC is used on that internal network; the token is not encrypted in transit. Reflection
is on, so `grpcurl` needs no `.proto` file. From inside the installation's network (in Compose, a
container on the `notifier` network):

```bash
grpcurl -plaintext -max-time 5 -H "authorization: Bearer $CERTPING_INTERNAL_TOKEN" \
  server-grpc:50051 list
grpcurl -plaintext -max-time 5 -H "authorization: Bearer $CERTPING_INTERNAL_TOKEN" \
  server-grpc:50051 grpc.health.v1.Health/Check
```

In the all-in-one image use `127.0.0.1:50051` instead of `server-grpc:50051`.

### Notifier HTTP API

Every HTTP endpoint of the notifier requires the same internal token, as
`Authorization: Bearer <token>`, compared in constant time. The only exception is
`/actuator/health` and its groups, which return UP or DOWN and nothing else, so container and
Kubernetes probes work without a secret. A request without the token gets `401`. With no token
configured, the notifier answers nothing but health.

### Compose networks

The Compose kit splits its containers into four networks, so each one reaches only the peers it
needs:

| Network | Internal | Members | Purpose |
| --- | --- | --- | --- |
| `edge` | No | proxy, web, server, agent | Published ports, and internet access for the server and the agent |
| `notifier` | Yes | server, notifier | The notifier's HTTP API and the server's gRPC port. Web, the proxy and the agent cannot reach either |
| `data` | Yes | PostgreSQL, Valkey, server, notifier | Databases, unreachable from web, the proxy and the agent |
| `mail` | No | notifier, mailpit | The notifier's way out to your SMTP server |

## Issuing a certificate

When a user asks for a certificate, the server saves the request and queues an issue job. A
waiting agent takes it, generates the private key and stores it in its own secret store; the
database keeps only a reference. The agent then orders the certificate. For DNS validation it
writes the TXT record through the DNS provider, waits until every nameserver of the zone returns
it, lets the CA check it and removes the record. It returns the certificate, and the server
records it and queues one deploy job per target. The agent installs the certificate on each
target and reports back, and the server queues a notification for the notifier to deliver.

```mermaid
sequenceDiagram
  participant U as User
  participant S as Server
  participant Q as PostgreSQL queue
  participant A as Agent
  participant D as DNS provider
  participant C as ACME CA
  participant T as Target
  U->>S: Issue certificate
  S->>Q: issue job
  A->>S: long poll (HTTPS)
  S-->>A: issue job
  A->>A: generate key, store in secret store
  A->>C: new order
  A->>D: create _acme-challenge TXT
  A->>A: wait until every nameserver returns it
  A->>C: answer challenge
  C-->>A: certificate
  A->>D: delete TXT
  A->>S: result
  S->>Q: deploy job per target
  A->>S: long poll
  S-->>A: deploy job
  A->>T: install certificate
  A->>S: result
```

Waiting for every authoritative nameserver, rather than for one public resolver, is slower but
avoids the most common DNS-01 failure: the CA asks a nameserver that has not received the record
yet and the order fails.

Renewal is the same flow, started by the scheduler instead of a user. Each night it queues a
renewal for every certificate that is due, and the new certificate replaces the old one on every
target. A retry run every 5 minutes picks up failures, and the daily expiry alerts warn about
anything that is still close to expiry.

Discovery uses the same queue. A scan becomes a discover job for one scope, such as a Kubernetes
cluster, an AWS region, an AWS Organization or a list of TLS endpoints. The agent reads the
certificate store, read-only, or connects to the endpoints, and returns results in batches, with a
list of any parts of the scope it could not read. The server matches the results against the
certificates CertPing manages and updates the inventory, and leaves the rows of the failed parts as
they were.

## Where it runs

| Install | Layout | For |
| --- | --- | --- |
| One container (`deploy/all-in-one`) | Everything, including PostgreSQL, Valkey and one agent, in one container | Trying CertPing, small teams |
| Docker Compose (`deploy/compose`) | One container per piece on one machine; PostgreSQL can be external | Small and mid-sized teams |
| Helm (`deploy/charts`) | Separate deployments, several server replicas, a managed highly available PostgreSQL | Larger installs |

Any install can add agents elsewhere, for example one per AWS network or one inside each
Kubernetes cluster. Each connects back over HTTPS with its own token.

## Where secrets live

Certificate private keys are generated by the agent and kept in its secret store: an encrypted
local folder by default, or AWS Secrets Manager, Azure Key Vault or Google Secret Manager. The
server keeps only a reference. Provider credentials (DNS, cloud, CA) are either a reference to
your own secret store, or typed in once, passed through the server and written to the agent's
secret store. Changes to `apps/agent/src/main/java/com/certping/agent/secrets` get extra review
(see `.github/CODEOWNERS`).

Keeping keys at the agent means a compromised server database does not hand out private keys. It
also means the agent's store is the one thing you cannot lose: with the default `LOCAL` store,
the secrets directory and `CERTPING_LOCAL_SECRET_KEY` (and the separate key store and its key, if
you [turned that on](#keep-the-bundled-agents-keys-away-from-the-server)) are as important to back up as the database
([operations.md](operations.md#back-up-and-restore)).

## Build and test

| App | Build tool | CI job |
| --- | --- | --- |
| web | pnpm (version pinned in `package.json`) | `Web` |
| server, agent, notifier | Maven, JDK 25 | `java (server/agent/notifier)` |
| Helm charts | Helm | `Helm charts` |
| Everything together | `deploy/e2e-lab/run.sh` | end-to-end lab |

`make help` lists the commands, and CI runs the same `make` targets.

## Key custody and trust

This page says where private keys are created and kept, which processes can read them, and how
far an agent token is trusted. Read it before you choose an install layout for certificates whose
keys matter.

Short version: private keys are generated by the agent and stored in the agent's secret store
inside infrastructure you run. In the all-in-one and Compose installs, the server process can also
read them. Use a separate agent for stronger isolation.

### Where keys are generated

The agent generates every private key, on the machine or pod where it runs, when it builds the
certificate signing request. The server never generates a key and never receives one in a job
result. The key type is an organization setting, **Certificate key type** on the organization's
page: ECDSA P-256 (the default) or RSA 3072. ACME, DigiCert and GlobalSign orders all use it; a
GlobalSign account whose validation policy rules out that key gets another one it allows: ECDSA
P-256, then P-384, then P-521 for an elliptic curve policy, and RSA 2048, then 3072, then 4096 for an
RSA policy, so that a certificate forced to RSA still deploys to a global Google Cloud proxy. An agent
older than this setting keeps generating RSA 2048, and so does a newer agent
whose server is older than the setting (its messages carry no key type).

Not every deployment target takes every key, so the server sends the key that every deployment
target of the certificate accepts (`IssuanceKeyTypeResolver`). Each target accepts a set of key
types:

| Target | Accepts |
| --- | --- |
| Azure Front Door | RSA 2048, 3072 or 4096; the agent also refuses an ECDSA one |
| Google Cloud ALB, API Gateway, Cloud CDN and proxy NLB on a global location (`global` or blank), unless the certificate's last deployment there went through a certificate map | ECDSA P-256 or RSA 2048 (global Compute SSL certificate); the agent also refuses a larger RSA key |
| AWS ACM, ELB, CloudFront, API Gateway, once the domain has an issued certificate | Only the key that certificate has (below) |
| Every other target | Every key type |

The server intersects these sets over the certificate's targets and takes the first key left of:
the organization's key type, then the same family strongest first (RSA 3072, 4096, 2048; ECDSA
P-256, P-384, P-521), then the other family. So ECDSA P-256 with an Azure Front Door target gives
RSA 3072, RSA 3072 with a global Google Cloud proxy gives RSA 2048, and Azure Front Door together
with a global Google Cloud proxy gives RSA 2048 whatever the organization chose. Whether a global
proxy has a certificate map is known only after a deployment, so a new certificate is held to what
a global SSL certificate accepts. When no key is in every set (an ACM target holding an ECDSA key
with an Azure Front Door target, say) issuance, renewal and manual validation fail with a `400`
that names each conflicting target and what it accepts, before anything is saved or sent to the
agent. A scheduled renewal does not start an attempt: it audits a failed renewal with the reason
`KEY_TYPE_CONFLICT` and retries with backoff, so it renews once the targets change.

ACM cannot reimport a certificate with another key type or size, and a new ACM certificate would
have a new ARN that whatever uses the old one (a listener, a distribution, infrastructure code)
does not follow. So when a certificate deploys to an ACM-backed target (`AWS_ACM`, `AWS_ALB`,
`AWS_NLB`, `AWS_CLOUDFRONT`, `AWS_API_GW_HTTP`, `AWS_API_GW_REST`), its renewals keep the key type
and size of the certificate it has (RSA 2048, RSA 3072, RSA 4096, ECDSA P-256, P-384 or P-521),
and ACM reimports into the same ARN. A key whose size is not recorded is ECDSA P-256 when it is
recorded as EC and RSA 2048 otherwise, what every certificate got before the setting. A kept key
another target of the certificate does not accept is a conflict (above), not a new key. A recorded key
the agent cannot generate (RSA 1024, Ed25519) is not kept: the certificate gets the key type it would
get without an ACM target and the reimport fails, so move it to a new ACM certificate by hand. Let's
Encrypt does not issue P-521 certificates, so a P-521 certificate renewed through ACME fails at the CA
and needs the same move. Issuing the same domain again keeps the key too, since it deploys to the same
ARN. The organization's key type applies to a domain's first
certificate; moving an ACM-deployed domain to another key type is not automated.

### Where keys are staged and stored

The agent keeps keys in its secret store, chosen with `AGENT_SECRET_STORE_PROVIDER`
([agents.md](agents.md#choose-a-secret-store)):

| Store | Value | Where the key ends up |
| --- | --- | --- |
| Local encrypted files | `LOCAL` | AES-256-GCM encrypted files, mode 0660, in `CERTPING_LOCAL_SECRET_DIR` (default `/var/lib/certping/secrets`), encrypted with `CERTPING_LOCAL_SECRET_KEY`. With [separate agent keys](#keep-the-bundled-agents-keys-away-from-the-server), in `CERTPING_AGENT_KEY_STORE_DIR` with `CERTPING_AGENT_KEY_STORE_KEY` |
| AWS Secrets Manager | `AWS_SECRETS_MANAGER` | Your AWS account, secrets named `certping/*` |
| Azure Key Vault | `AZURE_KV` | Your vault |
| Google Secret Manager | `GCP_SECRET_MANAGER` | Your Google Cloud project |

During an order the agent first writes the key and the CSR to a staging slot in the same store
(`<reference>-key-staging`). After issuance it stores the certificate chain and the key together
under one handle and removes the staging slot. Removal is best effort in 0.1.0-beta.2: a crash in the
middle of an order can leave a staging slot behind, in plaintext inside the store. There is no
sweeper for old slots yet.

The database stores only the handle, never the key.

### When the server can read a key

The server reads a private key in one case: the export feature. When a user with
`certificate:deploy` downloads a format that includes the key (PEM with key, or PKCS#12), the
server reads the bundle through the agent store and serves it. The download is rate-limited and
audited. For the duration of the request the server holds the plaintext key in memory.

Whether the server can reach the store depends on the install. This is the default; the option in
[the next section](#keep-the-bundled-agents-keys-away-from-the-server) changes the first three rows:

| Install | Can the server read keys? | Why |
| --- | --- | --- |
| All-in-one container | Yes | The server and the bundled agent share one `LOCAL` store, the same `CERTPING_LOCAL_SECRET_KEY`, the same volume and the same user ID. |
| Docker Compose | Yes | Same as above: the server and the bundled agent mount the same secrets volume and get the same key from `.env`. |
| Helm `certping` chart with the bundled agent | Yes, for the bundled agent's store | The bundled agent runs in the server pod and mounts the same `*-agent-secrets` volume, with the same `CERTPING_LOCAL_SECRET_KEY` from the `certping` Secret. |
| A separate agent with its own cloud secret manager | No, unless you use export | The server has no credentials for that secret manager and no copy of a local key. |

So by default on a single-box install, the server can read every key the bundled agent holds, and anyone with root on the host, or with access to the container, the
secrets volume and `.env`, can decrypt every key. Treat that host like a key store.

#### Keep the bundled agent's keys away from the server

`CERTPING_SEPARATE_AGENT_KEYS=true` (Helm: `bundledAgent.separateKeyStore.enabled`) gives the bundled
agent a key store of its own. It is off by default. How to turn it on:
[all-in-one](../deploy/all-in-one/README.md#keep-keys-away-from-the-server),
[Compose](../deploy/compose/README.md#keep-keys-away-from-the-server),
[Helm](../deploy/charts/certping/README.md#keep-keys-away-from-the-server).

| Store | Holds | Who can read it |
| --- | --- | --- |
| The agent's own (`agent-keys`, `CERTPING_AGENT_KEY_STORE_KEY`) | Everything the agent writes: certificates with their private keys, keys staged during an order, ACME account keys, records of running orders | The agent |
| Shared (`secrets`, `CERTPING_LOCAL_SECRET_KEY`) | What the server writes: pasted credentials and the secrets of the Slack, Teams, PagerDuty and ServiceNow integrations | The server and the agent |

What keeps the server out:

- All-in-one: the agent runs as its own user (`certping-agent`). Its directory is mode 0700 and its
  environment file 0600, and the server's user no longer owns the data directory.
- Compose: the `agent-keys` volume is not mounted in the server, and the key is blanked in the
  server's and the notifier's environment.
- Helm: the volume, the key (from a Secret of its own) and a separate `/tmp` are given to the agent
  container only. The server container of the same pod gets none of them.

The secret's name decides the store, not where a file is found, so a key that the server puts in the
shared directory is never used as one of the agent's keys.

What changes:

- **Certificate download does not work**, for any format: the server would have to read the agent's
  store, where the certificate and its key are one secret. The web app hides **Download**. The API
  answers 409 with the reason `KEPT_BY_AGENT`.
- Nothing else changes. Issue, renew, deploy, revoke, discovery, pasted credentials and integrations
  work as before.
- The **Agents** page shows **Separate from the server** or **Shared with the server**.

What happens to keys you already have, at the agent's first start with the option on:

1. The agent copies each of its secrets to its own store, encrypts it with the new key and reads it
   back. If one of them fails, the agent does not start and says why. Nothing has been deleted, and
   you can turn the option off again.
2. Only when all of them read back does it delete them from the shared store. A start that was
   interrupted here is finished by the next one.

Certificates keep working and nothing is issued again. But the server could read those keys until
then, and backups, snapshots and deleted disk blocks may still hold them. Renew the certificates
whose keys should never have been readable by the server; a renewal makes a new key.

It cannot be turned off again. An agent started without the option, after it was on, refuses to
start, because it could not find its keys. The keys stay where they are: turn the option on again.
Keep `CERTPING_AGENT_KEY_STORE_KEY` as safe as `CERTPING_LOCAL_SECRET_KEY`: without it the keys cannot be
read. Do not go back to a release without this option. The only way back is a backup from before the
change, restored [into emptied key stores](operations.md#go-back-to-a-backup-from-before-separate-agent-keys);
everything issued since then is lost.

What it does not protect against:

- Root on the host, access to the Docker socket, `.env` or `config.env`, or a cluster administrator.
- A server that an attacker controls. The agent does the jobs the server sends, so such a server
  can have a certificate deployed, key included, to a target of the attacker's choosing. The option
  stops the server from reading keys; it does not make the server untrusted.
- Pasted credentials. The server writes them and can read them.
- In Helm, a service account that can read Secrets or start pods. With
  `bundledAgent.automountServiceAccountToken: true` the server container has the same token as the
  agent, so do not let that account read the agent's Secret or run commands in pods.

For a stronger boundary, run a separate agent, as follows.

#### How to keep keys away from the server host

For certificates whose keys must not be readable from the server host:

1. Run a separate agent in the target network, with its own token
   ([agents.md](agents.md#create-an-agent-token)).
2. Give that agent its own cloud secret manager (AWS Secrets Manager, Azure Key Vault or Google
   Secret Manager), not `LOCAL`. The `certping-agent` chart refuses `LOCAL`.
3. Put the certificates' DNS, CA or deployment credentials in an
   [agent group](agents.md#agent-groups) with only that agent, before you issue them, so the
   bundled agent never takes their jobs (see [agent tokens](#trust-model-of-agent-tokens) below).
   Or put those certificates in an organization served only by that agent: set
   `CERTPING_BOOTSTRAP_AGENT_ORG` or `bootstrapAgentOrganization` so the bundled agent works for
   a different organization, or turn it off in Helm with `bundledAgent.enabled: false`.
4. Do not use export for those certificates. Export is the one path through which the server
   reads a key.
5. Create their credentials with **Agent identity or my own vault**, not **Paste the
   credential**, because pasted credentials are written to the server's own store
   ([Credentials](#credentials)).

Planned: export through the agent, encrypted to the requester and off by default per organization.

### What never contains private keys

- Logs. The server and agent log the store handle path, never the key.
- The opt-in usage report. It holds counts and versions only ([Privacy and telemetry](self-hosting.md#privacy-and-telemetry)).
- Inventory and certificate APIs. They return certificates, metadata and handles. The only API
  that returns a key is the audited export download.
- The database. It holds handles, credential references and token hashes.
- The audit log. Key material and credential values are never written to it.
- Job messages between server and agent. Issuance results carry the handle, not the key.

### Trust model of agent tokens

Until an organization has an [agent group](agents.md#agent-groups), an agent token is trusted for
the whole organization:

- Every agent of an organization takes jobs from one queue, and any agent may receive any job of
  that organization. Jobs carry credential handles for DNS providers, CAs and deployment
  targets, so every agent in the organization sees those handles.
- Any agent of an organization can post a result for any job of that organization.
- So a leaked token of a lab agent gives its holder the jobs and credential handles of every
  production certificate in the same organization.

Agent groups narrow that. With the first group of an organization:

- A job, with the credential handles in it, is given only to an agent that is in the group of
  every credential the job is for. The query that takes a job from the queue checks this, on
  every delivery and with the groups as they are at that moment.
- Every job of a certificate counts all the credentials the certificate uses (DNS, CA and
  deployment targets), so an agent outside the group of a deployment target does not create the
  key that is deployed there. The credentials are read when the job is queued, and again when an
  agent puts it back for a retry. A target added to the certificate while a job is waiting or
  running does not count for that job: renew the certificate once if an agent outside the target's
  group may have made its key.
- A result is applied only if the agent that sent it was given that job, and only if the result's
  type and ids are those of the job. Any other is set aside as dead with the reason
  `JobNotGiven`. An agent can put a job back for a later retry only while it holds it, and it
  stays the same job.
- A credential in no group is for any agent, and an agent in no group gets only the jobs of such
  credentials.

In every organization, with or without groups, only the token that took a job can renew, complete,
abandon or dead-letter it.

What groups do not cover:

- Secret stores. A handle names a secret; the store decides who reads it. Give the agents of
  different groups different stores.
- What an agent saw before a credential was put in the group.
- Jobs that are for no saved credential or source: the checks of the hosts on the PQC readiness
  **Endpoints** tab go to any agent of the organization.
- What an agent reports on its own, without a job: its health, and SCEP and device source
  messages. Any agent of the organization can send those.

What to do:

- Put a lab agent and a production agent in the same organization only with the production
  credentials in a group the lab agent is not in. One organization per trust zone separates more:
  users, inventory and settings too.
- Do not share one agent between organizations that should not reach each other's systems.
- Give a token an expiry when you create it (**Expires after** on the **Agents** card, or
  `expiresInDays` from 1 to 3650 in the API). Without one it never expires. The bundled agent's
  bootstrap token never expires.
- Revoke a token you no longer use, or suspect is exposed, on the **Agents** card. An expired or
  revoked token gets `401` on its next call ([agents.md](agents.md#revoke-a-token)).
- Each applied result is recorded with the token that delivered it (table
  `agent_result_receipts`), so after a token leak you can tell which results it sent.

Planned for a later release: per-agent identity and mTLS.

### Kubernetes: scope to the namespaces you need

Kubernetes discovery across all namespaces needs cluster-wide read on TLS Secrets, which also
gives the agent's identity read access to the private keys in them. Scope the discovery
credential to the namespaces you need, with namespace-scoped `Role` objects
([Scope](integrations.md#scope)).

For deployment, the all namespaces option writes the private key into every namespace of the
cluster, including `kube-system`. Use a list of named namespaces instead
([Kubernetes secrets](integrations.md#3-kubernetes-secrets)).

The Kubernetes deploy refuses to replace a Secret that CertPing did not write, unless the target
allows takeover ([Kubernetes secrets](integrations.md#3-kubernetes-secrets)).

### First-run setup

When the `BOOTSTRAP_SUPER_ADMIN_*` values are empty, the web app sends the first visitor to a
setup screen to create the Platform Super Admin. The screen asks for a one-time setup token, so
reaching the URL first is not enough. The server creates the token at its first start, keeps it in
the database (one token for all replicas) and writes it to its log at every start until setup is
done. The commit that creates the admin deletes it. Whoever can read the server's log or database
before setup can use it. See [self-hosting.md](self-hosting.md#first-start) for where to find it.

Release 0.1.0-beta.1 has no setup token: there, whoever reaches the URL first becomes the admin. The
all-in-one image, the Compose `setup.sh` and the Helm chart's `create-secret.sh` set the bootstrap
values for you, so they do not use the setup screen.

### Related pages

- [self-hosting.md](self-hosting.md#protect-the-secrets-of-the-installation): which files are as
  sensitive as the keys.
- [agents.md](agents.md): running agents in other networks.
- [architecture.md](architecture.md): how the processes connect.
- [SECURITY.md](../SECURITY.md#known-limitations): known security limitations.

## Concepts

This page explains the ideas CertPing is built on and why they work the way they do. Steps are in
[getting-started.md](getting-started.md) and [operations.md](operations.md); settings are in
[configuration.md](configuration.md). How the processes talk to each other is in
[architecture.md](architecture.md).

### Organizations

An organization is the unit everything belongs to: certificates, credentials, deployment targets,
agents, members, alerts and the audit trail. Data never crosses organizations.

A new installation creates one organization for the first admin, named "My organization" unless
`CERTPING_ORGANIZATION_NAME` says otherwise. A Platform Super Admin can add more under
**Organization & Access**, tab **Organization**, and switch with **Work in this organization**.

The obvious reason to create a second organization is a team or customer that must not see
another's certificates. The less obvious reason is networks. Every agent belongs to one
organization and takes jobs from that organization's queue, so the organization is also the
boundary of where work can run (see [agents](#agents)). Two networks that cannot reach each other
need two organizations in 0.1.0-beta.2.

### Users and roles

People sign in with a local account (username or email and a password, with optional TOTP) or
through the one OpenID Connect provider an operator configured
([self-hosting.md](self-hosting.md#single-sign-on-openid-connect)). There is one provider per
installation rather than one per organization, which keeps the setup to a few environment
variables but means every organization shares it.

A role is a named set of permissions such as `certificate:issue`, `credential:create` or
`audit:view`. There are four built-in roles:

| Role | Name in the API | What it may do |
| --- | --- | --- |
| Platform Super Admin | `SUPER_ADMIN` | Administers the installation: creates, suspends and manages organizations, platform settings and the platform-wide audit log. |
| Organization Admin | `ORGANIZATION_ADMIN` | Manages one organization: members and roles, discovery, rotation, deployments, credentials and its audit log. |
| Security Analyst | `SECURITY_ANALYST` | Sees the inventory, discovery, PQC readiness, rotation and deployments; runs what an admin configured; acknowledges alerts. Cannot manage members, credentials or integrations. |
| Viewer | `VIEWER` | Read-only access to certificates, discovery, PQC readiness, rotation, deployments and audit information. |

The first admin is both Platform Super Admin and Organization Admin of the first organization.
Members and roles are managed under **Organization & Access**, tab **Members & roles**.

### Agents

An agent is the process that does every job that reaches outside CertPing: ACME orders, DNS
records, deployments and discovery scans. It generates the private keys and keeps them in its
secret store.

The agent connects to the server, never the other way round. It long-polls the agent gateway
(`/api/v1/agent-gateway`) over outbound HTTPS, so it can run behind NAT or a firewall that allows
nothing inbound, in a VPC, a data center or a customer site. The same split limits what the
server touches: it holds records and decides what should happen, but it never calls your CAs, DNS
providers, clusters or cloud accounts, and it does not keep the private keys. It reads a key from
the agent's store only when a user with `certificate:deploy` downloads a format that includes
the key, and that download is rate-limited and audited. On the single-server kits the server and
the bundled agent share one key store by default, so the server can read the keys; an option
gives the bundled agent its own store, and a separate agent with its own cloud secret manager keeps
keys off the server host ([Key custody and trust](#key-custody-and-trust)). The cost of the
split is one more process to run in each network, and work only moves when an agent asks for
it. A waiting agent gets a new job in about half a second.

Each agent authenticates with an agent token (`cpa_...`), and the token decides which
organization it works for. The server keeps only a SHA-256 hash of the token. Every install kit
runs a bundled agent next to the server, with a token generated at install time, and it joins the
first organization.

All agents of one organization share one queue, and any of them may take any job unless its
credentials are in an [agent group](agents.md#agent-groups). That lets you add an agent for
throughput without configuring anything, but without groups every agent of an organization needs
the same reach: an agent that cannot see a cluster will still take that cluster's jobs and fail
them. It also means an agent token is trusted for its whole organization: any agent can receive
any job, with its credential handles, and post its result. Use agent groups, or one organization
per trust zone ([Trust model of agent tokens](#trust-model-of-agent-tokens)). Details and sizing:
[agents.md](agents.md).

### Credentials

A credential is what an agent needs to talk to a DNS provider, a deployment target, a discovery
source or a CA. The database holds the credential's settings. The secret part is handled in one
of three ways, chosen under **How does the agent get this secret?**:

| Way | Choice in the form | Where the secret lives |
| --- | --- | --- |
| The agent's own cloud identity | **Agent identity or my own vault**, with an identity auth mode | Nowhere. The agent signs in as itself: an AWS IAM role or instance profile, Azure or GCP workload identity, a Kubernetes service account. |
| A reference to your vault | **Agent identity or my own vault**, with a **Secret handle** | In your Azure Key Vault, AWS Secrets Manager or Google Secret Manager. CertPing stores the handle, and the agent reads the secret when it needs it. |
| Pasted and stored | **Paste the credential** | The server writes it to its configured agent secret store (`CERTPING_AGENT_SECRET_STORE_PROVIDER`) and keeps only the handle. |

The first two keep the secret out of CertPing entirely, which is why they are the right choice for
agents in other networks. Pasting is the convenient choice for the bundled agent, and it has a
catch. On the single-server kits the store is `LOCAL`: AES-256-GCM encrypted files in a directory
that the server and the bundled agent share (`CERTPING_LOCAL_SECRET_DIR`), keyed by
`CERTPING_LOCAL_SECRET_KEY`. A remote agent has neither the directory nor the key, so it cannot
read a pasted credential. Losing that key makes every stored credential and private key
unreadable, and it cannot be rotated in place.

Credential types and fields per provider are in [integrations.md](integrations.md).

### DNS-01 validation

CertPing proves control of a domain with the ACME DNS-01 challenge only. The agent writes a TXT
record at `_acme-challenge.<domain>` through the DNS provider's API, waits until every
authoritative nameserver of the zone returns it, lets the CA check it, and deletes it.

DNS-01 fits the agent model. The CA never connects to the host that will use the certificate, so
the agent needs no inbound port 80 or 443, and the certificate can be for a name that is not
reachable from the internet at all. It is also the only ACME challenge that can issue wildcard
certificates. The cost is that every automatically renewed name needs a zone at a supported DNS
provider and an API credential that can edit it, and propagation checks make an order take
minutes rather than seconds. HTTP-01 and TLS-ALPN-01 are not implemented.

A certificate can also be issued in manual mode, where you add the TXT records yourself and
select **Validate DNS**. Such a certificate does not renew on its own.

### Certificates and their states

A certificate record holds the names, the issuer, the validity, the algorithm, where it is
deployed and a reference to the private key held by the agent. The states:

| State | Meaning |
| --- | --- |
| `PENDING` | Requested; the agent is ordering it. |
| `ACTIVE` | Issued and in use. |
| `RENEWING` | A renewal is in progress. |
| `RENEW_SUCCESS` | The last renewal succeeded. |
| `RENEWAL_FAILED`, `FAILED` | The last renewal or the issuance failed. The certificate page shows why. |
| `EXPIRED` | Past its expiry date (set by a job at 02:00 UTC). |
| `REVOKING`, `REVOKED`, `REVOCATION_FAILED` | Revocation in progress, done or failed. |
| `PENDING_DNS`, `AWAITING_DNS`, `VALIDATING`, `CANCELLED_MANUAL` | Steps of manual issuance. |

### Deployment targets

A deployment target is a place a certificate is installed: a Kubernetes TLS secret, an AWS ACM
certificate behind a load balancer, an Azure Key Vault, a CDN. Each target is a credential of type
Deployment plus settings such as the allowed namespaces or listeners.

A certificate can have several targets, and every renewal installs the new certificate on all of
them. This is the part that a renewal-only tool leaves to you: CertPing treats "renewed" and
"installed everywhere it is used" as one operation, and **Deployments** in the sidebar shows each
attempt and its result. The list of targets is in
[integrations.md](integrations.md#deployment-targets).

A successful deployment means the target accepted the certificate. A pod that reads its certificate
only at start still serves the old one until it restarts, so a target can name endpoints that an
agent checks after each deployment
([integrations.md](integrations.md#check-the-endpoint-after-a-deployment)). The result is a record
of its own (`deployment_verification`) and never changes the deployment's. A server job sends the
agent one short check at a time and schedules the next, so no agent waits for an endpoint, a
restart loses nothing, and only the answer to the last check sent counts.

### Discovery

An inventory that only knows what it issued misses the certificates that cause outages: the ones
someone installed by hand two years ago. Discovery narrows that gap. From certificate stores it
reads TLS secrets and their usage in Kubernetes, AWS Certificate Manager (by region in one account,
or across every account of an AWS Organization) and Azure Key Vault. Scans are read-only, so a
discovery credential can be pointed at production without the risk of a change.

A certificate that lives only on a server, an appliance or a load balancer outside these stores is
found by connecting to it: [TLS endpoint discovery](integrations.md#tls-endpoint-discovery) scans
the hosts, ranges and ports an operator lists and approves, and records the served chain, the TLS
version and the key exchange group. It uses the prober of the [endpoint TLS
checks](#endpoint-tls-checks), with the same refused addresses. Those checks themselves add no
certificates to the inventory. Discovery of Azure Application Gateway, Azure Front Door and Google
Cloud is not supported.

A scan uses a saved discovery configuration, which pairs a source with a credential. Scans run in
the background, and a configuration that is already scanning is not started twice. Each
discovered certificate records:

| Field | Values |
| --- | --- |
| Managed | `true` when its serial number matches a certificate CertPing issued in the same organization, `false` when it does not, empty when the source gave no serial. For a TLS endpoint the SHA-256 fingerprint must match too. |
| Inventory status | `PRESENT`: seen in the latest scan of its scope. `MISSING`: seen before, not in the latest complete scan, with the date it went missing. `UNKNOWN`: the latest scan no longer covers it, for example after the credential's namespaces changed. |
| Resource ID | The source's own identity: an ACM ARN, a Key Vault certificate URI, `k8s://<cluster>/<namespace>/secrets/<name>` or `tls://<host>:<port>`. |

The distinction between `MISSING` and `UNKNOWN` matters: a certificate is only reported missing
when a complete scan of the same scope did not find it, so narrowing a credential does not make
half the inventory look deleted. A scan that fails for part of its scope, for example one AWS
account or region that denies access, ends with status `PARTIAL` and lists the scopes it could not
read. Certificates in those scopes keep their last known state; they are not marked missing and
do not drop out of the inventory. Kubernetes results also say where each certificate is used and
whether that picture is complete ([Kubernetes discovery](integrations.md#kubernetes-discovery)).

### Renewal

A certificate becomes due for renewal at its expiry minus the smaller of 30 days and a third of
its lifetime, and never later than one day before expiry (`RenewalTiming` in the server):

| Lifetime | Due |
| --- | --- |
| 90 days (Let's Encrypt today) | 30 days before expiry |
| 47 days (the CA/Browser Forum maximum from March 2029) | 15 days before expiry |
| 10 days (Pebble in the lab) | 3 days before expiry |

A fixed 30 days would be the whole useful life of a short certificate; a third of the lifetime
leaves the same share of time for retries and for a person to notice a failure, whatever the
lifetime. A daily job at 03:00 UTC queues every certificate that is due, and **Renew now** does
it at once. Only certificates issued in Automatic mode, with a DNS credential, renew on their own.

A failed renewal is retried in three ways. The agent retries with growing pauses (30 seconds,
2 minutes, 10 minutes, 1 hour and so on), a server job every 5 minutes picks up failed renewals
that are due again, and an hourly job recovers renewals that stalled. How failures are classified
is in [The job queue](#the-job-queue).

### Alerts and notifications

Expiry alerts are sent once per threshold a certificate crosses (30, 14, 7, 3 and 1 days by
default), checked daily at 08:00 UTC. Sending one alert per threshold, rather than one a day,
keeps a certificate that is stuck from filling an inbox. Failed issuance, renewal and deployment
send a notice too, and so does an endpoint check that did not pass, once per deployment.

Email goes to the Organization Admins through your SMTP server, sent by the notifier. Slack,
Microsoft Teams, PagerDuty and ServiceNow are called by the server and configured under
**Integrations**, tab **Apps**. An organization can turn informational notifications off under
**Organization & Access**, tab **Notifications**; some are always sent.

The list of sent notifications is visible to Organization Admins only. It never shows password
reset links.

### Audit log

Every sign-in, refusal and change is recorded with who did it, when, from which address and what
changed. Organization Admins see their organization's log (**Audit Logs** in the sidebar, or the
**Audit** tab of Organization & Access) and can export it, and the Platform Super Admin sees the
platform-wide log. By project rule, private keys and credential values are never written to it. A Platform Super Admin sets how long rows are kept, on the Audit tab, and
nothing is dropped until that retention is confirmed.

Agent tokens are part of the trail: creating one records `agent_token.created` and revoking one
records `agent_token.revoked`. The row names the token (its id and name), never its value. Agent
groups are too: `agent_group.created`, `agent_group.updated` and `agent_group.deleted` name the
group, and its agents and credentials before and after.

### PQC readiness

**PQC Readiness** classifies each certificate's key and signature algorithm against the NIST
IR 8547 timelines and exports the inventory as a CycloneDX CBOM (`GET /api/v1/cbom`). It is a
planning tool. It does not issue post-quantum or hybrid certificates. Its **Endpoints** tab checks
the TLS of your hosts ([Endpoint TLS checks](#endpoint-tls-checks)).

The report counts the current certificate of each domain CertPing manages (a renewal replaces the
one it renewed, it does not add to it), every certificate discovery found that CertPing does not
manage, once even when several sources or endpoints have it, and every IoT device certificate CertPing issued that is still in
use (issued, not a CA certificate, not replaced by a renewal). Discovered certificates that are no
longer present are left out. The certificate list shows each one with its source: `MANAGED`,
`DISCOVERED` or `IOT`.

The dates come from the final NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*
(October 2026, [csrc.nist.gov/pubs/ir/8547/final](https://csrc.nist.gov/pubs/ir/8547/final), PDF
[NIST.IR.8547.pdf](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)). Its Table 2 gives
the quantum-vulnerable digital signatures (ECDSA, EdDSA and RSA at 112 bits of security or more)
and Table 4 the key establishment schemes (finite-field and elliptic-curve DH and MQV, RSA key
transport) one transition: **deprecated after 2030, disallowed after 2035**, whatever the key size.
The draft's split, in which 128-bit keys such as P-256 and RSA-3072 stayed allowed until 2035, is
gone. Table 3 lists the approved post-quantum signatures (ML-DSA, SLH-DSA, LMS/HSS, XMSS/XMSS^MT)
and Table 5 the KEMs (ML-KEM). FN-DSA is not in them: its FIPS 206 is still a draft.

The classifier reads the public key by its OID first (`public_key_algorithm_oid`, sent by agents
from message version 2) and falls back to the algorithm name for older rows. It also reads the
signature algorithm and its hash. `quantumStatus` is the worse of the two, and the API, the CSV and the
certificate's details also give each on its own as `keyStatus` and `signatureStatus` (`UNKNOWN` when the
signature is not recorded). An ML-DSA key signed by an RSA issuer is therefore `DEPRECATED_2030`, with a
`PQC_COMPLIANT` key: whoever breaks the issuer's RSA key can forge the certificate. A post-quantum key
whose signature is not recognised or not recorded is `UNKNOWN`, never compliant. A key that is not
recognised is `UNKNOWN` too, unless its signature is already disallowed.

| Status | Algorithms |
| --- | --- |
| `DISALLOWED_NOW` | Already below NIST minimums: RSA under 2048 bits, ECDSA on P-192, DSA (FIPS 186-5 no longer approves it for signing), signatures with MD2, MD5 or SHA-1, and RSA or RSASSA-PSS signatures made with an issuer key under 2048 bits, whatever the certificate's own key |
| `DEPRECATED_2030` | Every other classical key or signature: RSA (2048 bits and more, including RSASSA-PSS), ECDSA on P-224 to P-521 and other named curves, Ed25519, Ed448, X25519, X448, finite-field DH. Deprecated after 2030, disallowed after 2035. Also a post-quantum key signed by a classical issuer key |
| `DISALLOWED_2035` | Kept for a schedule with no deprecation step; the final IR 8547 gives every classical algorithm one, so nothing gets this status today |
| `PQC_COMPLIANT` | ML-DSA-44/65/87 (FIPS 204), SLH-DSA (FIPS 205), ML-KEM-512/768/1024 (FIPS 203), LMS/HSS, and XMSS/XMSS^MT only by an OID listed below (SP 800-208) |
| `HYBRID_COMPOSITE` | Composite ML-DSA keys (an ML-DSA key paired with RSA, ECDSA or EdDSA, IETF LAMPS draft); IR 8547 section 3.2.2 accepts them while one component is approved |
| `PQC_DRAFT` | FN-DSA (Falcon), until FIPS 206 is final |
| `UNKNOWN` | Anything else, or no algorithm recorded. Pre-standard names such as Dilithium, Kyber and SPHINCS+ are `UNKNOWN`: their round-3 parameters differ from the standards |

Names and OIDs of approved algorithms are matched exactly, so `NOT-ML-DSA` is `UNKNOWN`. Two groups are
matched by how they start, and neither is ever `PQC_COMPLIANT`: composite ML-DSA names and OID arcs
(`HYBRID_COMPOSITE`), and the pre-standard Falcon OID arcs (`PQC_DRAFT`). These are the approved
post-quantum OIDs:

| Algorithm | OIDs |
| --- | --- |
| ML-DSA-44, -65, -87 | `2.16.840.1.101.3.4.3.17` to `.19`; pre-hash (HashML-DSA) `.32` to `.34` |
| SLH-DSA-SHA2-128s, -128f, -192s, -192f, -256s, -256f | `2.16.840.1.101.3.4.3.20` to `.25`; pre-hash `.35` to `.40` |
| SLH-DSA-SHAKE-128s, -128f, -192s, -192f, -256s, -256f | `2.16.840.1.101.3.4.3.26` to `.31`; pre-hash `.41` to `.46` |
| ML-KEM-512, -768, -1024 | `2.16.840.1.101.3.4.4.1` to `.3` |
| HSS/LMS | `1.2.840.113549.1.9.16.3.17` |
| XMSS, XMSS^MT | `1.3.6.1.5.5.7.6.34`, `1.3.6.1.5.5.7.6.35` |
| XMSS, XMSS^MT with SHA-256, BouncyCastle's own OIDs | `1.3.6.1.4.1.22554.2.2.5`, `1.3.6.1.4.1.22554.2.3.5` |

SP 800-208 approves XMSS only with SHA-256 and with two SHAKE256 variants, not with SHA-512 or SHAKE128.
BouncyCastle's other XMSS OIDs name an unapproved set or, like its pre-hash OIDs and the name XMSS without
an OID, do not say which set the key uses, so they are `UNKNOWN`. The two standard OIDs (RFC 9802) do not
name the set either, and CertPing does not read it from the key: a certificate that uses one of them with an
unapproved set, such as SHA-512, is still shown as `PQC_COMPLIANT`.

An RSA or DSA key whose size is not recorded is not assumed to be 2048 bits: it is
`DEPRECATED_2030` and its advice says it may already be disallowed. NIST's 2030 milestone is a
deprecation, not a ban: a deprecated algorithm may still be used while you accept the risk.

The size of the issuer's RSA key comes from the length of its signature (see the CBOM contents
below). A signature made with an RSA key under 2048 bits is held to the same minimum as a key, so
even a P-256 or ML-DSA key it signs is `DISALLOWED_NOW`, and the advice is to reissue from a CA
whose key is at least 2048 bits. A certificate recorded before agents sent the size is judged by
its signature algorithm only, until it is renewed or discovered again. The issuer's ECDSA curve is
not known, so an ECDSA signature is judged by its algorithm only.

Each certificate also gets a harvest-now-decrypt-later (HNDL) risk: whether traffic to the hosts
that serve it can be recorded today and decrypted by a future quantum computer. That depends on the
TLS key exchange, not on the certificate, so it comes from the newest completed endpoint TLS check
(below) of every host matching the certificate's domain or SANs (a wildcard covers hosts one label
deep). An endpoint without a completed check counts with what TLS endpoint discovery read there: the
group that one handshake agreed, X25519MLKEM768 offered first. For a certificate discovery found,
the endpoints that served it count too, whatever names it carries:

| HNDL risk | When |
| --- | --- |
| `HIGH` | A matching host refused X25519MLKEM768 (even if it accepts another ML-KEM hybrid) or has no TLS 1.3, or its TLS 1.2 handshake used RSA key transport and the certificate is RSA (key usage allowing key encipherment, or not recorded) |
| `LOW` | Every checked matching host accepts X25519MLKEM768 over TLS 1.3 |
| `UNKNOWN` | No matching host has a completed check, or whether it accepts the hybrid was not tested. IoT device certificates are always `UNKNOWN`: the device's TLS stack chooses the key exchange and no endpoint check covers it |

The advice for `HIGH` is to enable hybrid ML-KEM key exchange (FIPS 203) on the server, which needs
no new certificate; for a certificate whose hosts were never checked it is to add the host on the
**Endpoints** tab.

#### Actions, deadlines and priority

Each certificate in the list carries an `action`: what to do, by when, and how urgently. The fix
depends on the HNDL risk above:

| Action | When | Priority |
| --- | --- | --- |
| `REPLACE_NOW` | `DISALLOWED_NOW` | Critical |
| `MIGRATE_KEY_EXCHANGE` (key-exchange fix: move key establishment to ML-KEM, for example the X25519MLKEM768 TLS group) | A classical certificate whose HNDL risk is `HIGH`, or `UNKNOWN` because no endpoint check covers its hosts (treated as exposed until checked) | High |
| `MIGRATE_SIGNATURE` (certificate signature fix: reissue with ML-DSA or SLH-DSA once your CA and clients support it) | A classical certificate whose hosts all negotiate a hybrid, an IoT device certificate, a classical issuer signature on a post-quantum key, or FN-DSA | Medium when deprecated after 2030, low for a 2035-only deadline or FN-DSA |
| `COLLECT_METADATA` | `UNKNOWN`: the key's or the signature's algorithm is not recorded or not recognised | Medium |
| `PLAN_PURE_PQC` | `HYBRID_COMPOSITE` | Low |
| `NONE` | `PQC_COMPLIANT` | None |

`deadline` is the NIST IR 8547 date (31 December of the year after which the algorithm is
deprecated, or disallowed when there is no deprecation step), and `federalDeadline` the US federal
one from OMB memorandum M-26-15: post-quantum key establishment for high-value assets by
31 December 2030; post-quantum signatures in 2031 (Phase 4 names the year only, so the date shown is 31 December 2031). The remediation advice starts with
the kind of fix ("Key-exchange fix." or "Certificate signature fix.").

`GET /api/v1/pqc-readiness?format=csv` exports the whole list as CSV, one row per certificate with
its source, status, action, priority, both deadlines and the advice. It needs the same permission
as the report (`certificate:read`) and is recorded in the audit log's Access view as
`access.pqc_readiness_exported`. Cells are escaped as in the audit-log export, so a value cannot
run as a spreadsheet formula, and the `X-Pqc-Export-Rows` header carries the row count so a client
can tell a file that ended short. On the dashboard it is **Export action list (CSV)**.

#### CBOM contents

`GET /api/v1/cbom` is CycloneDX 1.6 JSON, with a random `serialNumber` (`urn:uuid:`) on each
download, and describes the same certificates the report counts, plus the endpoints:

- a `certificate` asset for each certificate (managed, discovered, IoT), with its subject, issuer,
  validity, SHA-256 fingerprint and `certping:*` properties such as its source and quantum status;
- a `related-crypto-material` asset of type `public-key` for its key, which the certificate points
  to with `subjectPublicKeyRef`;
- separate `algorithm` assets for the signature (for example `SHA256withRSA-2048`, `ML-DSA-65`) and for
  the public key (`RSA-2048`, `ECDSA-P-256` with its curve, `ML-KEM-768`), shared by every
  certificate that uses them, with their primitive and NIST quantum security level from the
  classifier's catalog. The size of an RSA or RSASSA-PSS signature is that of the issuer's key: the
  agent reads it from the length of the signature, so it is a multiple of 8 bits. Under 2048 bits
  the certificate is `DISALLOWED_NOW` (above). When it is not known the asset has no size (`SHA256withRSA`): the server keeps no copy of the certificate, so a
  certificate recorded before an agent sent the size gets it when it is renewed or discovered
  again. For ECDSA the issuer's curve is not known and is left out;
- a `protocol` asset (TLS) for each endpoint whose latest check completed a handshake: its TLS
  version, cipher suites and the post-quantum key exchange groups it accepted, each group an
  `algorithm` asset. An endpoint only TLS endpoint discovery read is listed too, with the group its
  handshake agreed in `certping:keyExchangeGroup`;
- `dependencies` linking each certificate to its signature algorithm and public key, each key to
  its algorithm, and each protocol to its groups and to the certificate it served, when CertPing
  knows that certificate.

#### Endpoint TLS checks

The **Endpoints** tab shows, for each host, what its TLS offers, such as "TLS 1.3 only,
X25519MLKEM768 key exchange, P-384 certificate". Its hosts are the domains of the
certificates CertPing manages (added and removed by themselves, port 443, wildcards skipped) and
any `host:port` you add, internal hosts included. Every host is checked once a day
(`CERTPING_ENDPOINT_TLS_DAILY_CRON`) and on **Check now**; the last 30 results are kept. The daily
run probes every managed certificate's domain without being asked, so an agent with no route to a
host shows it as **Unreachable**.

An agent of the organization makes the connections, so it reaches the hosts it can reach and
private addresses are allowed; it refuses loopback, its own addresses, link-local and other cloud
metadata addresses, 0.0.0.0/8, multicast, and the NAT64 (`64:ff9b::/96`) forms of these. Because
the results say whether a port answered, a member who can add hosts can learn which ports the agent
reaches, as with discovery. For each host it makes up to five short TLS handshakes to the address it
reached first, within 12 seconds; the follow-ups (2 to 5) run in parallel:

1. **Browser-like:** TLS 1.2 or 1.3, offering X25519MLKEM768, x25519, secp256r1 and secp384r1. It
   gives the version, the cipher suite and the certificate chain.
2. **Hybrid only:** TLS 1.3 offering only X25519MLKEM768. Java does not report which group a
   handshake agreed, so this handshake is what proves the server accepts the hybrid.
3. **Other hybrids:** TLS 1.3 offering only SecP256r1MLKEM768 and SecP384r1MLKEM1024, with a
   ClientHello of the agent's own carrying a key share for each, since Java offers neither. The
   group in the server's reply names the hybrid it accepted.
4. **TLS 1.2 only**, and 5. **TLS 1.0 and 1.1 only**: whether the server still accepts them. TLS 1.0
   and 1.1 are tested with a ClientHello of the agent's own, read up to the server's reply, so the
   agent's other connections keep the JDK's protocol limits. TLS 1.2 falls back to the same kind of
   ClientHello when Java's own is refused, since Java no longer offers RSA key exchange.

If the browser-like handshake is refused, the agent still sends its own TLS 1.2 and TLS 1.0/1.1
ClientHellos, so a server that needs suites Java disables, or speaks only TLS 1.0 or 1.1, is named
as such.

A follow-up counts as refused only when the server refused it (an alert or a closed connection);
no answer in 2 seconds, or a Java runtime without the group, is **Not tested**. A follow-up the
server resets is tried again alone once the others finish, since a load balancer may reset extra
connections from one source. A chain the agent's
trust store accepts lets the handshake finish, which proves the server holds the key; any other chain
ends the handshake at the certificate and is judged afterwards, so it is still reported. A server
that then sends an alert, for example to ask for a client certificate the agent does not have, has
still chosen its version and suite.

A chain that leads to a root the JDK ships is trusted. One that leads only to a root added to the
agent ([extra CA certificates](agents.md#networking): `extraCaCerts` in Helm, `CERTPING_EXTRA_CA_CERTS` in
Compose and the all-in-one) is a **private CA**: a warning on the chain check, without the F cap and
without the CA/Browser Forum lifetime and CA key rules. A chain to no known root (self-signed, a
missing intermediate, or a private CA whose root was not added), or one that is expired, wrongly
named or otherwise invalid, caps the grade at F. If the agent cannot run
a check at all, for example an agent too old to know it, the host stops showing **Checking** and
shows the agent's error code until the next check is queued.

Check now is refused when no agent of the organization is online by the Agents page's rule: a
heartbeat or gateway poll within three heartbeat periods (15 minutes at the default 5 minute
cadence). The page then says to start or reconnect the agent, and the daily run skips the
organization rather than leave its hosts **Checking**.

Each result is scored with `pqc-score-v1`, the method of the certping.com post-quantum check: 14
checks, a score from 0 to 100 and a grade from A+ to F. It differs in two ways: the private CA state
above, which the hosted check, seeing only public hosts, does not have, and a server that accepts
SecP256r1MLKEM768 or SecP384r1MLKEM1024 but not X25519MLKEM768 is credited with a post-quantum key
exchange, though not with the other-hybrids points, so it never scores above a server that accepts only
X25519MLKEM768. The endpoint's post-quantum flag, which the summary counts and the harvest-now-decrypt-later
rating reads, means X25519MLKEM768 only, the hybrid browsers use. That key exchange is worth the
most, and the A grades need it. The certificate keeps its NIST IR 8547 status: under the
final report every classical key, P-384 and RSA 2048 alike, is `DEPRECATED_2030`. A leaf key of ECDSA P-384 or RSA 3072 bits or more also
gets a note that NSA's interim CNSA 1.0 approves it for now; it is classical, not post-quantum.

#### Crypto policy

The **Policy** tab holds rules an organization sets over the same certificates the readiness
report counts (current managed certificates, unmanaged discovered ones and IoT device
certificates) and over the last check
of each endpoint. A rule is one of:

| Rule | Over | Fails when |
| --- | --- | --- |
| Minimum key size | Certificates | An RSA or EC key is smaller than the size set, for example RSA under 3072 bits |
| Forbidden quantum status | Certificates | The certificate's status is one listed, for example `DEPRECATED_2030` |
| Allowed key algorithms | Certificates | The key's family (`ML_DSA`), parameter set (`ML-DSA-87`) or curve (`P-384`) is not listed |
| Allowed signature algorithms | Certificates | The issuer's signature is not listed |
| Allowed signature hashes | Certificates | The signature's hash is not listed; ML-DSA, SLH-DSA and EdDSA, which fix their hash internally, pass |
| Post-quantum key exchange | Endpoints | The host accepts no post-quantum hybrid in TLS 1.3 (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024, as the `pqc-score-v1` key exchange check counts them), or that was not tested. HNDL risk counts only X25519MLKEM768, so a host with only a SecP hybrid passes this rule and can still rate HIGH |
| Minimum TLS version | Endpoints | The host negotiates an older version, still accepts one, or an older version was not tested |
| Minimum grade | Endpoints | The `pqc-score-v1` grade is lower |
| Allowed cipher suites | Endpoints | The negotiated suite is not listed |

A fact a rule needs but the inventory does not hold, such as an RSA key size that was never
recorded, counts as a violation: compliance that cannot be shown is not assumed. An endpoint whose
last check did not complete keeps the violations it had. An endpoint never checked yet has no
violations until its first check (endpoints are checked daily).

**Add CNSA 2.0 rules** adds NSA's CNSA 2.0 profile as five rules: ML-DSA-87 or ML-KEM-1024 keys,
ML-DSA-87 signatures, SHA-384 or SHA-512, TLS 1.3 only and `TLS_AES_256_GCM_SHA384`. The profile's
key exchange, pure ML-KEM-1024, has no rule: the endpoint check does not offer that group, so it
cannot be tested yet, and no rule can require it. Few public CAs issue ML-DSA certificates yet:
expect most assets to fail the profile today.

Rules are evaluated when one is added, changed or turned on, on **Evaluate now**, and every hour
(`CERTPING_JOBS_CRYPTO_POLICY_EVALUATION_CRON`). Each violation is stored once per rule and asset;
an evaluation that finds new ones raises one in-app alert per rule, listing the first few assets.
A violation that persists does not alert again; once the asset complies the violation is removed,
so a later breach is new. An evaluation reads one snapshot under a per-organization lock; a rule
change waits up to 5 seconds for a running evaluation, then asks the caller to retry. Changing the
rules and **Evaluate now** (at most every 30 seconds) need `organization:manage`.
