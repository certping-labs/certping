# End-to-end lab

Runs every CertPing flow for real on one machine, with nothing public involved. `run.sh` runs 20
checks in this order and prints PASS or FAIL for each:

| # | Check | What is real |
| --- | --- | --- |
| 1 | Sign in | The first admin's generated password, then the forced password change |
| 2 | DNS credential | A credential for the CertPing DNS API stand-in is accepted |
| 3 | Kubernetes credential | A service account token for k3s is accepted |
| 4 | Issue and deploy | An ACME DNS-01 order against Pebble (Let's Encrypt's test CA). The agent writes the TXT record, the propagation check queries the authoritative server, Pebble validates over DNS, and the certificate is written as a TLS secret into k3s |
| 5 | Certificate authorities | `GET /api/v1/certificate-authorities` shows the agent's ACME account (Pebble, custom CA) and no key material |
| 6 | Agents page | `GET /api/v1/agents` shows the bundled agent online with its version, store and capabilities, and no token or secret |
| 7 | Discover | A Kubernetes scan finds that secret and marks it managed by CertPing |
| 8 | Agent groups | The Kubernetes credential goes into a group. A second agent with its own token polls the same queue: in the group it is given the scan, outside it never is, and an answer it forges is dead-lettered. A scan no agent could do is refused |
| 9 | Secret ownership | A Secret that another tool manages is refused and left unchanged, then replaced once the target allows takeover |
| 10 | TLS endpoints | Two nginx pods in k3s serve that secret, and the Kubernetes target is set to check one after each deployment |
| 11 | Discover endpoints | A TLS endpoint scan connects to one of the nginx pods and to Mailpit's SMTP port with STARTTLS. Both certificates are in the inventory with their TLS version and key exchange group, and in the PQC report and the CBOM. A scan without approval, too large or of a metadata address is refused |
| 12 | Renew | A renewal on request issues a new certificate and replaces the secret |
| 13 | Endpoint verified | The first endpoint reloads its certificate, the agent sees the renewed one over TLS and the deployment shows it |
| 14 | Endpoint not switched | The second endpoint keeps the certificate it started with: the deployment stays successful, its check reports the other certificate, and one email is sent |
| 15 | Email | Notifications arrive in a Mailpit mailbox |
| 16 | Expiry alert | An expiry alert email for a certificate inside the 14-day window |
| 17 | Scheduled renewal | The scheduler renews a due certificate on its own and redeploys it |
| 18 | Admin recovery | `certping-admin reset-password` gives a working reset link, no email needed |
| 19 | Reset links hidden | Reset links never appear in the notification list or the stored records |
| 20 | Value summary | The counts of issuances, renewals and deployments match the work done |

Needs Docker, Python 3 and OpenSSL. About 4 GB of memory. Ports 8090 (CertPing) and 8025
(Mailpit) must be free.

The lab runs the image `certping-allinone:dev` (or the one named in `CERTPING_IMAGE`). Build it
first, from the repository root:

```sh
make images
```

Then, in this folder:

```sh
./run.sh          # fresh lab, run every check
./run.sh --keep   # run again on the same lab
./run.sh --down   # stop and remove everything
```

`CERTPING_SEPARATE_AGENT_KEYS=true ./run.sh` runs the same checks with the bundled agent's keys
kept where the server cannot read them, plus one that the server refuses a certificate download
([Keep the bundled agent's keys away from the server](../../docs/architecture.md#keep-the-bundled-agents-keys-away-from-the-server)).

Then open http://localhost:8090 (password in `.work/admin-password`) and http://localhost:8025 for the mail.

## Walkthrough

`walkthrough/run.sh` runs a second scenario on a fresh lab: certificates CertPing did not issue are
discovered and assessed for post-quantum readiness. `walkthrough/run.sh --replace` then replaces the
weakest one. It adds three TLS servers with different key exchanges. See
[the walkthrough](../../docs/walkthrough.md).

## What is in it

- `coredns`: authoritative DNS for `lab.test`; the CertPing container uses it as its resolver.
- `dnsapi`: a small stand-in for the CertPing DNS API that writes records into the zone CoreDNS serves.
- `pebble`: the ACME CA. Its certificates last ten days, so expiry alerts and renewal timing can be exercised.
- `k3s`: a one-node Kubernetes cluster for deployment, discovery and the endpoint check. It pulls `nginx:1.29-alpine` from Docker Hub.
- `mailpit`: catches outgoing email. Its SMTP port also offers STARTTLS, with a self-signed certificate `run.sh` makes.
- `certping`: the all-in-one image, set up with `ACME_DIRECTORY_URL`, `CERTPING_EXTRA_CA_CERTS` (to trust Pebble) and the mailbox.

Cloud targets (AWS, Azure, GCP) are not in the lab; they need real accounts.

## Load test

`load.py` loads the running lab (start it with `./run.sh` first) and measures how CertPing holds up.
It signs in once with `.work/admin-password` and keeps the token in `.work/load-token.json`, because
sign-in is limited to 20 attempts per 5 minutes.

```sh
python3 load.py issue -n 1000     # issue 1000 certificates (names <prefix>NNNN.lab.test), each deployed to k3s
python3 load.py renew             # make all of them due at once; the renewal job (every minute here) renews them
python3 load.py idle -k 200       # 60 s baseline, then 200 simulated idle agents for 5 minutes (--duration)
python3 load.py combined -k 200   # 200 idle agents plus a renewal storm of the issued certificates
python3 load.py all               # the four phases in that order
```

- The issue phase submits with `--submit-concurrency` (16) parallel requests and waits until every
  certificate is active and deployed, or nothing has changed for `--stall` seconds (600).
- The renew and combined phases renew the certificates of the last issue phase (`.work/load-state.json`).
- Idle agents get their own agent tokens in their own organizations (`--idle-orgs`, default 1), so they
  never take real work from the bundled agent. Each one long-polls `GET /api/v1/agent-gateway/messages`
  exactly as the agent's `GatewayClient` does (`queue=inbound&max=1&waitSeconds=20`). Tokens are kept in
  `.work/load-state.json` and reused on the next run.
- Every phase samples every 5 seconds: `docker stats` of the CertPing container, CPU per process inside it
  (server, agent, notifier, PostgreSQL), PostgreSQL transactions per second, connections per owner and
  state, connections busy in a statement (40 snapshots a second), and `message_queue` depth per channel.
- Results: a summary on screen and the full data in `.work/load-<phase>-<time>.json`. To end a long
  phase early and still get its report, `touch .work/load-stop`.

The all-in-one image runs PostgreSQL, Valkey, the server, the agent and the notifier in one container
(4 GB here), so the numbers are for one box sharing the CPUs and memory Docker gives it.
