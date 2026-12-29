# Walkthrough: from an unknown certificate to a post-quantum plan

In this walkthrough CertPing finds six certificates it did not issue, shows which applications use
them, rates each one for the post-quantum transition, and replaces the one that is already too weak.
Everything runs on your machine in the [end-to-end lab](../deploy/e2e-lab/README.md): no domain,
cluster or outside account is needed.

![CertPing PQC demo: discovery, readiness report, endpoint TLS checks, policy rules and CBOM export](assets/demo.gif)

You need Docker with about 6 GB of free memory, Python 3, `openssl`, and ports 8090 and 8025 free.

## 1. Run it

From the repository root:

```sh
CERTPING_IMAGE=ghcr.io/certping-labs/certping:0.1.0-beta.2 deploy/e2e-lab/walkthrough/run.sh
```

To use your own build, run `make images` first and leave `CERTPING_IMAGE` out. The script starts a
fresh lab, which **removes the data of an earlier lab**, then runs steps 2 to 6 below and checks their
results. It takes a few minutes, plus the first image downloads, and leaves the lab running for you to
look around. Step 8 is a separate command.

Open http://localhost:8090 and sign in as `admin` with the password in
`deploy/e2e-lab/.work/admin-password`.

## 2. What is already there

The script plays a company that has its own CA. It puts these certificates in the Kubernetes
namespace `shop`, as another team would have:

| Certificate | Key | Signed by | Used by |
| --- | --- | --- | --- |
| `shop.lab.test` | ECDSA P-256 | RSA CA | `storefront` |
| `api.lab.test` | RSA 2048 | RSA CA | `checkout-api` |
| `billing.lab.test` | RSA 2048 | RSA CA | `billing` |
| `legacy.lab.test` | RSA 1024 | RSA CA | `legacy-portal` |
| `vault.lab.test` | ML-DSA-65 | ML-DSA CA | not mounted |
| `signer.lab.test` | ML-DSA-65 | RSA CA | not mounted |

Three TLS servers serve the first three, each with a different setup
([nginx.conf](../deploy/e2e-lab/walkthrough/nginx.conf)).

## 3. Find the certificates and their workloads

Open **Certificate Discovery**. All six are listed as **Unmanaged**: CertPing found them but does
not renew them. Open one to see where it is stored and which workload mounts it, so you know what a
replacement affects. The permissions this needs are in
[Kubernetes discovery](integrations.md#kubernetes-discovery).

## 4. Read the PQC readiness report

Open **PQC Readiness**:

| Certificate | Status | Why |
| --- | --- | --- |
| `legacy` | Disallowed now | RSA 1024 is already below NIST's minimum |
| `shop`, `api`, `billing` | Deprecated 2030 | Classical keys: deprecated after 2030, disallowed after 2035 |
| `signer` | Deprecated 2030 | The key is post-quantum, but an RSA issuer signed it |
| `vault` | PQC compliant | Both the key and the signature are ML-DSA |

**View details** gives each certificate's action, priority and deadline. The rules are in
[PQC readiness](architecture.md#pqc-readiness).

## 5. Check the key exchange

A certificate cannot tell you whether traffic recorded today could be decrypted later. The TLS key
exchange can, so an agent connects to each host. The **Endpoints** tab shows the TLS version, key
exchange and grade; the certificate list on the **Certificates** tab shows the harvest-now (HNDL) risk:

| Host | TLS | Key exchange | Grade | Harvest-now risk |
| --- | --- | --- | --- | --- |
| `shop.lab.test:443` | 1.3 only | X25519MLKEM768 | A | Low |
| `api.lab.test:8443` | 1.3 | Classical | D | High |
| `billing.lab.test:9443` | 1.2 only | Classical | F | High |

`shop` still has a classical certificate, but its recorded traffic is protected. For `api` and
`billing`, the first fix is on the server: turn on TLS 1.3 with X25519MLKEM768. That needs no new
certificate.

## 6. Set a policy

The **Policy** tab has two rules the script added: endpoints must accept a post-quantum hybrid key
exchange, and RSA keys must have at least 2048 bits. `api`, `billing` and `legacy` break them, and
new violations raise one alert per rule. **Add CNSA 2.0 rules** adds a stricter set.

## 7. Export the inventory

On the **Certificates** tab, **Export CBOM** downloads a CycloneDX 1.6 cryptographic bill of
materials with all six certificates, their algorithms and the checked endpoints. **Export action
list (CSV)** gives the same certificates with their actions and deadlines.

## 8. Replace the weakest certificate

This issues a new certificate for `legacy.lab.test` through ACME and deploys it over the old
`legacy-tls` Secret, then scans the cluster and evaluates the policy again. The lab created that
Secret, not CertPing, so the script sends `allowTakeover` with the target:

```sh
deploy/e2e-lab/walkthrough/run.sh --replace
```

The certificate is now under **Certificates**, and CertPing renews and redeploys it from here on. It
is no longer disallowed, and the RSA key size rule passes. Check what the cluster has:

```sh
docker compose -f deploy/e2e-lab/docker-compose.yml exec -T k3s \
  kubectl -n shop get secret legacy-tls -o jsonpath='{.data.tls\.crt}' \
  | base64 -d | openssl x509 -noout -issuer -dates
```

This shows that the Secret was replaced. CertPing does not yet check that the application serves the
new certificate ([#24](https://github.com/certping-labs/certping/issues/24)), so an application that
reads its certificate only at start still needs a restart.

## Clean up

```sh
deploy/e2e-lab/walkthrough/run.sh --down
```

To do this with your own domain and cluster, follow [Getting started](getting-started.md).
