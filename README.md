# sourcing-cve

Follows public CVE sources, keeps the new CVEs that name a product you watch, and sends them to [Matos](https://github.com/matos-ai/matos).

The program knows nothing about your business: the products to watch are settings. To watch another field, deploy it again with other settings.

## Run it

You need Rust and Docker.

```bash
docker run -d --name sourcing-cve-db -e POSTGRES_PASSWORD=sourcing -p 5434:5432 postgres:17

DATABASE_URL=postgres://postgres:sourcing@localhost:5434/postgres \
KEYWORDS=keycloak,okta,auth0,zitadel,authentik \
LOOKBACK_DAYS=7 \
cargo run --release
```

Each new CVE appears in the terminal:

```
INFO cve found source=nvd id="CVE-2026-81752" severity="high" products=["ZITADEL", "github.com/zitadel/zitadel"]
```

Reading 7 days back takes about two minutes. Later starts resume where the program stopped.

## Settings

| Variable | Default | Role |
|---|---|---|
| `KEYWORDS` | required | Product names to keep, separated by commas |
| `DATABASE_URL` | required | Postgres database of this deployment |
| `SOURCES` | `nvd,bugzilla,ubuntu` | Where to look for CVEs |
| `EXCLUDE` | nothing | Words that discard a CVE, such as `wordpress` |
| `LOOKBACK_DAYS` | `1` | Days of CVEs to read back at the very first start, 90 at most |
| `MATOS_URL` | nothing is sent | Webhook address of the Matos source. It contains a token: keep it secret |
| `MIN_SEVERITY` | `medium` | Lowest severity sent to Matos: `low`, `medium`, `high` or `critical` |
| `MAX_PER_DAY` | `20` | CVEs sent to Matos per day at most, most severe first. The day starts at midnight UTC |
| `RUST_LOG` | `info,sqlx=warn` | Log level. `debug` also shows the reading progress |

### Sources

| Name | Read every | Severity |
|---|---|---|
| `nvd` | 2 hours | Yes, sometimes added later |
| `bugzilla` (Red Hat) | 15 minutes | Yes |
| `ubuntu` (security notices) | 1 hour | No |

### Keywords

A keyword is one or more whole words, upper or lower case: `ipa` does not match `principal`.

It is compared with the names of the affected products. A plugin that only mentions Keycloak in its description is dropped. The description is read only when the source names no product.

Some products have another name in the sources: use `ipa` for FreeIPA and `microsoft entra` for Entra ID.

## Send to Matos

1. In Matos, create a source and copy its webhook address.
2. Start the program with `MATOS_URL` set to that address.

Each CVE is sent once and becomes one card, even when several sources publish it:

```json
{
  "title": "CVE-2026-158922 org.keycloak:keycloak-services: Managed organization member can bypass identity provider restriction",
  "id": "CVE-2026-158922",
  "cves": ["CVE-2026-158922"],
  "cve_count": 1,
  "products": ["Red Hat Build of Keycloak", "org.keycloak:keycloak-services"],
  "severity": "medium",
  "summary": "A flaw was found in Keycloak. …",
  "signal": "cve",
  "sources": ["bugzilla", "nvd"],
  "published_at": "2026-12-23T15:28:22Z",
  "evidence_urls": ["https://nvd.nist.gov/vuln/detail/CVE-2026-158922"]
}
```

- A CVE below `MIN_SEVERITY` is recorded, and sent if its severity rises.
- A CVE without a severity waits for one. After 3 days it is sent anyway, with `"severity": null`.
- An Ubuntu notice that covers several CVEs is one card, named after the notice (`USN-…`). It is sent at once, whatever `MIN_SEVERITY` is.
- An old CVE that changes is not new, so it is not sent.
- If Matos is down, the CVEs wait in Postgres and are sent later.

## Deploy on Kubernetes

Install the chart once per use, each with its own database.

```bash
kubectl create secret generic sourcing-cve --from-literal=DATABASE_URL='postgres://…'
kubectl create secret generic sourcing-cve-matos --from-literal=MATOS_URL='https://…/hooks/sources/…'

helm install sourcing-cve deploy/helm/sourcing-cve \
  --set image.tag=latest \
  --set 'config.keywords={keycloak,okta,auth0}' \
  --set matos.existingSecret=sourcing-cve-matos
```

Every value is described in [values.yaml](deploy/helm/sourcing-cve/values.yaml). The program creates its tables at startup and must run as a single replica per database.

## Release

| Event | Published to `ghcr.io/matos-ai` |
|---|---|
| Push to `main` | Image `sourcing-cve:sha-<commit>` and `sourcing-cve:latest` |
| Tag `v1.2.3` | Image `sourcing-cve:1.2.3` and chart `charts/sourcing-cve` |

Raise `version` in [Chart.yaml](deploy/helm/sourcing-cve/Chart.yaml) before tagging: a chart version already published is skipped.

## Code

```
apps/listener/       settings, startup, loops
libs/core/src/
  domain/            rules and ports, no HTTP and no SQL
  application/       use cases
  infrastructure/    CVE sources, Matos, Postgres
migrations/
```

Run the checks with a Postgres where the tests can create databases:

```bash
export DATABASE_URL=postgres://postgres:sourcing@localhost:5434/postgres
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
