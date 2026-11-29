# Bastion-TIP

Bastion-TIP is an educational Web Application Firewall (WAF) and threat-intelligence project. It uses a Python reverse proxy to inspect HTTP requests, evaluate detection rules, apply per-site defense decisions, consult threat indicators, enforce rate limits, and publish security events for indexing.

> **Release status:** Hardening is in progress. This repository is not yet a production-ready WAF. See [the release audit](docs/RELEASE_AUDIT.md) for verified gaps and work remaining.

## What is included

- HTTP reverse proxy and request inspection pipeline.
- Rule registry with SQL injection, XSS, traversal, command injection, SSRF, protocol, and other detection families.
- Detection and prevention decision modes.
- Redis-backed IOC lookup, rate limiting, and event streaming.
- Telemetry worker that indexes events into OpenSearch.
- Optional vulnerable Flask application for isolated security testing.
- SQLite persistence for local rules, protected-site metadata, and event metrics.

## Active Docker Compose services

| Service | Host port | Purpose |
|---|---:|---|
| WAF proxy | `127.0.0.1:8080` | Inspects and forwards protected HTTP requests |
| Control API | `127.0.0.1:9000` | Health and control-plane API |
| Redis | `127.0.0.1:6379` | IOC cache, rate limiter, event stream |
| OpenSearch | `127.0.0.1:9200` | Security-event storage |
| OpenSearch Dashboards | `127.0.0.1:5601` | OpenSearch data exploration |
| Vulnerable lab | `127.0.0.1:5000` | Optional demo target, started only with the `lab` profile |

The legacy SOC frontend in `dashboard/index.html` and its API in `api/server.py` are **not wired into the active Compose stack**. The legacy API currently has unauthenticated state-changing endpoints, so do not expose or run it as an administrative service. Completing a secure dashboard integration is a release blocker.

## Requirements

- Docker Engine and Docker Compose v2.
- Python 3.11 or newer for local tooling and tests.
- Git.

## Quick start

1. Clone the repository and enter its directory.
2. Copy the environment template:

   ```bash
   cp .env.example .env
   ```

3. Set the same strong password for `OPENSEARCH_INITIAL_ADMIN_PASSWORD`, `OPENSEARCH_PASSWORD`, and `OPENSEARCH_DASHBOARDS_PASSWORD` in `.env` unless you deliberately configure separate OpenSearch users. Keep `.env` private.
4. Build and start the stack:

   ```bash
   docker compose up -d --build
   ```

5. Check service state:

   ```bash
   docker compose ps
   docker compose logs --tail=100 bastion telemetry
   ```

The WAF proxy listens on `http://127.0.0.1:8080`. The control API health endpoints are `/health/live` and `/health/ready` on port `9000`.

To use the helper launcher instead:

```bash
bash start.sh start
bash start.sh status
bash start.sh stop
```

## Optional vulnerable lab

The deliberately vulnerable Flask application is isolated behind the Compose `lab` profile and binds only to loopback:

```bash
docker compose --profile lab up -d demo-upstream
docker compose stop demo-upstream
```

It is intentionally unsafe and must remain isolated. The `app.example.test` host is mapped to `demo-upstream:5000`. GitHub Actions exercises the Docker runtime path with the lab profile, checks WAF-to-lab routing, verifies authenticated control-plane actions, and confirms that a SQL injection test request is blocked with HTTP 403. This is a development smoke test, not a production security certification.

## Control API authentication

The control API does not ship with a default administrator password or pre-created development tokens. Configure a password hash before using the login endpoint.

Generate a PBKDF2 password hash from the project root:

```bash
python -c "from bastion.auth.passwords import hash_password; print(hash_password('replace-this-password'))"
```

Put the resulting value in `BASTION_ADMIN_PASSWORD_HASH` in `.env`, and set `BASTION_ADMIN_USERNAME` to the desired administrator name. Optional read-only credentials can be configured with `BASTION_VIEWER_USERNAME` and `BASTION_VIEWER_PASSWORD_HASH`. Sessions are held in process memory, can be revoked with `POST /api/v1/auth/logout`, and expire after `BASTION_SESSION_TTL_SECONDS`; restarting the gateway invalidates all sessions. The audit trail is currently in memory as well.

### Control API endpoints

| Endpoint | Access | Purpose |
|---|---|---|
| `GET /api/v1/status` | Public health data | Component status and effective site mode |
| `GET /api/v1/overview` | Viewer/admin | Request and detection metrics |
| `GET /api/v1/rules` | Viewer/admin | List rules and enabled state |
| `POST /api/v1/rules` | Admin | Enable or disable a rule |
| `GET /api/v1/iocs` | Viewer/admin | List active Redis indicators |
| `POST /api/v1/iocs` | Admin | Add an IP, domain, or path IOC |
| `DELETE /api/v1/iocs/{type}` | Admin | Remove an IOC by type and indicator |
| `POST /api/v1/sites/{site_id}/mode` | Admin | Persist detection/prevention mode |
| `POST /api/v1/auth/logout` | Authenticated | Revoke the current session |

Set `BASTION_ADMIN_NETWORKS` to a comma-separated CIDR allowlist to restrict administrator login and operations. Leave it empty when relying on the loopback-only Compose port binding.

## Configuration

Important variables are documented in `.env.example`. Compose uses service DNS names for internal connections (for example, `redis` and `opensearch`). Do not replace these with `127.0.0.1` inside containers.

- `BASTION_DEFAULT_MODE`: default decision mode (`detection` or `prevention`).
- `BASTION_MAX_BODY_BYTES`: maximum request body buffered by the WAF proxy.
- `BASTION_TRUSTED_PROXY_CIDRS`: networks allowed to supply trusted forwarding headers.
- `BASTION_ADMIN_NETWORKS`: optional CIDR allowlist for administrator access.
- `BASTION_RATE_LIMIT_ENABLED`: global rate-limiter switch.
- `REDIS_URL`: Redis connection string.
- `OPENSEARCH_URL`, `OPENSEARCH_USERNAME`, `OPENSEARCH_PASSWORD`: OpenSearch connection settings.
- `OPENSEARCH_VERIFY_TLS`: TLS certificate verification policy.
- `BASTION_CORS_ORIGINS`: comma-separated browser origins allowed to call the Control API. Empty by default.

Keep the published host ports bound to loopback unless a deliberate network exposure plan, authentication, TLS, and firewall policy are in place.

## Tests

Create and activate a virtual environment, install the project requirements and run:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install pytest pytest-asyncio
pytest tests/ -v
```

Do not rely on historical test totals in older documents. Use the output from the current checkout as the test result.

## Optional CVE catalog utility

`generate_cve_db.py` creates a local JSON catalog consumed by `cve_cli.py`:

```bash
python generate_cve_db.py
python cve_cli.py --help
```

The generator currently contains **351 static, curated CVE entries**. It is not a live NVD feed, does not contain 1,000+ records, and is not automatically refreshed. Treat its version/affected-range data as educational reference material, not authoritative vulnerability intelligence.

## Project layout

```
bastion/
  api/              Control API routes and schemas
  auth/             Password hashing and session token helpers
  core/             Proxy, normalization, rule and decision pipeline
  proxy/            Site configuration and header policy
  rules/            Detection rule implementations and registry
  storage/          Redis, IOC, rate-limit and OpenSearch adapters
  telemetry/        Redis stream consumer and OpenSearch indexer
  threat_intel/     IOC ingestion and evaluation
database/           SQLite persistence and metrics
vulnerable_target/  Optional intentionally vulnerable lab
tests/              Unit, integration and regression tests
docs/               Architecture, threat model and release notes
```

## License

MIT License. Copyright (c) 2026 Addis Abraham. See [LICENSE](LICENSE).
