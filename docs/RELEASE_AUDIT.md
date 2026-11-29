# Bastion-TIP Release Audit

**Branch:** `release-hardening`  
**Audit basis:** Static review of the repository tree and source files.  
**Execution status:** GitHub Actions run [#46260833756](https://github.com/addisabrham36-boop/bastion/actions/runs/46260833756) passed on 2026-11-29. Python compilation and Docker Compose configuration validation passed; the suite reported **408 passed, 1 skipped**; and the Compose smoke job built and started the stack, routed traffic through the isolated lab, verified admin login and mode changes, confirmed a WAF 403, and exercised IOC create/list/delete. This validates the development Compose path, not a production deployment or external TLS configuration.

## Completed in this branch

- Removed the tracked runtime log `bastion.log`.
- Removed the orphaned root-level `test_app.py`.
- Removed the malformed duplicate `vulnerable_target/app,py`; the actual lab entry point remains `vulnerable_target/app.py`.
- Expanded `.gitignore` for logs, local databases, secrets, caches and build outputs.
- Removed the known default admin password and pre-seeded development session tokens from the Control API.
- Added environment-configured administrator password-hash authentication and expiring in-memory sessions.
- Corrected Bearer scheme parsing and a Redis consumer-group name comparison.
- Added bounded streaming reads for proxy request bodies instead of unconditionally buffering the entire body.
- Escaped untrusted values in HTML block/error pages and used JSON serialization for the 403/502 JSON responses.
- Added persistent site-mode changes backed by SQLite, authenticated rule listing/toggling, and authenticated IOC create/list/delete endpoints backed by Redis.
- Added configurable viewer credentials, session logout/revocation, optional administrator CIDR restrictions, and disabled wildcard credentialed CORS by default.
- Added the `app.example.test` to `demo-upstream:5000` lab mapping, with unit coverage and a successful full Compose smoke test.
- Reworked launcher subprocess calls to use argument arrays, removed fallback OpenSearch credentials, and aligned Docker image ports/command/health check.
- Corrected Compose environment defaults and dependency readiness ordering; disabled the misleading telemetry health check until a real worker heartbeat exists.
- Verified the full Docker Compose stack and lab profile in CI, including authenticated control-plane actions, WAF prevention, and IOC CRUD.
- Added regression tests for the new body-limit and response-rendering behavior, and updated session-related tests.

## Verified release blockers

| Area | Finding | Required work |
|---|---|---|
| Site routing | The live proxy resolves upstream destinations and enforcement mode from SQLite, while thresholds and other site policy come from YAML. There are two sources of truth. | Consolidate site configuration and runtime state behind one repository/service. |
| Vulnerable lab | The lab-profile smoke test verifies the container-to-container path through the WAF. The lab remains intentionally vulnerable and must stay isolated. | Keep it loopback-bound and disabled unless explicitly enabled for a controlled demonstration. |
| Rule management | Authenticated rule listing and single-rule toggling now persist to SQLite. Category/bulk controls and dashboard integration are not implemented. | Add category/bulk operations if needed and connect them to a secured dashboard. |
| Threat intelligence feeds | Authenticated IOC create/list/delete operations now support IP, domain, and path indicators in Redis. Automated feed import, hash indicators, durable audit history, and feed provenance workflows remain incomplete. | Add feed ingestion, hash indicators, and persistent audit/provenance storage. |
| Dashboard | `dashboard/index.html` and `api/server.py` are legacy components. The old API includes unauthenticated state-changing endpoints and wildcard credentialed CORS. The active Compose stack does not run it. | Replace or secure the old API, implement CSRF/CORS policy, and integrate the dashboard with the authenticated Control API. |
| Sessions | Sessions are process-local, expire, and can be revoked with logout. They disappear on restart and are not shared across multiple gateway workers. | Use a shared session store for multi-worker or horizontally scaled deployments. |
| Body policy | Streaming now enforces the global `BASTION_MAX_BODY_BYTES` limit. Per-site `max_body_bytes` still needs to be enforced consistently. | Apply the effective minimum of global and site limits and test boundary cases. |
| Compose runtime | The full-stack smoke job passed, including service startup, lab routing, authenticated mode changes, WAF blocking, and IOC operations. | Re-run the smoke job for every release candidate and test on the intended deployment host. |
| Telemetry readiness | The fake telemetry health check was disabled. The worker still has no real heartbeat proving Redis consumption and successful OpenSearch indexing. | Add a real worker heartbeat/readiness signal and alert on stale heartbeats. |
| Dashboard | `dashboard/index.html` and `api/server.py` are legacy components. The old API includes unauthenticated state-changing endpoints and wildcard credentialed CORS. The active Compose stack does not run it. | Replace or secure the old API, implement CSRF/CORS policy, and integrate the dashboard with the authenticated Control API. |
| Launcher TLS | The launcher no longer uses shell command strings or a fallback OpenSearch password. Its local loopback health check still uses curl's self-signed-certificate bypass. | Keep that exception restricted to the loopback development endpoint; use CA verification for any non-local deployment. |
| Documentation | Historical test totals and port references are inconsistent across older documents. | Re-run the suite and update documentation only from observed results. |

## CVE catalog audit

- `generate_cve_db.py` contains 351 unique static CVE records.
- Its generator writes to `cve_data/cve_database.json`, which is not committed in the audited tree.
- The generator's description claiming 1,000+ records is inaccurate.
- The CLI is a standalone local utility, not integrated into the WAF request path and not backed by a live NVD feed.

The README now describes this as an optional static educational catalog and avoids presenting it as a live threat-intelligence feed.

## Release acceptance criteria

A release should not be tagged or merged as production-ready until all of the following are true:

1. The full test suite passes from a clean checkout, including the newly added regression tests.
2. Docker Compose starts with only documented environment variables and every service reports a meaningful health state.
3. Site routing and mode changes have one authoritative source of truth and persist across restarts.
4. The vulnerable lab is demonstrably reachable through the WAF only when explicitly enabled.
5. Control API authentication, authorization, session revocation, rule management, and IOC management are tested.
6. The dashboard is either integrated securely or clearly removed from the supported feature list.
7. Request-size limits, error rendering, proxy header handling, and upstream routing have regression coverage.
8. README, architecture, threat model, and implementation status documents match the tested implementation.
