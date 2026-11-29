# Bastion-TIP Release Audit

**Branch:** `release-hardening`  
**Audit basis:** Static review of the repository tree and source files.  
**Execution status:** GitHub Actions run [#46259313089](https://github.com/addisabrham36-boop/bastion/actions/runs/46259404693) passed on 2026-11-29: Python compilation succeeded and the suite reported **405 passed, 1 skipped**. The skipped test requires a live Redis instance. A full Docker Compose deployment has not yet been executed, so this is not a production release certification.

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
- Added the `app.example.test` to `demo-upstream:5000` lab mapping, with a unit test for the routing configuration.
- Reworked launcher subprocess calls to use argument arrays, removed fallback OpenSearch credentials, and aligned Docker image ports/command/health check.
- Corrected Compose environment defaults and disabled the misleading telemetry health check until a real worker heartbeat exists.
- Added regression tests for the new body-limit and response-rendering behavior, and updated session-related tests.

## Verified release blockers

| Area | Finding | Required work |
|---|---|---|
| Site routing | The live proxy resolves upstream destinations and enforcement mode from SQLite, while thresholds and other site policy come from YAML. There are two sources of truth. | Consolidate site configuration and runtime state behind one repository/service. |
| Vulnerable lab | `app.example.test` now maps to `demo-upstream:5000` and has a unit test, but no Docker Compose lab-profile run has verified the full container-to-container path. | Run an integration test with the lab profile and verify a request through port 8080 reaches the vulnerable app. |
| Rule management | Authenticated rule listing and single-rule toggling now persist to SQLite. Category/bulk controls and dashboard integration are not implemented. | Add category/bulk operations if needed and connect them to a secured dashboard. |
| Threat intelligence feeds | Authenticated IOC create/list/delete operations now support IP, domain, and path indicators in Redis. Automated feed import, hash indicators, durable audit history, and feed provenance workflows remain incomplete. | Add feed ingestion, hash indicators, and persistent audit/provenance storage. |
| Dashboard | `dashboard/index.html` and `api/server.py` are legacy components. The old API includes unauthenticated state-changing endpoints and wildcard credentialed CORS. The active Compose stack does not run it. | Replace or secure the old API, implement CSRF/CORS policy, and integrate the dashboard with the authenticated Control API. |
| Sessions | Sessions are process-local, expire, and can be revoked with logout. They disappear on restart and are not shared across multiple gateway workers. | Use a shared session store for multi-worker or horizontally scaled deployments. |
| Body policy | Streaming now enforces the global `BASTION_MAX_BODY_BYTES` limit. Per-site `max_body_bytes` still needs to be enforced consistently. | Apply the effective minimum of global and site limits and test boundary cases. |
| Compose runtime | The workflow now includes a full-stack smoke job for service startup, lab routing, authenticated mode changes, WAF blocking, and IOC operations. The latest run is still pending. | Require the smoke job to pass and inspect service logs before merging. |
| Health checks | The telemetry health check only checks that PID 1 exists; that does not establish Redis consumption or successful OpenSearch indexing. | Add a real worker heartbeat/readiness signal. |
| Docker image | The Dockerfile's old exposed/health-check port and default command do not match the current gateway process. | Align image metadata, command and health checks with the Compose service. |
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
