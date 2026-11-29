"""
Secure Dashboard & Control Plane API routes (/api/v1/).
Implements token/session authorization, stats overview, events, site mode controls,
rules management, and IOC endpoints.
"""

import ipaddress
import logging
import time
from typing import List, Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel

from ..schemas import (
    IOCCreateRequest,
    LoginRequest,
    LoginResponse,
    RuleToggleRequest,
    SiteModeUpdateRequest,
    StatsOverviewResponse,
    StatusResponse,
)
from ...auth.passwords import generate_session_token, verify_password
from ...settings import get_settings
from database.db import (
    get_rules,
    get_sites,
    set_rule_state,
    set_site_defense,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["Control API"])

# Short-lived in-memory sessions. Tokens are random and never pre-seeded.
# A process restart invalidates every session by design.
ACTIVE_SESSIONS: dict[str, dict[str, object]] = {}

# Audit trail
AUDIT_LOG = []


def _enforce_admin_network(request: Request) -> None:
    allowed_networks = get_settings().admin_networks_list
    if not allowed_networks:
        return

    peer = request.client.host if request.client else ""
    try:
        client_ip = ipaddress.ip_address(peer)
        if any(client_ip in ipaddress.ip_network(cidr, strict=False) for cidr in allowed_networks):
            return
    except ValueError:
        pass
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Administrative access is not permitted from this network",
    )


def require_role(required_role: str):
    def dependency(request: Request, authorization: Optional[str] = Header(None)):
        if not authorization:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Authorization header",
            )
        parts = authorization.strip().split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authorization must use the Bearer scheme",
            )
        token = parts[1]
        session = ACTIVE_SESSIONS.get(token)
        if not session or float(session.get("expires_at", 0)) <= time.time():
            ACTIVE_SESSIONS.pop(token, None)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired session token",
            )
        role = str(session.get("role", ""))
        if required_role == "admin":
            _enforce_admin_network(request)
        if required_role == "admin" and role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Administrative role required",
            )
        return {"token": token, "role": role}
    return dependency


@router.post("/auth/login", response_model=LoginResponse)
async def login(req: LoginRequest, request: Request):
    settings = get_settings()
    configured_username = settings.bastion_admin_username
    admin_hash = settings.bastion_admin_password_hash
    viewer_username = settings.bastion_viewer_username
    viewer_hash = settings.bastion_viewer_password_hash

    if not admin_hash and not viewer_hash:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Control API authentication is not configured",
        )

    role = None
    authenticated_username = None
    if admin_hash and req.username == configured_username:
        _enforce_admin_network(request)
    if admin_hash and req.username == configured_username and verify_password(req.password, admin_hash):
        role = "admin"
        authenticated_username = configured_username
    elif (
        viewer_hash
        and viewer_username
        and req.username == viewer_username
        and verify_password(req.password, viewer_hash)
    ):
        role = "viewer"
        authenticated_username = viewer_username

    if role is None:
        AUDIT_LOG.append({"action": "LOGIN", "user": req.username[:128], "status": "FAILURE"})
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = generate_session_token()
    expires_at = time.time() + settings.bastion_session_ttl_seconds
    ACTIVE_SESSIONS[token] = {"role": role, "expires_at": expires_at}
    AUDIT_LOG.append({"action": "LOGIN", "user": authenticated_username, "status": "SUCCESS"})
    return LoginResponse(status="success", token=token, role=role)


@router.post("/auth/logout")
async def logout(user=Depends(require_role("viewer"))):
    """Revoke the caller's current in-memory session."""
    ACTIVE_SESSIONS.pop(user["token"], None)
    AUDIT_LOG.append({"action": "LOGOUT", "actor": user["role"]})
    return {"status": "success"}


@router.get("/status", response_model=StatusResponse)
async def get_system_status(request: Request):
    """
    Live system status from real Redis, SQLite, and component health.
    No authentication required for status (health check).
    """
    import redis.asyncio as aioredis
    from database.db import get_connection

    # Redis connectivity
    redis_connected = False
    stream_length: Optional[int] = None
    worker_queue_lag: Optional[int] = None
    telemetry_status = "offline"

    publisher = getattr(request.app.state, "event_publisher", None)
    redis_client = publisher.redis if publisher and hasattr(publisher, "redis") else None

    # Fallback to direct client if not attached to app.state (e.g. gateway process)
    own_redis = False
    if redis_client is None:
        try:
            import os
            redis_url = os.environ.get("REDIS_URL", "redis://redis:6379/0" if os.path.exists("/.dockerenv") else "redis://127.0.0.1:6379/0")
            redis_client = aioredis.from_url(redis_url)
            own_redis = True
        except Exception:
            redis_client = None

    if redis_client:
        try:
            await redis_client.ping()
            redis_connected = True
            telemetry_status = "active"

            # Stream length
            try:
                stream_length = await redis_client.xlen("bastion:events:v1")
            except Exception:
                stream_length = None

            # Consumer group lag
            try:
                groups = await redis_client.xinfo_groups("bastion:events:v1")
                for group in groups:
                    group_name = group.get("name", "")
                    if isinstance(group_name, bytes):
                        group_name = group_name.decode("utf-8", errors="replace")
                    if group_name == "bastion_telemetry_workers":
                        worker_queue_lag = group.get("lag", group.get("pending", 0))
                        break
            except Exception:
                worker_queue_lag = None

            # Check rate limiter degradation
            rate_limiter = getattr(request.app.state, "rate_limiter", None)
            ioc_repo = getattr(request.app.state, "ioc_repo", None)
            if (rate_limiter and getattr(rate_limiter, "is_degraded", False)) or \
               (ioc_repo and getattr(ioc_repo, "is_degraded", False)):
                telemetry_status = "degraded"

        except Exception as e:
            logger.warning("Redis health check failed: %s", e)
            redis_connected = False
            telemetry_status = "offline"
        finally:
            if own_redis and redis_client:
                try:
                    await redis_client.aclose()
                except Exception:
                    pass

    # SQLite rule and site counts
    try:
        with get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM waf_rules WHERE enabled = 1")
            rules_count = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM protected_sites")
            sites_count = cursor.fetchone()[0]
    except Exception:
        rules_count = 0
        sites_count = 0

    # Overall system status
    system_status = "healthy" if redis_connected else "degraded"

    # Report the effective persisted mode used by the live proxy.
    mode = "detection"
    db_sites = get_sites()
    default_site = next(
        (site for site in db_sites if site["domain"] == "127.0.0.1:8080"),
        None,
    ) or next(
        (site for site in db_sites if site["domain"] == "localhost:8080"),
        None,
    )
    if default_site:
        mode = "prevention" if default_site["defense_mode"] else "detection"

    return StatusResponse(
        status=system_status,
        mode=mode,
        redis_connected=redis_connected,
        rules_count=rules_count,
        sites_count=sites_count,
        worker_queue_lag=worker_queue_lag,
        stream_length=stream_length,
        telemetry_status=telemetry_status,
    )


@router.get("/overview", response_model=StatsOverviewResponse)
async def get_overview_stats(
    user=Depends(require_role("viewer")),
    time_range: str = Query(default="all", pattern="^(24h|7d|all)$"),
):
    """Real metrics from SQLite events table. No fabricated numbers."""
    from database.db import get_control_overview_stats

    stats = get_control_overview_stats(time_range=time_range)
    return StatsOverviewResponse(**stats)


@router.get("/rules")
async def list_control_rules(user=Depends(require_role("viewer"))):
    """List the registered WAF rules and their persisted enabled state."""
    return get_rules()


@router.post("/rules")
async def update_control_rule(req: RuleToggleRequest, user=Depends(require_role("admin"))):
    """Enable or disable a registered WAF rule."""
    known_rule_ids = {rule["rule_id"] for rule in get_rules()}
    if req.rule_id not in known_rule_ids:
        raise HTTPException(status_code=404, detail="Unknown rule ID")

    set_rule_state(req.rule_id, req.enabled)
    AUDIT_LOG.append({
        "action": "SET_RULE_STATE",
        "rule_id": req.rule_id,
        "enabled": req.enabled,
        "actor": user["role"],
    })
    return {"status": "success", "rule_id": req.rule_id, "enabled": req.enabled}


@router.post("/sites/{site_id}/mode")
async def update_site_mode(
    site_id: str,
    req: SiteModeUpdateRequest,
    request: Request,
    user=Depends(require_role("admin")),
):
    mode = req.mode.lower()
    if mode not in ("detection", "prevention"):
        raise HTTPException(status_code=400, detail="Mode must be 'detection' or 'prevention'")

    site_repo = getattr(request.app.state, "site_repo", None)
    site = site_repo.get_site(site_id) if site_repo else None
    if site is None:
        raise HTTPException(status_code=404, detail="Unknown protected site")

    defense_enabled = mode == "prevention"
    existing_sites = {
        entry["domain"].lower().strip(): entry
        for entry in get_sites()
        if entry.get("domain")
    }
    updated_hosts = []
    for hostname in site.hostnames:
        normalized_host = hostname.lower().strip()
        existing = existing_sites.get(normalized_host)
        if existing:
            set_site_defense(existing["id"], defense_enabled)
            updated_hosts.append(hostname)

    if not updated_hosts:
        raise HTTPException(
            status_code=409,
            detail="Site has no persisted host mapping; register it before changing its mode",
        )

    AUDIT_LOG.append({
        "action": "SET_MODE",
        "site_id": site_id,
        "mode": mode,
        "actor": user["role"],
    })
    return {
        "status": "success",
        "site_id": site_id,
        "mode": mode,
        "updated_hosts": updated_hosts,
    }


def _require_ioc_repository(request: Request):
    repository = getattr(request.app.state, "ioc_repo", None)
    if repository is None or repository.redis is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat-intelligence storage is unavailable",
        )
    return repository


@router.get("/iocs")
async def list_control_iocs(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    user=Depends(require_role("viewer")),
):
    repository = _require_ioc_repository(request)
    records = await repository.list_iocs(limit=limit)
    if repository.is_degraded:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat-intelligence storage is degraded",
        )
    return records


@router.post("/iocs")
async def create_control_ioc(
    req: IOCCreateRequest,
    request: Request,
    user=Depends(require_role("admin")),
):
    repository = _require_ioc_repository(request)
    try:
        if req.type == "ip":
            repository.canonicalize_ip(req.indicator)
            added = await repository.add_ip_ioc(
                ip=req.indicator,
                source=req.source,
                reason=req.reason,
                ttl_seconds=req.ttl_seconds,
                confidence=req.confidence,
            )
        elif req.type == "domain":
            repository.canonicalize_domain(req.indicator)
            added = await repository.add_domain_ioc(
                domain=req.indicator,
                source=req.source,
                reason=req.reason,
                ttl_seconds=req.ttl_seconds,
                confidence=req.confidence,
                allow_subdomains=req.allow_subdomains,
            )
        else:
            repository.canonicalize_path(req.indicator)
            added = await repository.add_path_ioc(
                path=req.indicator,
                source=req.source,
                reason=req.reason,
                ttl_seconds=req.ttl_seconds,
                confidence=req.confidence,
            )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if not added:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Indicator could not be stored",
        )

    AUDIT_LOG.append({
        "action": "ADD_IOC",
        "type": req.type,
        "indicator": req.indicator[:2048],
        "actor": user["role"],
    })
    return {"status": "success", "type": req.type, "indicator": req.indicator}


@router.delete("/iocs/{ioc_type}")
async def delete_control_ioc(
    ioc_type: str,
    request: Request,
    indicator: str = Query(min_length=1, max_length=2048),
    user=Depends(require_role("admin")),
):
    repository = _require_ioc_repository(request)
    try:
        if ioc_type == "ip":
            repository.canonicalize_ip(indicator)
            removed = await repository.remove_ip_ioc(indicator)
        elif ioc_type == "domain":
            repository.canonicalize_domain(indicator)
            removed = await repository.remove_domain_ioc(indicator)
        elif ioc_type == "path":
            repository.canonicalize_path(indicator)
            removed = await repository.remove_path_ioc(indicator)
        else:
            raise HTTPException(status_code=400, detail="IOC type must be ip, domain, or path")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if not removed:
        raise HTTPException(status_code=404, detail="Indicator not found")

    AUDIT_LOG.append({
        "action": "REMOVE_IOC",
        "type": ioc_type,
        "indicator": indicator[:2048],
        "actor": user["role"],
    })
    return {"status": "success", "type": ioc_type, "indicator": indicator}


@router.get("/audit")
async def get_audit_trail(user=Depends(require_role("admin"))):
    return AUDIT_LOG
