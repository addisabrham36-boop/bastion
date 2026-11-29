"""
Unit tests for Milestone 8: Secure Dashboard API, role authorization, and audit trail.
"""

import pytest
from httpx import AsyncClient, ASGITransport
from fastapi import FastAPI
from types import SimpleNamespace
from bastion.api.routes import control
from bastion.api.routes.control import router as control_router
from bastion.auth.passwords import hash_password, verify_password
from bastion.proxy.router import SiteRepository
from database.db import get_enabled_rule_ids, get_rules, get_sites, init_db


def test_password_hashing():
    pw = "SuperSecretPassword123!"
    pw_hash = hash_password(pw)
    assert pw_hash.startswith("pbkdf2:sha256:")
    assert verify_password(pw, pw_hash) is True
    assert verify_password("WrongPassword", pw_hash) is False


@pytest.mark.asyncio
async def test_control_api_auth_and_roles(monkeypatch):
    control.ACTIVE_SESSIONS.clear()
    control.ACTIVE_SESSIONS.update({
        "test-viewer-token": {"role": "viewer", "expires_at": 4_102_444_800},
        "test-admin-token": {"role": "admin", "expires_at": 4_102_444_800},
    })
    init_db()
    app = FastAPI()
    app.state.site_repo = SiteRepository.load_from_yaml("bastion/config/sites.yaml")
    app.include_router(control_router)
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Anonymous access denied on overview
        resp = await client.get("/api/v1/overview")
        assert resp.status_code == 401

        # 2. Viewer token can access overview
        resp = await client.get("/api/v1/overview", headers={"Authorization": "Bearer test-viewer-token"})
        assert resp.status_code == 200
        assert resp.json()["total_requests"] >= 0

        # 3. Viewer token cannot perform admin mutations
        resp = await client.post(
            "/api/v1/sites/portfolio-netlify/mode",
            headers={"Authorization": "Bearer test-viewer-token"},
            json={"mode": "prevention"},
        )
        assert resp.status_code == 403

        # Viewer can inspect rules but cannot mutate them.
        rules_response = await client.get(
            "/api/v1/rules",
            headers={"Authorization": "Bearer test-viewer-token"},
        )
        assert rules_response.status_code == 200
        assert any(rule["rule_id"] == "942100" for rule in rules_response.json())

        viewer_toggle = await client.post(
            "/api/v1/rules",
            headers={"Authorization": "Bearer test-viewer-token"},
            json={"rule_id": "942100", "enabled": False},
        )
        assert viewer_toggle.status_code == 403

        admin_toggle = await client.post(
            "/api/v1/rules",
            headers={"Authorization": "Bearer test-admin-token"},
            json={"rule_id": "942100", "enabled": False},
        )
        assert admin_toggle.status_code == 200
        assert "942100" not in get_enabled_rule_ids()
        restore_rule = await client.post(
            "/api/v1/rules",
            headers={"Authorization": "Bearer test-admin-token"},
            json={"rule_id": "942100", "enabled": True},
        )
        assert restore_rule.status_code == 200
        assert "942100" in get_enabled_rule_ids()

        # 4. Admin token can perform mutations and records audit log
        resp = await client.post(
            "/api/v1/sites/portfolio-netlify/mode",
            headers={"Authorization": "Bearer test-admin-token"},
            json={"mode": "prevention"},
        )
        assert resp.status_code == 200
        assert resp.json()["mode"] == "prevention"
        portfolio_hosts = {
            "abrham-addis-portfolio.netlify.app",
            "127.0.0.1",
            "localhost",
            "127.0.0.1:8080",
            "localhost:8080",
        }
        persisted = {
            row["domain"]: row["defense_mode"]
            for row in get_sites()
            if row["domain"] in portfolio_hosts
        }
        assert persisted and all(persisted.values())

        # Restore the default detection mode after verifying persistence.
        restore = await client.post(
            "/api/v1/sites/portfolio-netlify/mode",
            headers={"Authorization": "Bearer test-admin-token"},
            json={"mode": "detection"},
        )
        assert restore.status_code == 200
        assert all(
            not row["defense_mode"]
            for row in get_sites()
            if row["domain"] in portfolio_hosts
        )

        # Check audit trail
        resp = await client.get("/api/v1/audit", headers={"Authorization": "Bearer test-admin-token"})
        assert resp.status_code == 200
        entries = resp.json()
        assert any(e.get("action") == "SET_MODE" for e in entries)


@pytest.mark.asyncio
async def test_login_requires_configured_password(monkeypatch):
    control.ACTIVE_SESSIONS.clear()
    monkeypatch.setattr(
        control,
        "get_settings",
        lambda: SimpleNamespace(
            bastion_admin_username="admin",
            bastion_admin_password_hash=None,
            bastion_viewer_username=None,
            bastion_viewer_password_hash=None,
            bastion_session_ttl_seconds=3600,
            admin_networks_list=[],
        ),
    )
    app = FastAPI()
    app.include_router(control_router)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "anything"},
        )
    assert response.status_code == 503
    assert not control.ACTIVE_SESSIONS


@pytest.mark.asyncio
async def test_login_uses_configured_password_hash(monkeypatch):
    control.ACTIVE_SESSIONS.clear()
    password_hash = hash_password("correct horse battery staple")
    viewer_hash = hash_password("read only password")
    monkeypatch.setattr(
        control,
        "get_settings",
        lambda: SimpleNamespace(
            bastion_admin_username="operator",
            bastion_admin_password_hash=password_hash,
            bastion_viewer_username="auditor",
            bastion_viewer_password_hash=viewer_hash,
            bastion_session_ttl_seconds=3600,
            admin_networks_list=[],
        ),
    )
    app = FastAPI()
    app.include_router(control_router)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        bad = await client.post(
            "/api/v1/auth/login",
            json={"username": "operator", "password": "wrong"},
        )
        good = await client.post(
            "/api/v1/auth/login",
            json={"username": "operator", "password": "correct horse battery staple"},
        )
        viewer = await client.post(
            "/api/v1/auth/login",
            json={"username": "auditor", "password": "read only password"},
        )
    assert bad.status_code == 401
    assert good.status_code == 200
    assert viewer.status_code == 200
    assert viewer.json()["role"] == "viewer"
    token = good.json()["token"]
    assert token in control.ACTIVE_SESSIONS
    assert control.ACTIVE_SESSIONS[token]["role"] == "admin"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        logout = await client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert logout.status_code == 200
        revoked = await client.get(
            "/api/v1/audit",
            headers={"Authorization": f"Bearer {token}"},
        )
    assert revoked.status_code == 401


@pytest.mark.asyncio
async def test_expired_session_is_rejected():
    control.ACTIVE_SESSIONS.clear()
    control.ACTIVE_SESSIONS["expired-token"] = {"role": "admin", "expires_at": 1}
    app = FastAPI()
    app.include_router(control_router)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get(
            "/api/v1/audit",
            headers={"Authorization": "Bearer expired-token"},
        )
    assert response.status_code == 401
    assert "expired-token" not in control.ACTIVE_SESSIONS


@pytest.mark.asyncio
async def test_admin_network_allowlist_blocks_untrusted_peer(monkeypatch):
    from types import SimpleNamespace

    control.ACTIVE_SESSIONS.clear()
    control.ACTIVE_SESSIONS["network-admin"] = {
        "role": "admin",
        "expires_at": 4_102_444_800,
    }
    monkeypatch.setattr(
        control,
        "get_settings",
        lambda: SimpleNamespace(admin_networks_list=["192.0.2.0/24"]),
    )
    app = FastAPI()
    app.include_router(control_router)
    transport = ASGITransport(app=app, client=("198.51.100.20", 54321))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(
            "/api/v1/audit",
            headers={"Authorization": "Bearer network-admin"},
        )
    assert response.status_code == 403
