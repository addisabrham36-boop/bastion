"""Control API tests for authenticated IOC management."""

import ipaddress

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from bastion.api.routes import control
from bastion.api.routes.control import router as control_router


class FakeIOCRepository:
    def __init__(self):
        self.redis = object()
        self.is_degraded = False
        self.records = {}

    @staticmethod
    def canonicalize_ip(value):
        return str(ipaddress.ip_address(value.strip()))

    @staticmethod
    def canonicalize_domain(value):
        value = value.strip().rstrip(".").lower()
        if "." not in value or " " in value:
            raise ValueError("Invalid domain")
        return value

    @staticmethod
    def canonicalize_path(value):
        value = value.strip()
        return value if value.startswith("/") else "/" + value

    async def add_ip_ioc(self, ip, source, reason, ttl_seconds, confidence):
        key = ("ip", self.canonicalize_ip(ip))
        self.records[key] = {
            "type": "ip", "ip": key[1], "source": source, "reason": reason,
            "ttl_seconds": ttl_seconds, "confidence": confidence,
        }
        return True

    async def add_domain_ioc(self, domain, source, reason, ttl_seconds, confidence, allow_subdomains):
        key = ("domain", self.canonicalize_domain(domain))
        self.records[key] = {
            "type": "domain", "domain": key[1], "source": source, "reason": reason,
            "ttl_seconds": ttl_seconds, "confidence": confidence,
            "allow_subdomains": allow_subdomains,
        }
        return True

    async def add_path_ioc(self, path, source, reason, ttl_seconds, confidence):
        key = ("path", self.canonicalize_path(path))
        self.records[key] = {
            "type": "path", "path": key[1], "source": source, "reason": reason,
            "ttl_seconds": ttl_seconds, "confidence": confidence,
        }
        return True

    async def list_iocs(self, limit=100):
        return list(self.records.values())[:limit]

    async def remove_ip_ioc(self, ip):
        return self.records.pop(("ip", self.canonicalize_ip(ip)), None) is not None

    async def remove_domain_ioc(self, domain):
        return self.records.pop(("domain", self.canonicalize_domain(domain)), None) is not None

    async def remove_path_ioc(self, path):
        return self.records.pop(("path", self.canonicalize_path(path)), None) is not None


@pytest.mark.asyncio
async def test_ioc_management_requires_roles_and_persists_records():
    control.ACTIVE_SESSIONS.clear()
    control.ACTIVE_SESSIONS.update({
        "ioc-viewer": {"role": "viewer", "expires_at": 4_102_444_800},
        "ioc-admin": {"role": "admin", "expires_at": 4_102_444_800},
    })
    app = FastAPI()
    app.state.ioc_repo = FakeIOCRepository()
    app.include_router(control_router)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        denied = await client.post(
            "/api/v1/iocs",
            headers={"Authorization": "Bearer ioc-viewer"},
            json={
                "type": "ip",
                "indicator": "203.0.113.10",
                "reason": "test indicator",
            },
        )
        assert denied.status_code == 403

        created_ip = await client.post(
            "/api/v1/iocs",
            headers={"Authorization": "Bearer ioc-admin"},
            json={
                "type": "ip",
                "indicator": "203.0.113.10",
                "reason": "test indicator",
            },
        )
        assert created_ip.status_code == 200

        created_domain = await client.post(
            "/api/v1/iocs",
            headers={"Authorization": "Bearer ioc-admin"},
            json={
                "type": "domain",
                "indicator": "MALWARE.Example.",
                "reason": "feed match",
                "allow_subdomains": True,
            },
        )
        assert created_domain.status_code == 200
        assert created_domain.json()["indicator"] == "MALWARE.Example."

        created_path = await client.post(
            "/api/v1/iocs",
            headers={"Authorization": "Bearer ioc-admin"},
            json={
                "type": "path",
                "indicator": "/malicious/upload",
                "reason": "known malicious path",
            },
        )
        assert created_path.status_code == 200

        invalid_ip = await client.post(
            "/api/v1/iocs",
            headers={"Authorization": "Bearer ioc-admin"},
            json={
                "type": "ip",
                "indicator": "not-an-ip",
                "reason": "invalid",
            },
        )
        assert invalid_ip.status_code == 422

        listing = await client.get(
            "/api/v1/iocs?limit=10",
            headers={"Authorization": "Bearer ioc-viewer"},
        )
        assert listing.status_code == 200
        assert len(listing.json()) == 3

        removed = await client.delete(
            "/api/v1/iocs/domain",
            params={"indicator": "malware.example"},
            headers={"Authorization": "Bearer ioc-admin"},
        )
        assert removed.status_code == 200

        missing = await client.delete(
            "/api/v1/iocs/domain",
            params={"indicator": "malware.example"},
            headers={"Authorization": "Bearer ioc-admin"},
        )
        assert missing.status_code == 404
