"""
Pydantic schemas for the control plane and dashboard REST API.
"""

from typing import Any, Dict, List, Optional, Literal
from pydantic import BaseModel, Field


class StatusResponse(BaseModel):
    status: str
    mode: str
    redis_connected: bool
    rules_count: int
    sites_count: int
    worker_queue_lag: Optional[int] = None
    stream_length: Optional[int] = None
    telemetry_status: str = "unknown"


class StatsOverviewResponse(BaseModel):
    total_requests: int
    blocked_attacks: int
    allowed_requests: int
    would_block_events: int
    rate_limited_events: int
    avg_latency_ms: Optional[float] = None


class RuleToggleRequest(BaseModel):
    rule_id: str
    enabled: bool


class SiteModeUpdateRequest(BaseModel):
    mode: str  # "detection" | "prevention"


class IOCCreateRequest(BaseModel):
    type: Literal["ip", "domain", "path"]
    indicator: str = Field(min_length=1, max_length=2048)
    source: str = Field(default="Admin", min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=512)
    ttl_seconds: int = Field(default=86400, ge=60, le=2_592_000)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    allow_subdomains: bool = False


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    status: str
    token: str
    role: str
