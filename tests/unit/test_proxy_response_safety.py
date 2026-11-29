"""Regression tests for request-body limits and safe WAF error rendering."""

import json

import pytest
from starlette.requests import Request

from bastion.proxy.router import SiteConfig

from bastion.core.proxy import (
    _make_403_response,
    _make_429_response,
    _make_502_response,
    _effective_body_limit,
    _effective_path_limit,
    _request_header_size,
    _read_bounded_body,
)


def make_request(body: bytes, content_length: bool = True) -> Request:
    headers = [(b"host", b"example.test")]
    if content_length:
        headers.append((b"content-length", str(len(body)).encode()))

    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 12345),
        "server": ("example.test", 80),
    }
    return Request(scope, receive=receive)


@pytest.mark.asyncio
async def test_bounded_body_accepts_body_at_limit():
    request = make_request(b"1234")
    assert await _read_bounded_body(request, 4) == b"1234"


@pytest.mark.asyncio
async def test_bounded_body_rejects_declared_oversize_without_reading():
    request = make_request(b"12345")
    assert await _read_bounded_body(request, 4) is None


@pytest.mark.asyncio
async def test_bounded_body_rejects_streamed_oversize_without_content_length():
    request = make_request(b"12345", content_length=False)
    assert await _read_bounded_body(request, 4) is None


@pytest.mark.asyncio
async def test_bounded_body_rejects_invalid_content_length():
    request = make_request(b"")
    request.scope["headers"] = [(b"content-length", b"not-a-number")]
    with pytest.raises(ValueError):
        await _read_bounded_body(request, 4)


def test_block_page_escapes_untrusted_html_values():
    response = _make_403_response(
        "text/html",
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "127.0.0.1",
        "/<svg onload=alert(1)>",
    )
    body = response.body.decode()
    assert response.status_code == 403
    assert "<script>" not in body
    assert "<img src=x" not in body
    assert "<svg" not in body
    assert "&lt;script&gt;" in body


def test_block_json_is_valid_for_special_characters():
    response = _make_403_response(
        "application/json",
        'rule"with-quote',
        "line one\\nline two",
        "127.0.0.1",
        "/",
    )
    payload = json.loads(response.body)
    assert payload["rule"] == 'rule"with-quote'
    assert payload["status"] == 403


def test_upstream_error_page_escapes_untrusted_host():
    response = _make_502_response(
        "text/html",
        "",
        '<img src=x onerror="alert(1)">',
    )
    body = response.body.decode()
    assert "<img src=x" not in body
    assert "&lt;img" in body


def test_rate_limit_page_escapes_path():
    response = _make_429_response(
        "text/html",
        30,
        "127.0.0.1",
        "/<script>alert(1)</script>",
    )
    body = response.body.decode()
    assert "<script>" not in body
    assert "&lt;script&gt;" in body



def test_effective_body_limit_uses_stricter_global_or_site_limit():
    site = SiteConfig(
        id="small-upload",
        hostnames=["upload.example.test"],
        upstream_origin="http://upstream:5000",
        max_body_bytes=512,
    )
    assert _effective_body_limit(1024, site) == 512
    assert _effective_body_limit(256, site) == 256
    assert _effective_body_limit(1024, None) == 1024



def test_effective_path_limit_uses_stricter_global_or_site_limit():
    site = SiteConfig(
        id="short-path",
        hostnames=["short.example.test"],
        upstream_origin="http://upstream:5000",
        max_path_bytes=1024,
    )
    assert _effective_path_limit(8192, site) == 1024
    assert _effective_path_limit(512, site) == 512
    assert _effective_path_limit(8192, None) == 8192


def test_request_header_size_counts_names_values_and_separators():
    headers = [(b"host", b"example.test"), (b"user-agent", b"test")]
    assert _request_header_size(headers) == sum(len(k) + len(v) + 4 for k, v in headers)
