"""Tests for configured site routing and optional lab target mapping."""

from database.db import init_db
from bastion.core.proxy import resolve_upstream_and_mode
from bastion.proxy.router import SiteRepository


def test_demo_site_maps_to_isolated_compose_lab():
    init_db()
    upstream, prevention_enabled = resolve_upstream_and_mode("app.example.test")
    assert upstream == "http://demo-upstream:5000"
    assert prevention_enabled is False

    sites = SiteRepository.load_from_yaml("bastion/config/sites.yaml")
    demo_site = sites.resolve_site("app.example.test")
    assert demo_site is not None
    assert demo_site.id == "demo-site"
    assert sites.resolve_site("testserver") is not None
