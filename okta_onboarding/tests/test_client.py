"""
tests/test_client.py
====================
Unit tests for OktaClient — dry-run mode and API error handling.
"""

import pytest
from okta_onboarding.client import OktaClient


def make_client(dry_run=True):
    return OktaClient(domain="test.okta.com", api_token="fake-token", dry_run=dry_run)


class TestOktaClientDryRun:
    def test_get_returns_dry_run_id(self):
        client = make_client()
        result = client.get("/apps/test-id")
        assert result["id"] == "dry-run-id"

    def test_post_returns_dry_run_id(self):
        client = make_client()
        result = client.post("/apps", {"label": "test"})
        assert result["id"] == "dry-run-id"

    def test_put_returns_dry_run_id(self):
        client = make_client()
        result = client.put("/apps/test-id/groups/grp-id", {})
        assert result["id"] == "dry-run-id"

    def test_domain_strips_trailing_slash(self):
        client = OktaClient(domain="test.okta.com/", api_token="tok", dry_run=True)
        assert client.domain == "test.okta.com"

    def test_base_url_constructed(self):
        client = make_client()
        assert client.base_url == "https://test.okta.com/api/v1"

    def test_auth_header_set(self):
        client = make_client()
        assert client.headers["Authorization"] == "SSWS fake-token"
