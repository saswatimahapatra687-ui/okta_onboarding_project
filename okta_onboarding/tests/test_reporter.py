"""
tests/test_reporter.py
======================
Unit tests for HTML report and JSON run log generation.
"""

import json
import pytest
from pathlib import Path
from okta_onboarding.reporter import generate_html_report, save_run_log


@pytest.fixture()
def tmp_out(tmp_path):
    return str(tmp_path / "okta_output")


class TestGenerateHtmlReport:
    def test_file_created(self, tmp_out):
        data = {
            "app_type":  "SAML",
            "app_label": "Test App",
            "app_id":    "0oa123",
            "acs_url":   "https://myapp.com/acs",
            "entity_id": "https://myapp.com",
        }
        report_path = generate_html_report(data, tmp_out)
        assert report_path.exists()

    def test_html_contains_app_label(self, tmp_out):
        data = {"app_type": "SAML", "app_label": "My Splunk App", "app_id": "0oa999"}
        report_path = generate_html_report(data, tmp_out)
        content = report_path.read_text()
        assert "My Splunk App" in content

    def test_html_contains_app_id(self, tmp_out):
        data = {"app_type": "OIDC", "app_label": "React SPA", "app_id": "0oa456", "client_id": "abc123"}
        report_path = generate_html_report(data, tmp_out)
        content = report_path.read_text()
        assert "0oa456" in content

    def test_dry_run_badge_shown(self, tmp_out):
        data = {"app_type": "SAML", "app_label": "Dry App", "app_id": "dry-run-id", "dry_run": True}
        report_path = generate_html_report(data, tmp_out)
        content = report_path.read_text()
        assert "Dry run" in content

    def test_success_badge_shown(self, tmp_out):
        data = {"app_type": "SAML", "app_label": "Live App", "app_id": "0oa789", "dry_run": False}
        report_path = generate_html_report(data, tmp_out)
        content = report_path.read_text()
        assert "Success" in content


class TestSaveRunLog:
    def test_json_file_created(self, tmp_out):
        data = {"app_type": "OIDC", "app_id": "0oaABC", "client_id": "cid123"}
        log_path = save_run_log(data, tmp_out)
        assert log_path.exists()

    def test_json_content_valid(self, tmp_out):
        data = {"app_type": "SAML", "app_id": "0oaXYZ", "duration_s": 12.4}
        log_path = save_run_log(data, tmp_out)
        parsed   = json.loads(log_path.read_text())
        assert parsed["app_id"]     == "0oaXYZ"
        assert parsed["duration_s"] == 12.4
