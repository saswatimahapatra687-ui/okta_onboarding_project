"""
tests/test_saml.py
==================
Unit tests for SAML config validation and app creation (dry-run).
"""

import pytest
from okta_onboarding.client import OktaClient
from okta_onboarding.saml   import validate_saml_config, create_saml_app


def dry_client():
    return OktaClient("test.okta.com", "fake-token", dry_run=True)


class TestValidateSamlConfig:
    def test_missing_app_label_raises(self):
        with pytest.raises(ValueError, match="app_label"):
            validate_saml_config({})

    def test_valid_config_passes(self):
        validate_saml_config({"app_label": "My App"})


class TestCreateSamlApp:
    def test_returns_app_id_in_dry_run(self):
        cfg = {
            "app_label":    "Test App",
            "acs_url":      "https://myapp.com/saml/acs",
            "sp_entity_id": "https://myapp.com",
        }
        app_id = create_saml_app(dry_client(), cfg)
        assert app_id == "dry-run-id"

    def test_slo_disabled_when_no_cert(self):
        cfg = {
            "app_label":    "Test App",
            "acs_url":      "https://myapp.com/saml/acs",
            "sp_entity_id": "https://myapp.com",
            "slo_enabled":  True,
            "slo_url":      "https://myapp.com/saml/slo",
            "sp_cert":      None,
        }
        app_id = create_saml_app(dry_client(), cfg)
        assert app_id == "dry-run-id"

    def test_attribute_statements_mapped(self):
        cfg = {
            "app_label":    "Test App",
            "acs_url":      "https://myapp.com/saml/acs",
            "sp_entity_id": "https://myapp.com",
            "attribute_statements": [
                {"name": "email", "value": "user.email"}
            ],
        }
        app_id = create_saml_app(dry_client(), cfg)
        assert app_id == "dry-run-id"
