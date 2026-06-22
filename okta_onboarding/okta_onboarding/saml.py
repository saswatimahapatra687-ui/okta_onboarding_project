"""
okta_onboarding/saml.py
=======================
SAML 2.0 application onboarding — SP metadata parsing and app creation.
"""

import logging
import time
from pathlib import Path
from xml.etree import ElementTree as ET

import requests

from .client import OktaClient

log = logging.getLogger(__name__)

NS = {
    "md":   "urn:oasis:names:tc:SAML:2.0:metadata",
    "ds":   "http://www.w3.org/2000/09/xmldsig#",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
}


# =============================================================================
# SP Metadata Parser
# =============================================================================

def load_sp_metadata(source: str) -> dict:
    """
    Parse SP metadata from a local file path or a live URL.
    Returns a dict with: sp_entity_id, acs_url, slo_url, name_id_format, sp_cert.
    """
    log.info(f"Loading SP metadata from: {source}")

    if source.startswith("http://") or source.startswith("https://"):
        resp = requests.get(source, timeout=15)
        resp.raise_for_status()
        xml_text = resp.text
        log.info("  ✓ Fetched metadata from URL")
    else:
        path = Path(source)
        if not path.exists():
            raise FileNotFoundError(f"SP metadata file not found: {source}")
        xml_text = path.read_text(encoding="utf-8")
        log.info(f"  ✓ Loaded metadata from file: {path}")

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        raise ValueError(f"Failed to parse SP metadata XML: {e}")

    entity_id = root.attrib.get("entityID")
    if not entity_id:
        raise ValueError("SP metadata missing 'entityID' on EntityDescriptor")

    sp_sso = root.find(".//md:SPSSODescriptor", NS)
    if sp_sso is None:
        raise ValueError("SP metadata contains no SPSSODescriptor element")

    # ACS URL — prefer HTTP-POST binding
    acs_url = None
    for acs in sp_sso.findall("md:AssertionConsumerService", NS):
        if "HTTP-POST" in acs.attrib.get("Binding", ""):
            acs_url = acs.attrib.get("Location")
            break
    if not acs_url:
        candidates = sp_sso.findall("md:AssertionConsumerService", NS)
        if candidates:
            acs_url = candidates[0].attrib.get("Location")
    if not acs_url:
        raise ValueError("No AssertionConsumerService URL found in SP metadata")

    # SLO URL
    slo_url = None
    slo_el  = sp_sso.find("md:SingleLogoutService", NS)
    if slo_el is not None:
        slo_url = slo_el.attrib.get("Location")

    # NameID Format
    name_id_format = None
    nif_el = sp_sso.find("md:NameIDFormat", NS)
    if nif_el is not None:
        name_id_format = (nif_el.text or "").strip() or None

    # SP signing certificate
    sp_cert = None
    for kd in sp_sso.findall("md:KeyDescriptor", NS):
        if kd.attrib.get("use", "signing") in ("signing", ""):
            cert_el = kd.find(".//ds:X509Certificate", NS)
            if cert_el is not None and cert_el.text:
                sp_cert = cert_el.text.strip()
                break

    log.info(f"  ✓ Entity ID  : {entity_id}")
    log.info(f"  ✓ ACS URL    : {acs_url}")
    if slo_url:        log.info(f"  ✓ SLO URL    : {slo_url}")
    if name_id_format: log.info(f"  ✓ NameID Fmt : {name_id_format}")
    if sp_cert:        log.info(f"  ✓ SP Cert    : found ({len(sp_cert)} chars)")

    return {
        "sp_entity_id":   entity_id,
        "acs_url":        acs_url,
        "slo_url":        slo_url,
        "name_id_format": name_id_format,
        "sp_cert":        sp_cert,
    }


# =============================================================================
# SAML App Creation
# =============================================================================

# Default namespaces differ by convention: user attributes use "unspecified",
# group attributes conventionally use "basic".
_NS_UNSPECIFIED = "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"
_NS_BASIC       = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"


def _build_attribute_statement(attr: dict) -> dict:
    """
    Build one Okta SAML attribute statement.

    Two shapes are supported, selected by the "type" field:
      • EXPRESSION (default): a user attribute, e.g.
          {"name": "email", "value": "user.email"}
      • GROUP: maps the user's Okta group memberships into the assertion,
        filtered by filterType/filterValue, e.g.
          {"name": "groups", "type": "GROUP",
           "filterType": "REGEX", "filterValue": ".*"}
        filterType is one of: STARTS_WITH | EQUALS | CONTAINS | REGEX.
    """
    attr_type = attr.get("type", "EXPRESSION").upper()

    if attr_type == "GROUP":
        return {
            "type":        "GROUP",
            "name":        attr["name"],
            "namespace":   attr.get("namespace", _NS_BASIC),
            "filterType":  attr.get("filterType", "REGEX"),
            "filterValue": attr.get("filterValue", ".*"),
        }

    # EXPRESSION (user attribute)
    return {
        "type":      "EXPRESSION",
        "name":      attr["name"],
        "namespace": attr.get("namespace", _NS_UNSPECIFIED),
        "values":    [attr["value"]],
    }


def create_saml_app(client: OktaClient, cfg: dict) -> str:
    """Create a SAML 2.0 app in Okta. Returns the app ID."""
    log.info(f"Creating SAML app: {cfg['app_label']}")

    acs_url      = cfg["acs_url"]
    sp_entity_id = cfg["sp_entity_id"]
    slo_enabled  = cfg.get("slo_enabled", False)
    slo_url      = cfg.get("slo_url") or ""

    attribute_statements = [
        _build_attribute_statement(attr)
        for attr in cfg.get("attribute_statements", [])
    ]

    sign_on = {
        "ssoAcsUrl":             acs_url,
        "idpIssuer":             "http://www.okta.com/${org.externalKey}",
        "audience":              sp_entity_id,
        "recipient":             acs_url,
        "destination":           acs_url,
        "subjectNameIdTemplate": cfg.get("name_id_template", "${user.userName}"),
        "subjectNameIdFormat":   cfg.get(
            "name_id_format",
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        ),
        "responseSigned":       cfg.get("response_signed", True),
        "assertionSigned":      cfg.get("assertion_signed", True),
        "signatureAlgorithm":   cfg.get("signature_algorithm", "RSA_SHA256"),
        "digestAlgorithm":      cfg.get("digest_algorithm", "SHA256"),
        "honorForceAuthn":      cfg.get("honor_force_authn", True),
        "authnContextClassRef": cfg.get(
            "authn_context_class_ref",
            "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
        ),
        "attributeStatements": attribute_statements,
    }

    if slo_enabled and slo_url:
        sp_cert = cfg.get("sp_cert")
        if not sp_cert:
            log.warning("SLO enabled but no SP cert found — disabling SLO")
            sign_on["slo"] = {"enabled": False}
        else:
            sp_cert_clean = (
                sp_cert
                .replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replace("\n", "")
                .strip()
            )
            sign_on["slo"]           = {"enabled": True, "logoutUrl": slo_url, "issuer": sp_entity_id}
            sign_on["spCertificate"] = {"x5c": [sp_cert_clean]}
    else:
        sign_on["slo"] = {"enabled": False}

    if cfg.get("default_relay_state"):
        sign_on["defaultRelayState"] = cfg["default_relay_state"]
    if cfg.get("sp_initiated_login_url"):
        sign_on["spInitiatedLoginEnabled"] = True
        sign_on["spInitiatedLoginPage"]    = cfg["sp_initiated_login_url"]

    payload = {
        "label":      cfg["app_label"],
        "signOnMode": "SAML_2_0",
        "settings":   {"signOn": sign_on},
        "visibility": {"autoSubmitToolbar": False, "hide": {"iOS": False, "web": False}},
        "features":   [],
    }

    # Idempotency: reuse an existing active SAML app with the same label rather
    # than creating a duplicate (app labels are NOT unique in Okta, so re-runs
    # would otherwise pile up identical apps).
    existing = _existing_saml_app(client, cfg["app_label"])
    if existing:
        app_id = existing["id"]
        log.info(f"  • SAML app already exists — reusing ID: {app_id}")
        return app_id

    app    = client.post("/apps", payload)
    app_id = app.get("id", "dry-run-id")
    log.info(f"  ✓ SAML app created — ID: {app_id}")
    return app_id


def _existing_saml_app(client: OktaClient, label: str) -> dict | None:
    """Return an existing ACTIVE SAML 2.0 app with an exact-matching label, if any.

    Okta list endpoints return a JSON array; dry-run returns a canned dict, so
    we guard for that and treat a non-list as "nothing found".
    """
    results = client.get("/apps", params={"q": label, "limit": 200})
    if not isinstance(results, list):
        return None
    for app in results:
        if (
            app.get("label") == label
            and app.get("signOnMode") == "SAML_2_0"
            and app.get("status") == "ACTIVE"
        ):
            return app
    return None


# =============================================================================
# IdP Metadata Download
# =============================================================================

def _get_with_retry(url: str, headers: dict, retries: int = 3, timeout: int = 10):
    """
    GET a URL, retrying transient connection/SSL/timeout errors.

    Corporate TLS-intercepting proxies can intermittently present a self-signed
    cert on a connection, raising SSLError even though the next connection to
    the same URL succeeds. Retrying smooths over that flakiness so a single bad
    connection doesn't abandon an otherwise-working metadata URL.
    """
    last_exc = None
    for attempt in range(1, retries + 1):
        try:
            return requests.get(url, headers=headers, timeout=timeout)
        except requests.exceptions.RequestException as e:
            last_exc = e
            if attempt < retries:
                wait = min(2 ** (attempt - 1), 5)
                log.warning(f"    connection error (try {attempt}/{retries}) — retrying in {wait}s: {e}")
                time.sleep(wait)
    raise last_exc


def fetch_idp_metadata(client: OktaClient, app_id: str, output_dir: str) -> dict:
    """
    Download Okta IdP metadata XML and signing certificate.
    Tries multiple URL formats — first successful XML response wins.
    Returns a dict with keys: metadata_url, sso_url, cert_saved (bool).
    """
    log.info("Fetching IdP metadata...")

    result = {"metadata_url": None, "sso_url": None, "cert_saved": False}

    if client.dry_run:
        log.info(f"[DRY RUN] Would save metadata to {output_dir}/")
        return result

    app    = client.get(f"/apps/{app_id}")
    key_id = app.get("credentials", {}).get("signing", {}).get("kid")
    out    = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    # Extract app_name from SSO URL
    links     = app.get("_links", {})
    app_links = links.get("appLinks", [])
    sso_url   = app_links[0].get("href", "") if app_links else ""
    app_name  = app.get("name", "")
    result["sso_url"] = sso_url

    if sso_url:
        try:
            path_parts = sso_url.replace(f"https://{client.domain}", "").split("/")
            if len(path_parts) >= 3 and path_parts[2]:
                app_name = path_parts[2]
                log.info(f"  ✓ App name from SSO URL: {app_name}")
        except Exception as e:
            log.warning(f"  Could not parse app name from SSO URL: {e}")

    # Build candidate URLs — API path first (confirmed working)
    metadata_candidates = [
        f"https://{client.domain}/api/v1/apps/{app_id}/sso/saml/metadata",
    ]
    if app_name:
        metadata_candidates.append(
            f"https://{client.domain}/app/{app_name}/{app_id}/sso/saml/metadata"
        )
    metadata_candidates.append(
        f"https://{client.domain}/app/{app_id}/sso/saml/metadata"
    )

    api_token   = client.headers["Authorization"].split(" ")[1]
    xml_headers = {"Authorization": f"SSWS {api_token}", "Accept": "application/xml"}

    saved = False
    for candidate in metadata_candidates:
        log.info(f"  Trying : {candidate}")
        for attempt, hdrs in [("with auth + XML Accept", xml_headers), ("no auth", {})]:
            try:
                r            = _get_with_retry(candidate, hdrs)
                content_type = r.headers.get("Content-Type", "").lower()
                is_xml       = "xml" in content_type or r.text.strip().startswith("<?xml")
                if r.ok and is_xml:
                    (out / "idp_metadata.xml").write_text(r.text, encoding="utf-8")
                    log.info(f"  ✓ Metadata saved ({attempt}) → {out}/idp_metadata.xml")
                    result["metadata_url"] = candidate
                    saved = True
                    break
                else:
                    log.warning(f"  ✗ {r.status_code} ({attempt}) : {candidate}")
            except Exception as e:
                log.warning(f"  ✗ Request error ({attempt}) : {e}")
        if saved:
            break

    if not saved:
        log.error("  ✗ All metadata URL attempts failed.")
        log.error(
            f"     Manually download from: Okta Admin → Applications "
            f"→ {app_id} → Sign On → SAML Signing Certificates"
        )

    # Download signing certificate
    if key_id:
        cert_data = client.get(f"/apps/{app_id}/credentials/keys/{key_id}")
        cert      = cert_data.get("x5c", [None])[0]
        if cert:
            (out / "idp_signing.pem").write_text(
                f"-----BEGIN CERTIFICATE-----\n{cert}\n-----END CERTIFICATE-----\n",
                encoding="utf-8",
            )
            log.info(f"  ✓ Certificate saved → {out}/idp_signing.pem")
            result["cert_saved"] = True

    log.info(f"  ✓ IdP SSO URL : {sso_url}")
    return result


# =============================================================================
# SAML Sign-On Policy (App Authentication Policy)
# =============================================================================

def _as_list(result) -> list:
    """Normalize Okta list response (or dry-run dict) to a list."""
    return result if isinstance(result, list) else []


def create_sign_on_policy(client: OktaClient, app_id: str, cfg: dict) -> str:
    """
    Create (or reuse) an ACCESS_POLICY and attach it to the SAML app.
    Returns the policy ID.

    Idempotency: searches the org-wide policy list by name.
    GET /apps/{appId}/policies is not a valid Okta endpoint and is not used.
    """
    policy_cfg  = cfg.get("sign_on_policy", {})
    policy_name = policy_cfg.get("name", f"{cfg['app_label']} Sign-On Policy")

    # Org-wide name search — covers both "already exists" and "exists but not attached" cases.
    for p in _as_list(client.get("/policies", params={"type": "ACCESS_POLICY"})):
        if p.get("name") == policy_name:
            policy_id = p["id"]
            log.info(f"  • Sign-on policy already exists — attaching ID: {policy_id}")
            client.put(f"/apps/{app_id}/policies/{policy_id}", {})
            log.info("  ✓ Sign-on policy attached to app")
            return policy_id

    log.info(f"Creating sign-on policy: {policy_name}")
    payload = {
        "type":        "ACCESS_POLICY",
        "name":        policy_name,
        "description": policy_cfg.get(
            "description", f"Default sign-on policy for {cfg['app_label']}"
        ),
        "priority":    1,
        "status":      "ACTIVE",
    }
    policy    = client.post("/policies", payload)
    policy_id = policy.get("id", "dry-run-policy-id")
    log.info(f"  ✓ Sign-on policy created — ID: {policy_id}")

    client.put(f"/apps/{app_id}/policies/{policy_id}", {})
    log.info("  ✓ Sign-on policy attached to app")
    return policy_id


def create_sign_on_policy_rules(
    client: OktaClient, policy_id: str, cfg: dict
) -> None:
    """
    Create rules under a sign-on policy.
    Defaults to one permissive catch-all rule (1FA, 12-hour session) if the
    config contains no explicit rules.

    Supported rule fields (all optional except 'name'):
      name, priority, access, factor_mode, re_auth_interval,
      groups (list of group IDs), users (list of user IDs),
      network_connection ('ANYWHERE' | 'ZONE' | 'NOT_ZONE')
    """
    policy_cfg = cfg.get("sign_on_policy", {})
    rules      = policy_cfg.get("rules", [])

    if not rules:
        rules = [{
            "name":             "Default Rule",
            "access":           "ALLOW",
            "factor_mode":      "1FA",
            "re_auth_interval": "PT12H",
            "priority":         1,
        }]
        log.info("No sign-on policy rules in config — creating default rule")

    existing_rules = _as_list(client.get(f"/policies/{policy_id}/rules"))
    existing_names = {r.get("name") for r in existing_rules}

    # Priority 99 is always owned by the Okta-auto-created system catch-all rule.
    # Clamp custom rule priorities to ≤ 98 so they are evaluated before it.
    CATCHALL_PRIORITY = 99

    log.info(f"Creating {len(rules)} sign-on rule(s)")
    for rule in rules:
        if rule["name"] in existing_names:
            log.info(f"  • Sign-on rule already exists — skipping: {rule['name']}")
            continue

        priority = min(rule.get("priority", 1), CATCHALL_PRIORITY - 1)
        payload = {
            "type":     "ACCESS_POLICY",
            "name":     rule["name"],
            "priority": priority,
            "status":   "ACTIVE",
            "actions":  {
                "appSignOn": {
                    "access": rule.get("access", "ALLOW"),
                    "verificationMethod": {
                        "factorMode":       rule.get("factor_mode", "1FA"),
                        "type":             "ASSURANCE",
                        "reauthenticateIn": rule.get("re_auth_interval", "PT12H"),
                    },
                }
            },
        }

        groups = rule.get("groups", [])
        users  = rule.get("users", [])
        if groups or users:
            payload["conditions"] = {
                "people": {
                    "groups": {"include": groups},
                    "users":  {"include": users, "exclude": []},
                }
            }

        network = rule.get("network_connection")
        if network:
            payload.setdefault("conditions", {})["network"] = {
                "connection": network
            }

        client.post(f"/policies/{policy_id}/rules", payload)
        log.info(f"  ✓ Sign-on rule created: {rule['name']}")


# =============================================================================
# Config Validation
# =============================================================================

def validate_saml_config(cfg: dict) -> None:
    """Raise ValueError if required SAML config fields are missing."""
    if not cfg.get("app_label"):
        raise ValueError("'app_label' is required in SAML config")
