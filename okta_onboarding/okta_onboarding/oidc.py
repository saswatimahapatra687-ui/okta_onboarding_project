"""
okta_onboarding/oidc.py
=======================
OIDC application onboarding — app creation, auth server, scopes, claims, policies.
"""

import json
import logging

from .client import OktaClient

log = logging.getLogger(__name__)

OIDC_APP_TYPES = {
    "spa":     {"signOnMode": "OPENID_CONNECT", "application_type": "browser"},
    "web":     {"signOnMode": "OPENID_CONNECT", "application_type": "web"},
    "native":  {"signOnMode": "OPENID_CONNECT", "application_type": "native"},
    "service": {"signOnMode": "OPENID_CONNECT", "application_type": "service"},
    "m2m":     {"signOnMode": "OPENID_CONNECT", "application_type": "service"},
}

DEFAULT_GRANTS = {
    "spa":     ["authorization_code", "refresh_token"],
    "web":     ["authorization_code", "refresh_token", "client_credentials"],
    "native":  ["authorization_code", "refresh_token"],
    "service": ["client_credentials"],
    "m2m":     ["client_credentials"],
}


# =============================================================================
# OIDC App Creation
# =============================================================================

def create_oidc_app(client: OktaClient, cfg: dict) -> tuple[str, str, str | None]:
    """
    Create an OIDC application in Okta.
    Returns (app_id, client_id, client_secret).
    client_secret is None for public clients (SPA / PKCE) and for apps that
    already existed (Okta masks the secret after initial creation).
    """
    app_type_key = cfg.get("oidc_app_type", "web").lower()
    if app_type_key not in OIDC_APP_TYPES:
        raise ValueError(
            f"Invalid oidc_app_type '{app_type_key}'. "
            f"Valid values: {list(OIDC_APP_TYPES.keys())}"
        )

    application_type = OIDC_APP_TYPES[app_type_key]["application_type"]
    is_service       = application_type == "service"

    log.info(f"Creating OIDC app: {cfg['app_label']} (type: {app_type_key})")

    grant_types = cfg.get("grant_types") or DEFAULT_GRANTS[app_type_key]

    # Response types derived from grant types
    response_types = []
    if "authorization_code" in grant_types:
        response_types.append("code")
    if "implicit" in grant_types:
        response_types.extend(["token", "id_token"])
    if not response_types:
        response_types = ["token"]

    # Token auth method per app type
    # SPA          → none        (PKCE, no client secret)
    # web/native   → client_secret_basic
    # service/m2m  → client_secret_basic
    token_auth_method = cfg.get(
        "token_endpoint_auth_method",
        "none" if app_type_key == "spa" else "client_secret_basic",
    )

    # ------------------------------------------------------------------
    # Build oauthClient settings block.
    # NOTE: token_endpoint_auth_method does NOT belong here — Okta expects it
    # under credentials.oauthClient (set below). Placing it in settings makes
    # the request body malformed (E0000003).
    # ------------------------------------------------------------------
    oauth_client = {
        "application_type": application_type,
        "grant_types":      grant_types,
        "response_types":   response_types,
    }

    # Redirect URIs — required for all non-service apps
    if not is_service:
        redirect_uris = cfg.get("redirect_uris", [])
        if not redirect_uris:
            raise ValueError("'redirect_uris' is required for non-service OIDC apps")
        oauth_client["redirect_uris"] = redirect_uris

        post_logout = cfg.get("post_logout_redirect_uris", [])
        if post_logout:
            oauth_client["post_logout_redirect_uris"] = post_logout

        initiate_login = cfg.get("initiate_login_uri")
        if initiate_login:
            oauth_client["initiate_login_uri"] = initiate_login

    # PKCE is enforced automatically by Okta for public clients
    # (token_endpoint_auth_method=none); there is no settings.oauthClient
    # field to set it explicitly, so we don't send one.

    if cfg.get("consent_method"):
        oauth_client["consent_method"] = cfg["consent_method"]

    # ------------------------------------------------------------------
    # Final payload.
    #   - "name": "oidc_client" is the required app-template identifier for
    #     OIDC apps; without it Okta rejects the body (E0000003).
    #   - credentials.oauthClient.token_endpoint_auth_method is required for
    #     ALL OIDC clients, including public SPA clients (value "none").
    # ------------------------------------------------------------------
    payload = {
        "name":       "oidc_client",
        "label":      cfg["app_label"],
        "signOnMode": "OPENID_CONNECT",
        "credentials": {
            "oauthClient": {"token_endpoint_auth_method": token_auth_method}
        },
        "settings":   {"oauthClient": oauth_client},
        "visibility": {
            "autoSubmitToolbar": False,
            "hide": {"iOS": False, "web": False}
        },
    }

    # Idempotency: reuse an existing active OIDC app with the same label
    # instead of creating a duplicate (app labels are NOT unique in Okta, so
    # re-running would otherwise pile up identical apps).
    existing = _existing_oidc_app(client, cfg["app_label"])
    if existing:
        app_id    = existing["id"]
        oauth_creds = existing.get("credentials", {}).get("oauthClient", {})
        client_id   = oauth_creds.get("client_id", app_id)
        # Okta does not return client_secret when listing apps — only at creation.
        client_secret = None
        log.info(f"  • OIDC app already exists — reusing App ID: {app_id}")
        log.info("    (client_secret not available for pre-existing apps; rotate via Okta if needed)")
        return app_id, client_id, client_secret

    log.debug(f"OIDC payload:\n{json.dumps(payload, indent=2)}")

    app         = client.post("/apps", payload)
    app_id      = app.get("id", "dry-run-id")
    oauth_creds = app.get("credentials", {}).get("oauthClient", {})
    client_id     = oauth_creds.get("client_id",     "dry-run-client-id")
    client_secret = oauth_creds.get("client_secret")  # None for SPA/PKCE

    log.info(f"  ✓ OIDC app created — App ID: {app_id} | Client ID: {client_id}")
    if client_secret:
        log.info("  ✓ Client secret returned (store securely — shown only at creation)")
    return app_id, client_id, client_secret


def _as_list(result) -> list:
    """Okta list endpoints return a JSON array; dry-run returns a canned dict.
    Normalize to a list so idempotency lookups are safe in both modes."""
    return result if isinstance(result, list) else []


def _existing_oidc_app(client: OktaClient, label: str) -> dict | None:
    """Return an existing ACTIVE OIDC app with an exact-matching label, if any."""
    for app in _as_list(client.get("/apps", params={"q": label, "limit": 200})):
        if (
            app.get("label") == label
            and app.get("signOnMode") == "OPENID_CONNECT"
            and app.get("status") == "ACTIVE"
        ):
            return app
    return None


# =============================================================================
# Authorization Server
# =============================================================================

def get_or_create_auth_server(client: OktaClient, cfg: dict) -> str:
    """
    Return an existing or newly created authorization server ID.
    If cfg['auth_server_id'] is set, use it directly.
    Otherwise create a new custom authorization server.
    """
    auth_server_id = cfg.get("auth_server_id")
    if auth_server_id:
        log.info(f"Using existing authorization server: {auth_server_id}")
        return auth_server_id

    name      = cfg.get("auth_server_name", f"{cfg['app_label']} Auth Server")
    audiences = cfg.get("auth_server_audiences", ["api://default"])

    # Idempotency: auth-server names are unique org-wide, so reuse one with a
    # matching name instead of failing with "already exists" on re-runs.
    for s in _as_list(client.get("/authorizationServers", params={"q": name})):
        if s.get("name") == name:
            server_id = s["id"]
            log.info(f"Reusing existing authorization server: {server_id}")
            if s.get("status") == "INACTIVE":
                client.post(f"/authorizationServers/{server_id}/lifecycle/activate", {})
                log.info("  ✓ Reactivated authorization server")
            return server_id

    log.info(f"Creating authorization server: {name}")

    payload = {
        "name":        name,
        "description": cfg.get(
            "auth_server_description", f"Authorization server for {cfg['app_label']}"
        ),
        "audiences": audiences,
    }

    server    = client.post("/authorizationServers", payload)
    server_id = server.get("id", "dry-run-auth-server-id")
    log.info(f"  ✓ Authorization server created — ID: {server_id}")
    return server_id


# =============================================================================
# Scopes & Claims
# =============================================================================

def create_scopes(client: OktaClient, server_id: str, scopes: list[dict]) -> None:
    """Create custom scopes on the authorization server."""
    if not scopes:
        return
    log.info(f"Creating {len(scopes)} scope(s) on auth server {server_id}")
    existing = {
        s.get("name")
        for s in _as_list(client.get(f"/authorizationServers/{server_id}/scopes"))
    }
    for scope in scopes:
        if scope["name"] in existing:
            log.info(f"  • Scope already exists — skipping: {scope['name']}")
            continue
        payload = {
            "name":            scope["name"],
            "description":     scope.get("description", ""),
            "displayName":     scope.get("displayName", scope["name"]),
            "default":         scope.get("default", False),
            "system":          False,
            "consent":         scope.get("consent", "IMPLICIT"),
            "metadataPublish": scope.get("metadataPublish", "ALL_CLIENTS"),
        }
        client.post(f"/authorizationServers/{server_id}/scopes", payload)
        log.info(f"  ✓ Scope created: {scope['name']}")


def create_claims(client: OktaClient, server_id: str, claims: list[dict]) -> None:
    """Create custom claims on the authorization server."""
    if not claims:
        return
    log.info(f"Creating {len(claims)} claim(s) on auth server {server_id}")
    existing = {
        c.get("name")
        for c in _as_list(client.get(f"/authorizationServers/{server_id}/claims"))
    }
    for claim in claims:
        if claim["name"] in existing:
            log.info(f"  • Claim already exists — skipping: {claim['name']}")
            continue
        payload = {
            "name":                 claim["name"],
            "status":               "ACTIVE",
            "claimType":            claim.get("claimType", "RESOURCE"),
            "valueType":            claim.get("valueType", "EXPRESSION"),
            "value":                claim["value"],
            "alwaysIncludeInToken": claim.get("alwaysIncludeInToken", False),
        }
        scopes = claim.get("scopes", [])
        if scopes:
            payload["conditions"] = {"scopes": scopes}
        # For a GROUPS claim, "value" is the filter pattern and the match type
        # goes in group_filter_type. NOTE: Okta's claims API expects this field
        # in snake_case (group_filter_type), unlike claimType/valueType.
        if claim.get("valueType", "").upper() == "GROUPS":
            payload["group_filter_type"] = (
                claim.get("group_filter_type")
                or claim.get("groupFilterType", "STARTS_WITH")
            )

        client.post(f"/authorizationServers/{server_id}/claims", payload)
        log.info(f"  ✓ Claim created: {claim['name']}")


# =============================================================================
# Access Policy
# =============================================================================

def create_access_policy(
    client: OktaClient, server_id: str, app_id: str, cfg: dict
) -> str:
    """Create (or reuse) an access policy tied to the app. Returns policy ID."""
    policy_name = cfg.get("policy_name", f"{cfg['app_label']} Policy")

    # Idempotency: reuse an existing policy with the same name on this server.
    for p in _as_list(client.get(f"/authorizationServers/{server_id}/policies")):
        if p.get("name") == policy_name:
            policy_id = p["id"]
            log.info(f"  • Access policy already exists — reusing ID: {policy_id}")
            return policy_id

    log.info(f"Creating access policy: {policy_name}")

    # "type": "OAUTH_AUTHORIZATION_POLICY" is required by the auth-server
    # policies endpoint; without it Okta rejects the body (E0000003).
    payload = {
        "type":        "OAUTH_AUTHORIZATION_POLICY",
        "name":        policy_name,
        "description": cfg.get("policy_description", f"Access policy for {cfg['app_label']}"),
        "priority":    cfg.get("policy_priority", 1),
        "status":      "ACTIVE",
        "conditions":  {"clients": {"include": [app_id]}},
    }

    policy    = client.post(f"/authorizationServers/{server_id}/policies", payload)
    policy_id = policy.get("id", "dry-run-policy-id")
    log.info(f"  ✓ Access policy created — ID: {policy_id}")
    return policy_id


def create_policy_rules(
    client: OktaClient, server_id: str, policy_id: str, rules: list[dict]
) -> None:
    """Create policy rules under an access policy."""
    if not rules:
        # NOTE: refresh_token is NOT a valid grantTypes condition value — Okta
        # rejects it (E0000001). Refresh-token behavior is controlled by the
        # refreshToken*Minutes action fields below, not as a grant type.
        rules = [{
            "name":                        "Default Rule",
            "priority":                    1,
            "grantTypes":                  ["authorization_code", "client_credentials"],
            "scopes":                      ["*"],
            "groups":                      ["EVERYONE"],
            "accessTokenLifetimeMinutes":  60,
            "refreshTokenLifetimeMinutes": 0,
            "refreshTokenWindowMinutes":   10080,
        }]
        log.info("No policy rules in config — creating default rule")

    log.info(f"Creating {len(rules)} policy rule(s)")
    existing = {
        r.get("name")
        for r in _as_list(
            client.get(f"/authorizationServers/{server_id}/policies/{policy_id}/rules")
        )
    }
    for rule in rules:
        if rule["name"] in existing:
            log.info(f"  • Policy rule already exists — skipping: {rule['name']}")
            continue
        token_actions = {
            "accessTokenLifetimeMinutes":  rule.get("accessTokenLifetimeMinutes", 60),
            "refreshTokenLifetimeMinutes": rule.get("refreshTokenLifetimeMinutes", 0),
            "refreshTokenWindowMinutes":   rule.get("refreshTokenWindowMinutes", 10080),
        }
        if rule.get("inlineHookId"):
            token_actions["inlineHook"] = {"id": rule["inlineHookId"]}

        # "type": "RESOURCE_ACCESS" is required by the auth-server policy
        # rules endpoint; without it Okta rejects the body (E0000003).
        payload = {
            "type":     "RESOURCE_ACCESS",
            "name":     rule["name"],
            "priority": rule.get("priority", 1),
            "status":   "ACTIVE",
            "actions":  {"token": token_actions},
            "conditions": {
                "people": {
                    "groups": {"include": rule.get("groups", ["EVERYONE"])},
                    "users":  {"include": rule.get("users", []), "exclude": []},
                },
                "grantTypes": {"include": rule.get("grantTypes", ["authorization_code"])},
                "scopes":     {"include": rule.get("scopes", ["*"])},
            },
        }

        client.post(
            f"/authorizationServers/{server_id}/policies/{policy_id}/rules",
            payload,
        )
        log.info(f"  ✓ Policy rule created: {rule['name']}")


# =============================================================================
# Auth Server Endpoint Builder
# =============================================================================

def build_auth_server_endpoints(domain: str, server_id: str) -> dict:
    """
    Return the standard OAuth 2.0 / OIDC endpoint URLs for an Okta
    authorization server.  Works for both the built-in 'default' server and
    any custom server ID.

    Returned keys:
      issuer, authorization_endpoint, token_endpoint,
      userinfo_endpoint, jwks_uri
    """
    base = f"https://{domain}/oauth2/{server_id}/v1"
    return {
        "issuer":                  f"https://{domain}/oauth2/{server_id}",
        "authorization_endpoint":  f"{base}/authorize",
        "token_endpoint":          f"{base}/token",
        "userinfo_endpoint":       f"{base}/userinfo",
        "jwks_uri":                f"{base}/keys",
    }


# =============================================================================
# Config Validation
# =============================================================================

def validate_oidc_config(cfg: dict) -> None:
    """Raise ValueError if required OIDC config fields are missing."""
    required = ["app_label", "oidc_app_type"]
    missing  = [f for f in required if not cfg.get(f)]
    if missing:
        raise ValueError(f"Missing required OIDC config fields: {missing}")
