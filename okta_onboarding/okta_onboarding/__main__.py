#!/usr/bin/env python3
"""
okta_onboarding/__main__.py
===========================
CLI entry point for the Okta onboarding automation tool.

Usage:
    # Run as a module (recommended)
    python -m okta_onboarding --type saml --config configs/config_saml.json --sp-metadata metadata/SPMetadata_Prod.xml
    python -m okta_onboarding --type oidc  --config configs/config_oidc.json
    python -m okta_onboarding --type saml --config configs/config_saml.json --dry-run

    # Or via the installed script
    okta-onboard --type saml --config configs/config_saml.json
"""

import argparse
import json
import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv

from .client      import OktaClient
from .saml        import (
    load_sp_metadata, create_saml_app, fetch_idp_metadata, validate_saml_config,
    create_sign_on_policy, create_sign_on_policy_rules,
)
from .oidc        import (
    create_oidc_app, get_or_create_auth_server,
    create_scopes, create_claims,
    create_access_policy, create_policy_rules,
    validate_oidc_config, build_auth_server_endpoints,
)
from .assignments import assign_users, assign_groups
from .editor      import interactive_edit_config
from .reporter    import (
    step, section, dry_run_banner,
    print_saml_summary, print_oidc_summary, print_failure,
    print_batch_summary,
    generate_html_report, save_run_log,
)

load_dotenv()

# =============================================================================
# Logging setup
# =============================================================================

def setup_logging(verbose: bool, log_file: str = None) -> None:
    level  = logging.DEBUG if verbose else logging.INFO
    fmt    = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    handlers = [logging.StreamHandler(sys.stdout)]

    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file))

    logging.basicConfig(level=level, format=fmt, handlers=handlers)

    # Suppress noisy third-party loggers
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("requests").setLevel(logging.WARNING)


# =============================================================================
# SAML onboarding flow
# =============================================================================

def run_saml(client: OktaClient, cfg: dict, args: argparse.Namespace) -> dict:
    """Execute full SAML onboarding. Returns run data dict for reporting."""
    run_data = {
        "app_type":   "SAML",
        "app_label":  cfg.get("app_label"),
        "okta_domain": client.domain,
        "dry_run":    client.dry_run,
        "timestamp":  datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "run_by":     os.getenv("USER") or os.getenv("USERNAME") or "unknown",
    }
    start = time.time()

    section("SAML App Onboarding")

    # Step 1: Validate config
    step("Validating config...", "info")
    validate_saml_config(cfg)
    step("Config valid", "success")

    # Step 2: Load SP metadata
    if args.sp_metadata:
        step(f"Loading SP metadata from: {args.sp_metadata}", "info")
        try:
            sp = load_sp_metadata(args.sp_metadata)
        except Exception as e:
            print_failure(str(e))
            sys.exit(1)

        cfg["acs_url"]      = sp["acs_url"]
        cfg["sp_entity_id"] = sp["sp_entity_id"]

        if sp["slo_url"] and not cfg.get("slo_url"):
            cfg["slo_url"]     = sp["slo_url"]
            cfg["slo_enabled"] = True
            step(f"SLO detected and enabled: {sp['slo_url']}", "info")

        if sp["name_id_format"] and not cfg.get("name_id_format"):
            cfg["name_id_format"] = sp["name_id_format"]

        if sp["sp_cert"] and not cfg.get("sp_cert"):
            cfg["sp_cert"] = sp["sp_cert"]

        step(f"SP metadata loaded — ACS: {cfg['acs_url']}", "success")
    else:
        if not cfg.get("acs_url") or not cfg.get("sp_entity_id"):
            print_failure("Manual mode requires 'acs_url' and 'sp_entity_id' in config")
            sys.exit(1)
        step(f"Manual mode — ACS: {cfg['acs_url']}", "info")

    run_data["acs_url"]   = cfg.get("acs_url")
    run_data["entity_id"] = cfg.get("sp_entity_id")

    # Step 3: Create SAML app
    step(f"Creating SAML app: {cfg['app_label']}", "info")
    app_id = create_saml_app(client, cfg)
    run_data["app_id"] = app_id
    step(f"SAML app created — ID: {app_id}", "success")

    # Step 4: Sign-on policy
    step("Creating sign-on policy...", "info")
    policy_id = create_sign_on_policy(client, app_id, cfg)
    create_sign_on_policy_rules(client, policy_id, cfg)
    run_data["sign_on_policy_id"] = policy_id
    step(f"Sign-on policy ready — ID: {policy_id}", "success")

    # Step 5: Assign users
    users_assigned = []
    if cfg.get("users"):
        step(f"Assigning {len(cfg['users'])} user(s)...", "info")
        users_assigned = assign_users(client, app_id, cfg["users"])
        step(f"{len(users_assigned)} user(s) assigned", "success")
    run_data["users_assigned"] = users_assigned

    # Step 6: Assign groups
    groups_assigned = []
    if cfg.get("groups"):
        step(f"Assigning {len(cfg['groups'])} group(s)...", "info")
        groups_assigned = assign_groups(client, app_id, cfg["groups"])
        step(f"{len(groups_assigned)} group(s) assigned", "success")
    run_data["groups_assigned"] = groups_assigned

    # Step 7: Fetch IdP metadata
    step("Fetching IdP metadata...", "info")
    meta = fetch_idp_metadata(client, app_id, args.output_dir)
    run_data["sso_url"]      = meta.get("sso_url")
    run_data["metadata_url"] = meta.get("metadata_url")
    step("IdP metadata fetched", "success" if meta.get("metadata_url") else "warning")

    run_data["duration_s"] = round(time.time() - start, 1)

    # Summary table
    print_saml_summary(
        app_id             = app_id,
        app_label          = cfg["app_label"],
        acs_url            = cfg.get("acs_url", "—"),
        entity_id          = cfg.get("sp_entity_id", "—"),
        sso_url            = meta.get("sso_url"),
        metadata_url       = meta.get("metadata_url"),
        users              = users_assigned,
        groups             = groups_assigned,
        output_dir         = args.output_dir,
        duration_s         = run_data["duration_s"],
        sign_on_policy_id  = policy_id,
    )

    return run_data


# =============================================================================
# OIDC onboarding flow
# =============================================================================

def run_oidc(client: OktaClient, cfg: dict, args: argparse.Namespace) -> dict:
    """Execute full OIDC onboarding. Returns run data dict for reporting."""
    run_data = {
        "app_type":   "OIDC",
        "app_label":  cfg.get("app_label"),
        "okta_domain": client.domain,
        "dry_run":    client.dry_run,
        "timestamp":  datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "run_by":     os.getenv("USER") or os.getenv("USERNAME") or "unknown",
    }
    start = time.time()

    section("OIDC App Onboarding")

    # Step 1: Validate config
    step("Validating config...", "info")
    validate_oidc_config(cfg)
    step("Config valid", "success")

    # Step 2: Create OIDC app
    step(f"Creating OIDC app: {cfg['app_label']} ({cfg['oidc_app_type']})", "info")
    app_id, client_id, client_secret = create_oidc_app(client, cfg)
    run_data["app_id"]        = app_id
    run_data["client_id"]     = client_id
    run_data["client_secret"] = client_secret
    run_data["app_type_key"]  = cfg.get("oidc_app_type", "web")
    step(f"OIDC app created — App ID: {app_id} | Client ID: {client_id}", "success")

    # Step 3: Authorization server
    step("Setting up authorization server...", "info")
    server_id = get_or_create_auth_server(client, cfg)
    endpoints = build_auth_server_endpoints(client.domain, server_id)
    run_data["auth_server_id"]          = server_id
    run_data["issuer"]                  = endpoints["issuer"]
    run_data["authorization_endpoint"]  = endpoints["authorization_endpoint"]
    run_data["token_endpoint"]          = endpoints["token_endpoint"]
    run_data["userinfo_endpoint"]       = endpoints["userinfo_endpoint"]
    run_data["jwks_uri"]                = endpoints["jwks_uri"]
    step(f"Auth server ready — ID: {server_id}", "success")

    # Step 4: Scopes
    scopes = cfg.get("scopes", [])
    if scopes:
        step(f"Creating {len(scopes)} scope(s)...", "info")
        create_scopes(client, server_id, scopes)
        step(f"{len(scopes)} scope(s) created", "success")

    # Step 5: Claims
    claims = cfg.get("claims", [])
    if claims:
        step(f"Creating {len(claims)} claim(s)...", "info")
        create_claims(client, server_id, claims)
        step(f"{len(claims)} claim(s) created", "success")

    # Step 6: Access policy + rules
    step("Creating access policy...", "info")
    policy_id = create_access_policy(client, server_id, app_id, cfg)
    step(f"Access policy created — ID: {policy_id}", "success")

    rules = cfg.get("policy_rules", [])
    step(f"Creating {'default' if not rules else len(rules)} policy rule(s)...", "info")
    create_policy_rules(client, server_id, policy_id, rules)
    step("Policy rules created", "success")

    # Step 7: Assign users
    users_assigned = []
    if cfg.get("users"):
        step(f"Assigning {len(cfg['users'])} user(s)...", "info")
        users_assigned = assign_users(client, app_id, cfg["users"])
        step(f"{len(users_assigned)} user(s) assigned", "success")
    run_data["users_assigned"] = users_assigned

    # Step 8: Assign groups
    groups_assigned = []
    if cfg.get("groups"):
        step(f"Assigning {len(cfg['groups'])} group(s)...", "info")
        groups_assigned = assign_groups(client, app_id, cfg["groups"])
        step(f"{len(groups_assigned)} group(s) assigned", "success")
    run_data["groups_assigned"] = groups_assigned

    run_data["duration_s"] = round(time.time() - start, 1)

    # Summary table
    print_oidc_summary(
        app_id                 = app_id,
        client_id              = client_id,
        client_secret          = client_secret,
        server_id              = server_id,
        app_label              = cfg["app_label"],
        app_type               = cfg.get("oidc_app_type", "web"),
        token_endpoint         = endpoints["token_endpoint"],
        authorization_endpoint = endpoints["authorization_endpoint"],
        users                  = users_assigned,
        groups                 = groups_assigned,
        output_dir             = args.output_dir,
        duration_s             = run_data["duration_s"],
    )

    return run_data


# =============================================================================
# CLI
# =============================================================================

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="okta-onboard",
        description="Okta SAML / OIDC Application Onboarding Automation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # SAML — SP metadata auto-detected from file
  python -m okta_onboarding --type saml --config configs/config_saml.json \\
         --sp-metadata metadata/SPMetadata_Prod.xml

  # SAML — SP metadata from live URL
  python -m okta_onboarding --type saml --config configs/config_saml.json \\
         --sp-metadata https://myapp.com/saml/metadata

  # SAML — manual ACS URL / Entity ID in config
  python -m okta_onboarding --type saml --config configs/config_saml.json

  # OIDC — full onboarding (app + auth server + scopes + claims + policy)
  python -m okta_onboarding --type oidc --config configs/config_oidc.json

  # Dry run — preview all steps without making API calls
  python -m okta_onboarding --type saml --config configs/config_saml.json --dry-run

  # Verbose logging
  python -m okta_onboarding --type oidc --config configs/config_oidc.json --verbose

  # Batch — onboard many apps from a manifest (mixed saml/oidc)
  python -m okta_onboarding --batch configs/manifest.json
  python -m okta_onboarding --batch configs/manifest.json --dry-run
        """,
    )

    parser.add_argument(
        "--type", choices=["saml", "oidc"],
        help="Application type to onboard (single-app mode; omit when using --batch)",
    )
    parser.add_argument(
        "--config",
        help="Path to JSON config file (single-app mode; omit when using --batch)",
    )
    parser.add_argument(
        "--batch", metavar="MANIFEST",
        help="Path to a JSON manifest to onboard multiple apps in one run "
             "(array of {type, config, sp_metadata?, output_dir?, no_report?})",
    )
    parser.add_argument(
        "--sp-metadata", metavar="FILE_OR_URL", default=None,
        help="(SAML only) SP metadata XML — local file path or https:// URL",
    )
    parser.add_argument(
        "--edit", action="store_true",
        help="Interactively review and edit config fields before onboarding starts",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Preview all steps without making any Okta API calls",
    )
    parser.add_argument(
        "--output-dir", default="./okta_output",
        help="Directory for output files (metadata XML, PEM cert, HTML report)",
    )
    parser.add_argument(
        "--log-file", default=None,
        help="Optional path to write logs to a file (e.g. logs/run.log)",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Enable DEBUG level logging",
    )
    parser.add_argument(
        "--no-report", action="store_true",
        help="Skip generating the HTML summary report",
    )

    return parser


def _force_utf8_output() -> None:
    """
    Ensure stdout/stderr use UTF-8 so Rich's Unicode glyphs (→, ✓, box-drawing)
    don't crash on legacy Windows consoles, which default to cp1252.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8", errors="replace")


def _load_config(path: str) -> dict:
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with open(config_path, encoding="utf-8") as f:
        return json.load(f)


def _make_client(cfg: dict, dry_run: bool) -> OktaClient:
    domain    = os.getenv("OKTA_DOMAIN")    or cfg.get("okta_domain")
    api_token = os.getenv("OKTA_API_TOKEN") or cfg.get("okta_api_token")
    if not domain or not api_token:
        raise RuntimeError(
            "OKTA_DOMAIN and OKTA_API_TOKEN must be set.\n"
            "Set them as environment variables or add to your config JSON."
        )
    return OktaClient(domain, api_token, dry_run=dry_run)


def _onboard_one(app_type: str, cfg: dict, flow_args: argparse.Namespace,
                 dry_run: bool, no_report: bool) -> dict:
    """Onboard a single app. Returns run_data; raises on failure."""
    client = _make_client(cfg, dry_run)

    if app_type == "saml":
        run_data = run_saml(client, cfg, flow_args)
    else:
        run_data = run_oidc(client, cfg, flow_args)

    if not no_report:
        section("Generating Reports")
        generate_html_report(run_data, flow_args.output_dir)
        save_run_log(run_data, flow_args.output_dir)

    return run_data


def run_batch(args: argparse.Namespace) -> None:
    """Onboard every app listed in a JSON manifest. Continues past failures."""
    log = logging.getLogger(__name__)

    try:
        entries = _load_config(args.batch)
    except Exception as e:
        print_failure(str(e))
        sys.exit(1)

    if not isinstance(entries, list) or not entries:
        print_failure("Manifest must be a non-empty JSON array of app entries")
        sys.exit(1)

    if args.dry_run:
        dry_run_banner()

    results = []
    total   = len(entries)
    for i, entry in enumerate(entries, 1):
        app_type = (entry.get("type") or "").lower()
        config   = entry.get("config")
        section(f"[{i}/{total}] {app_type.upper() or '?'} — {config or '(no config)'}")

        label = config or "(unknown)"
        try:
            if app_type not in ("saml", "oidc"):
                raise ValueError(f"'type' must be 'saml' or 'oidc' (got {app_type!r})")
            if not config:
                raise ValueError("'config' is required")

            cfg   = _load_config(config)
            label = cfg.get("app_label", config)

            # Per-entry flow args: run_saml/run_oidc only read sp_metadata + output_dir.
            flow_args = argparse.Namespace(
                sp_metadata = entry.get("sp_metadata"),
                output_dir  = entry.get("output_dir", args.output_dir),
            )
            no_report = entry.get("no_report", args.no_report)

            run_data = _onboard_one(app_type, cfg, flow_args, args.dry_run, no_report)
            results.append({
                "type": app_type, "label": label,
                "status": "OK", "detail": run_data.get("app_id", "—"),
            })
        except KeyboardInterrupt:
            print_failure("Interrupted by user")
            sys.exit(1)
        except Exception as e:
            log.exception(f"Batch entry {i} failed")
            print_failure(str(e))
            results.append({
                "type": app_type, "label": label,
                "status": "FAILED", "detail": str(e).splitlines()[0][:80],
            })

    print_batch_summary(results)
    section("Done")

    # Non-zero exit if any app failed, so callers/CI can detect it.
    if any(r["status"] == "FAILED" for r in results):
        sys.exit(1)


def main() -> None:
    _force_utf8_output()

    parser = build_parser()
    args   = parser.parse_args()

    setup_logging(verbose=args.verbose, log_file=args.log_file)
    log = logging.getLogger(__name__)

    # Batch mode takes precedence over single-app args.
    if args.batch:
        run_batch(args)
        return

    if not args.type or not args.config:
        print_failure(
            "Provide --type and --config for a single app, "
            "or --batch <manifest.json> for multiple."
        )
        sys.exit(1)

    try:
        cfg = _load_config(args.config)
    except Exception as e:
        print_failure(str(e))
        sys.exit(1)

    if args.edit:
        cfg = interactive_edit_config(cfg, app_type=args.type)

    if args.dry_run:
        dry_run_banner()

    try:
        _onboard_one(args.type, cfg, args, args.dry_run, args.no_report)
    except KeyboardInterrupt:
        print_failure("Interrupted by user")
        sys.exit(1)
    except Exception as e:
        log.exception("Unexpected error during onboarding")
        print_failure(str(e))
        sys.exit(1)

    section("Done")


if __name__ == "__main__":
    main()
