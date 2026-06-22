"""
Okta Onboarding — Streamlit Web UI
===================================
Run from the okta_onboarding package directory:

    streamlit run app.py

Supports SAML and OIDC app onboarding with file uploads, live progress,
downloadable artifacts (IdP metadata, cert, HTML report, run log), and
an optional dry-run mode that makes zero Okta API calls.
"""

import json
import logging
import os
import tempfile
from datetime import datetime
from pathlib import Path

import streamlit as st
from dotenv import load_dotenv

load_dotenv()

# ---------------------------------------------------------------------------
# Page config (must be first Streamlit call)
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="Okta App Onboarding",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Custom log handler — pipes log records into a list for display
# ---------------------------------------------------------------------------
class _ListHandler(logging.Handler):
    def __init__(self, records: list):
        super().__init__()
        self._records = records

    def emit(self, record: logging.LogRecord) -> None:
        self._records.append(self.format(record))


def _attach(records: list) -> _ListHandler:
    h = _ListHandler(records)
    h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    root = logging.getLogger()
    root.addHandler(h)
    root.setLevel(logging.INFO)
    # Silence noisy third-party loggers
    for lib in ("urllib3", "requests"):
        logging.getLogger(lib).setLevel(logging.WARNING)
    return h


def _detach(h: _ListHandler) -> None:
    logging.getLogger().removeHandler(h)


# ---------------------------------------------------------------------------
# Sidebar — credentials & options
# ---------------------------------------------------------------------------
with st.sidebar:
    st.title("Okta Onboarding")
    st.caption("SAML & OIDC application automation")
    st.divider()

    st.subheader("Okta Credentials")
    _raw_domain = st.text_input(
        "Okta Domain",
        value=os.getenv("OKTA_DOMAIN", ""),
        placeholder="yourorg.okta.com",
        help="Host only — e.g. dev-123456.okta.com. The https:// prefix is stripped automatically.",
    )
    # Strip scheme prefix so the user can paste a full URL without breaking calls.
    okta_domain = _raw_domain.strip()
    for _pfx in ("https://", "http://"):
        if okta_domain.lower().startswith(_pfx):
            okta_domain = okta_domain[len(_pfx):]
    okta_domain = okta_domain.rstrip("/")
    api_token = st.text_input(
        "API Token",
        value=os.getenv("OKTA_API_TOKEN", ""),
        type="password",
        placeholder="SSWS 00xxx...",
    )

    st.divider()
    st.subheader("Run Options")
    dry_run = st.toggle(
        "Dry Run",
        value=False,
        help="Preview every step without making any real Okta API calls.",
    )

    creds_ok = bool(okta_domain and api_token)
    if not creds_ok:
        st.warning("Enter your Okta domain and API token to enable onboarding.")

    st.divider()
    st.caption("Credentials are read from .env on startup and can be overridden here.")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _make_client(dry: bool):
    from okta_onboarding.client import OktaClient
    if not creds_ok:
        raise RuntimeError("Okta domain and API token are required.")
    return OktaClient(okta_domain, api_token, dry_run=dry)


def _show_logs(records: list) -> None:
    if records:
        with st.expander("Run Logs", expanded=False):
            st.code("\n".join(records), language=None)


def _result_badge(dry: bool) -> None:
    if dry:
        st.info("Dry-run mode — no changes were made to Okta.")
    else:
        st.success("Onboarding completed successfully.")


# ---------------------------------------------------------------------------
# Tabs
# ---------------------------------------------------------------------------
tab_saml, tab_oidc, tab_batch = st.tabs(
    ["SAML Application", "OIDC Application", "Batch Onboarding"]
)


# ===========================================================================
# SAML TAB
# ===========================================================================
with tab_saml:
    st.header("SAML 2.0 Application Onboarding")
    st.caption(
        "Upload a config JSON and optionally an SP metadata XML. "
        "The tool will create the Okta app, sign-on policy, assign users/groups, "
        "and return the IdP metadata."
    )

    left, right = st.columns(2)

    # --- Config JSON upload -------------------------------------------------
    with left:
        st.subheader("1. Config JSON")
        saml_cfg_file = st.file_uploader(
            "Upload SAML config JSON",
            type="json",
            key="saml_cfg_file",
            help="Same format as configs/config_saml.json",
        )

        saml_cfg: dict | None = None
        if saml_cfg_file:
            try:
                saml_cfg = json.loads(saml_cfg_file.getvalue().decode())

                file_id = saml_cfg_file.file_id
                if st.session_state.get("saml_cfg_file_id") != file_id:
                    st.session_state["saml_cfg_file_id"] = file_id
                    st.session_state["saml_working_cfg"]  = saml_cfg

                st.success(f"Loaded: **{saml_cfg.get('app_label', '(no label)')}**")

                with st.expander("Preview config"):
                    preview_tab, edit_tab = st.tabs(["Preview", "Edit"])

                    with preview_tab:
                        st.json(st.session_state["saml_working_cfg"])

                    with edit_tab:
                        edited_text = st.text_area(
                            "Edit JSON",
                            value=json.dumps(st.session_state["saml_working_cfg"], indent=2),
                            height=400,
                            key=f"saml_edit_area_{file_id}",
                            help="Edit any field value. Click Apply to update the config.",
                        )
                        col_apply, col_reset = st.columns(2)
                        with col_apply:
                            if st.button("Apply changes", key="saml_apply_btn", type="primary"):
                                try:
                                    st.session_state["saml_working_cfg"] = json.loads(edited_text)
                                    st.success("Changes applied.")
                                    st.rerun()
                                except json.JSONDecodeError as exc:
                                    st.error(f"Invalid JSON: {exc}")
                        with col_reset:
                            if st.button("Reset to original", key="saml_reset_btn"):
                                st.session_state["saml_working_cfg"] = saml_cfg
                                st.rerun()

            except Exception as exc:
                st.error(f"Invalid JSON: {exc}")

    # --- SP Metadata upload -------------------------------------------------
    with right:
        st.subheader("2. SP Metadata XML (optional)")
        sp_meta_file = st.file_uploader(
            "Upload SP Metadata XML",
            type=["xml"],
            key="saml_meta_file",
            help="Auto-fills ACS URL, Entity ID, SLO URL, and SP cert from the XML.",
        )

        sp_parsed: dict | None = None
        if sp_meta_file:
            try:
                from okta_onboarding.saml import load_sp_metadata
                with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
                    tmp.write(sp_meta_file.getvalue())
                    tmp_path = tmp.name
                sp_parsed = load_sp_metadata(tmp_path)
                os.unlink(tmp_path)
                st.success("SP metadata parsed successfully.")
                with st.expander("Preview parsed values"):
                    preview = {k: v for k, v in sp_parsed.items() if k != "sp_cert"}
                    if sp_parsed.get("sp_cert"):
                        preview["sp_cert"] = f"(found — {len(sp_parsed['sp_cert'])} chars)"
                    st.json(preview)
            except Exception as exc:
                st.error(f"Metadata parse error: {exc}")

    st.divider()

    # --- Onboard button -----------------------------------------------------
    col_btn, col_dry = st.columns([3, 1])
    with col_btn:
        saml_ready = saml_cfg is not None and creds_ok
        run_saml = st.button(
            "Onboard SAML App",
            disabled=not saml_ready,
            type="primary",
            key="run_saml_btn",
            use_container_width=True,
        )
    with col_dry:
        if dry_run:
            st.info("Dry-run ON")

    if not creds_ok:
        st.caption("Set credentials in the sidebar to enable onboarding.")
    elif saml_cfg is None:
        st.caption("Upload a config JSON to enable onboarding.")

    # --- Run ----------------------------------------------------------------
    if run_saml:
        from okta_onboarding.saml import (
            load_sp_metadata, create_saml_app, fetch_idp_metadata,
            validate_saml_config, create_sign_on_policy, create_sign_on_policy_rules,
        )
        from okta_onboarding.assignments import assign_users, assign_groups
        from okta_onboarding.reporter import generate_html_report, save_run_log

        log_records: list[str] = []
        handler = _attach(log_records)

        # Clear previous result
        st.session_state.pop("saml_result", None)

        try:
            client = _make_client(dry_run)
            cfg = dict(st.session_state.get("saml_working_cfg", saml_cfg))

            with st.status("Running SAML onboarding…", expanded=True) as status:

                st.write("Validating config…")
                validate_saml_config(cfg)
                st.write("Config valid.")

                if sp_meta_file and sp_parsed:
                    st.write("Merging SP metadata into config…")
                    cfg["acs_url"]      = sp_parsed["acs_url"]
                    cfg["sp_entity_id"] = sp_parsed["sp_entity_id"]
                    if sp_parsed["slo_url"] and not cfg.get("slo_url"):
                        cfg["slo_url"]     = sp_parsed["slo_url"]
                        cfg["slo_enabled"] = True
                    if sp_parsed["name_id_format"] and not cfg.get("name_id_format"):
                        cfg["name_id_format"] = sp_parsed["name_id_format"]
                    if sp_parsed["sp_cert"] and not cfg.get("sp_cert"):
                        cfg["sp_cert"] = sp_parsed["sp_cert"]
                elif not cfg.get("acs_url") or not cfg.get("sp_entity_id"):
                    raise ValueError(
                        "No SP metadata uploaded and 'acs_url'/'sp_entity_id' missing from config."
                    )

                st.write(f"Creating SAML app: {cfg['app_label']}…")
                app_id = create_saml_app(client, cfg)
                st.write(f"App ready — ID: `{app_id}`")

                st.write("Creating sign-on policy…")
                policy_id = create_sign_on_policy(client, app_id, cfg)
                create_sign_on_policy_rules(client, policy_id, cfg)
                st.write(f"Sign-on policy ready — ID: `{policy_id}`")

                users_assigned: list = []
                if cfg.get("users"):
                    st.write(f"Assigning {len(cfg['users'])} user(s)…")
                    users_assigned = assign_users(client, app_id, cfg["users"])

                groups_assigned: list = []
                if cfg.get("groups"):
                    st.write(f"Assigning {len(cfg['groups'])} group(s)…")
                    groups_assigned = assign_groups(client, app_id, cfg["groups"])

                st.write("Fetching IdP metadata…")
                idp_xml_bytes = idp_pem_bytes = None
                with tempfile.TemporaryDirectory() as out_dir:
                    meta = fetch_idp_metadata(client, app_id, out_dir)
                    xml_p = Path(out_dir) / "idp_metadata.xml"
                    pem_p = Path(out_dir) / "idp_signing.pem"
                    if xml_p.exists():
                        idp_xml_bytes = xml_p.read_bytes()
                    if pem_p.exists():
                        idp_pem_bytes = pem_p.read_bytes()

                run_data = {
                    "app_type":          "SAML",
                    "app_label":         cfg.get("app_label"),
                    "app_id":            app_id,
                    "okta_domain":       client.domain,
                    "dry_run":           dry_run,
                    "timestamp":         datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "acs_url":           cfg.get("acs_url"),
                    "entity_id":         cfg.get("sp_entity_id"),
                    "sso_url":           meta.get("sso_url"),
                    "metadata_url":      meta.get("metadata_url"),
                    "sign_on_policy_id": policy_id,
                    "users_assigned":    users_assigned,
                    "groups_assigned":   groups_assigned,
                }

                html_bytes = log_bytes = None
                with tempfile.TemporaryDirectory() as rpt_dir:
                    generate_html_report(run_data, rpt_dir)
                    save_run_log(run_data, rpt_dir)
                    rpt_p = Path(rpt_dir) / "report.html"
                    log_p = Path(rpt_dir) / "run_log.json"
                    if rpt_p.exists():
                        html_bytes = rpt_p.read_bytes()
                    if log_p.exists():
                        log_bytes = log_p.read_bytes()

                status.update(label="Onboarding complete!", state="complete")

            st.session_state["saml_result"] = {
                "run_data":      run_data,
                "html_bytes":    html_bytes,
                "log_bytes":     log_bytes,
                "idp_xml_bytes": idp_xml_bytes,
                "idp_pem_bytes": idp_pem_bytes,
                "logs":          list(log_records),
                "dry_run":       dry_run,
            }

        except Exception as exc:
            st.error(f"Onboarding failed: {exc}")
            logging.exception("SAML onboarding error")
        finally:
            _detach(handler)

    # --- Results ------------------------------------------------------------
    if "saml_result" in st.session_state:
        res = st.session_state["saml_result"]
        rd  = res["run_data"]

        st.divider()
        st.subheader("Results")
        _result_badge(res["dry_run"])

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("App ID",           rd.get("app_id", "—"))
        m2.metric("Sign-On Policy",   rd.get("sign_on_policy_id", "—"))
        m3.metric("Users Assigned",   len(rd.get("users_assigned",  [])))
        m4.metric("Groups Assigned",  len(rd.get("groups_assigned", [])))

        with st.expander("Full run details"):
            st.json(rd)

        st.subheader("Downloads")
        d1, d2, d3, d4 = st.columns(4)
        if res.get("html_bytes"):
            d1.download_button(
                "HTML Report", res["html_bytes"],
                file_name="report.html", mime="text/html",
                key="saml_dl_html",
            )
        if res.get("log_bytes"):
            d2.download_button(
                "Run Log (JSON)", res["log_bytes"],
                file_name="run_log.json", mime="application/json",
                key="saml_dl_log",
            )
        if res.get("idp_xml_bytes"):
            d3.download_button(
                "IdP Metadata XML", res["idp_xml_bytes"],
                file_name="idp_metadata.xml", mime="application/xml",
                key="saml_dl_xml",
            )
        if res.get("idp_pem_bytes"):
            d4.download_button(
                "IdP Signing Cert", res["idp_pem_bytes"],
                file_name="idp_signing.pem", mime="text/plain",
                key="saml_dl_pem",
            )

        _show_logs(res["logs"])


# ===========================================================================
# OIDC TAB
# ===========================================================================
with tab_oidc:
    st.header("OIDC Application Onboarding")
    st.caption(
        "Upload a config JSON to create the Okta OIDC app, authorization server, "
        "scopes, claims, and access policy in one step."
    )

    st.subheader("Config JSON")
    oidc_cfg_file = st.file_uploader(
        "Upload OIDC config JSON",
        type="json",
        key="oidc_cfg_file",
        help="Same format as configs/config_oidc.json",
    )

    oidc_cfg: dict | None = None
    if oidc_cfg_file:
        try:
            oidc_cfg = json.loads(oidc_cfg_file.getvalue().decode())

            oidc_file_id = oidc_cfg_file.file_id
            if st.session_state.get("oidc_cfg_file_id") != oidc_file_id:
                st.session_state["oidc_cfg_file_id"] = oidc_file_id
                st.session_state["oidc_working_cfg"]  = oidc_cfg

            st.success(
                f"Loaded: **{oidc_cfg.get('app_label', '(no label)')}** "
                f"(type: {oidc_cfg.get('oidc_app_type', '?')})"
            )

            with st.expander("Preview config"):
                preview_tab, edit_tab = st.tabs(["Preview", "Edit"])

                with preview_tab:
                    st.json(st.session_state["oidc_working_cfg"])

                with edit_tab:
                    edited_text = st.text_area(
                        "Edit JSON",
                        value=json.dumps(st.session_state["oidc_working_cfg"], indent=2),
                        height=400,
                        key=f"oidc_edit_area_{oidc_file_id}",
                        help="Edit any field value. Click Apply to update the config.",
                    )
                    col_apply, col_reset = st.columns(2)
                    with col_apply:
                        if st.button("Apply changes", key="oidc_apply_btn", type="primary"):
                            try:
                                st.session_state["oidc_working_cfg"] = json.loads(edited_text)
                                st.success("Changes applied.")
                                st.rerun()
                            except json.JSONDecodeError as exc:
                                st.error(f"Invalid JSON: {exc}")
                    with col_reset:
                        if st.button("Reset to original", key="oidc_reset_btn"):
                            st.session_state["oidc_working_cfg"] = oidc_cfg
                            st.rerun()

        except Exception as exc:
            st.error(f"Invalid JSON: {exc}")

    st.divider()

    col_btn2, col_dry2 = st.columns([3, 1])
    with col_btn2:
        oidc_ready = oidc_cfg is not None and creds_ok
        run_oidc = st.button(
            "Onboard OIDC App",
            disabled=not oidc_ready,
            type="primary",
            key="run_oidc_btn",
            use_container_width=True,
        )
    with col_dry2:
        if dry_run:
            st.info("Dry-run ON")

    if not creds_ok:
        st.caption("Set credentials in the sidebar to enable onboarding.")
    elif oidc_cfg is None:
        st.caption("Upload a config JSON to enable onboarding.")

    # --- Run ----------------------------------------------------------------
    if run_oidc:
        from okta_onboarding.oidc import (
            create_oidc_app, get_or_create_auth_server,
            create_scopes, create_claims,
            create_access_policy, create_policy_rules,
            validate_oidc_config, build_auth_server_endpoints,
        )
        from okta_onboarding.assignments import assign_users, assign_groups
        from okta_onboarding.reporter import generate_html_report, save_run_log

        log_records2: list[str] = []
        handler2 = _attach(log_records2)

        st.session_state.pop("oidc_result", None)

        try:
            client = _make_client(dry_run)
            cfg = dict(st.session_state.get("oidc_working_cfg", oidc_cfg))

            with st.status("Running OIDC onboarding…", expanded=True) as status2:

                st.write("Validating config…")
                validate_oidc_config(cfg)
                st.write("Config valid.")

                app_type_key = cfg.get("oidc_app_type", "web").lower()
                st.write(f"Creating OIDC app: {cfg['app_label']} ({app_type_key})…")
                app_id, client_id, client_secret = create_oidc_app(client, cfg)
                st.write(f"App ready — App ID: `{app_id}` | Client ID: `{client_id}`")

                st.write("Setting up authorization server…")
                server_id = get_or_create_auth_server(client, cfg)
                endpoints2 = build_auth_server_endpoints(client.domain, server_id)
                st.write(f"Auth server ready — ID: `{server_id}`")

                scopes = cfg.get("scopes", [])
                if scopes:
                    st.write(f"Creating {len(scopes)} scope(s)…")
                    create_scopes(client, server_id, scopes)

                claims = cfg.get("claims", [])
                if claims:
                    st.write(f"Creating {len(claims)} claim(s)…")
                    create_claims(client, server_id, claims)

                st.write("Creating access policy…")
                policy_id = create_access_policy(client, server_id, app_id, cfg)
                st.write(f"Access policy ready — ID: `{policy_id}`")

                rules = cfg.get("policy_rules", [])
                st.write(f"Creating {'default' if not rules else len(rules)} policy rule(s)…")
                create_policy_rules(client, server_id, policy_id, rules)

                users_assigned2: list = []
                if cfg.get("users"):
                    st.write(f"Assigning {len(cfg['users'])} user(s)…")
                    users_assigned2 = assign_users(client, app_id, cfg["users"])

                groups_assigned2: list = []
                if cfg.get("groups"):
                    st.write(f"Assigning {len(cfg['groups'])} group(s)…")
                    groups_assigned2 = assign_groups(client, app_id, cfg["groups"])

                run_data2 = {
                    "app_type":                "OIDC",
                    "app_label":               cfg.get("app_label"),
                    "app_id":                  app_id,
                    "app_type_key":            app_type_key,
                    "client_id":               client_id,
                    "client_secret":           client_secret,
                    "auth_server_id":          server_id,
                    "issuer":                  endpoints2["issuer"],
                    "authorization_endpoint":  endpoints2["authorization_endpoint"],
                    "token_endpoint":          endpoints2["token_endpoint"],
                    "userinfo_endpoint":       endpoints2["userinfo_endpoint"],
                    "jwks_uri":                endpoints2["jwks_uri"],
                    "okta_domain":             client.domain,
                    "dry_run":                 dry_run,
                    "timestamp":               datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "users_assigned":          users_assigned2,
                    "groups_assigned":         groups_assigned2,
                }

                html_bytes2 = log_bytes2 = None
                with tempfile.TemporaryDirectory() as rpt_dir2:
                    generate_html_report(run_data2, rpt_dir2)
                    save_run_log(run_data2, rpt_dir2)
                    rpt_p2 = Path(rpt_dir2) / "report.html"
                    log_p2 = Path(rpt_dir2) / "run_log.json"
                    if rpt_p2.exists():
                        html_bytes2 = rpt_p2.read_bytes()
                    if log_p2.exists():
                        log_bytes2 = log_p2.read_bytes()

                status2.update(label="Onboarding complete!", state="complete")

            st.session_state["oidc_result"] = {
                "run_data":   run_data2,
                "html_bytes": html_bytes2,
                "log_bytes":  log_bytes2,
                "logs":       list(log_records2),
                "dry_run":    dry_run,
            }

        except Exception as exc:
            st.error(f"Onboarding failed: {exc}")
            logging.exception("OIDC onboarding error")
        finally:
            _detach(handler2)

    # --- Results ------------------------------------------------------------
    if "oidc_result" in st.session_state:
        res2 = st.session_state["oidc_result"]
        rd2  = res2["run_data"]
        is_spa2 = rd2.get("app_type_key", "web") == "spa"

        st.divider()
        st.subheader("Results")
        _result_badge(res2["dry_run"])

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("App ID",          rd2.get("app_id",         "—"))
        m2.metric("Client ID",       rd2.get("client_id",      "—"))
        m3.metric("Auth Server",     rd2.get("auth_server_id", "—"))
        m4.metric("Users Assigned",  len(rd2.get("users_assigned", [])))

        # Credentials & endpoints table
        st.subheader("Credentials & Endpoints")
        if not is_spa2:
            secret_val = rd2.get("client_secret")
            if secret_val:
                st.text_input(
                    "Client Secret (copy now — not shown again after page reload)",
                    value=secret_val,
                    type="password",
                    key="oidc_secret_display",
                    help="Store this securely. Okta only returns it at creation time.",
                )
            else:
                st.info("Client secret not returned (app already existed). Rotate via Okta Admin if needed.")

        ep_rows = [
            ("Issuer",                  rd2.get("issuer")),
            ("Authorization Endpoint",  rd2.get("authorization_endpoint")),
            ("Token Endpoint",          rd2.get("token_endpoint")),
        ]
        if not is_spa2:
            ep_rows.append(("UserInfo Endpoint", rd2.get("userinfo_endpoint")))
        ep_rows.append(("JWKS URI", rd2.get("jwks_uri")))

        for label2, val2 in ep_rows:
            c_l, c_r = st.columns([1, 3])
            c_l.markdown(f"**{label2}**")
            c_r.code(val2 or "—", language=None)

        with st.expander("Full run details (JSON)"):
            st.json(rd2)

        # Build credentials JSON for download (excludes sensitive secret
        # from the in-memory rd2 dict so the file is self-contained).
        import json as _json
        cred_payload = {
            "app_label":               rd2.get("app_label"),
            "app_id":                  rd2.get("app_id"),
            "app_type":                rd2.get("app_type_key"),
            "client_id":               rd2.get("client_id"),
            "issuer":                  rd2.get("issuer"),
            "authorization_endpoint":  rd2.get("authorization_endpoint"),
            "token_endpoint":          rd2.get("token_endpoint"),
            "userinfo_endpoint":       rd2.get("userinfo_endpoint"),
            "jwks_uri":                rd2.get("jwks_uri"),
            "auth_server_id":          rd2.get("auth_server_id"),
            "okta_domain":             rd2.get("okta_domain"),
            "timestamp":               rd2.get("timestamp"),
        }
        if not is_spa2 and rd2.get("client_secret"):
            cred_payload["client_secret"] = rd2["client_secret"]
        cred_bytes = _json.dumps(cred_payload, indent=2).encode()

        st.subheader("Downloads")
        d1, d2, d3 = st.columns(3)
        if res2.get("html_bytes"):
            d1.download_button(
                "HTML Report", res2["html_bytes"],
                file_name="report.html", mime="text/html",
                key="oidc_dl_html",
            )
        if res2.get("log_bytes"):
            d2.download_button(
                "Run Log (JSON)", res2["log_bytes"],
                file_name="run_log.json", mime="application/json",
                key="oidc_dl_log",
            )
        d3.download_button(
            "Credentials (JSON)", cred_bytes,
            file_name="oidc_credentials.json", mime="application/json",
            key="oidc_dl_cred",
        )

        _show_logs(res2["logs"])


# ===========================================================================
# BATCH TAB
# ===========================================================================
with tab_batch:
    st.header("Batch Onboarding")
    st.caption(
        "Upload a manifest JSON (array of app entries) to onboard multiple "
        "SAML and OIDC applications in one run. Each entry may optionally "
        "include an SP metadata XML for SAML apps."
    )

    st.subheader("Manifest Format")
    st.code(
        json.dumps(
            [
                {
                    "type": "saml",
                    "config": "configs/saml_app1.json",
                    "sp_metadata": "metadata/saml_app1.xml",
                    "output_dir": "okta_output/saml_app1",
                },
                {
                    "type": "oidc",
                    "config": "configs/oidc_app1.json",
                    "output_dir": "okta_output/oidc_app1",
                },
            ],
            indent=2,
        ),
        language="json",
    )

    st.subheader("Upload Files")
    manifest_file = st.file_uploader(
        "Manifest JSON",
        type="json",
        key="batch_manifest",
        help="Array of app entries (see format above)",
    )
    config_files = st.file_uploader(
        "Config JSON files (one per app)",
        type="json",
        accept_multiple_files=True,
        key="batch_configs",
        help="Upload all per-app config JSON files referenced in the manifest.",
    )
    metadata_files = st.file_uploader(
        "SP Metadata XML files (SAML apps only)",
        type="xml",
        accept_multiple_files=True,
        key="batch_metadata",
        help="Upload SP metadata XML files referenced in the manifest.",
    )

    manifest: list | None = None
    if manifest_file:
        try:
            manifest = json.loads(manifest_file.getvalue().decode())
            if not isinstance(manifest, list) or not manifest:
                st.error("Manifest must be a non-empty JSON array.")
                manifest = None
            else:
                st.success(f"Manifest loaded — {len(manifest)} app(s)")
                with st.expander("Preview manifest"):
                    st.json(manifest)
        except Exception as exc:
            st.error(f"Invalid JSON: {exc}")

    st.divider()
    batch_ready = manifest is not None and creds_ok
    run_batch_btn = st.button(
        "Run Batch Onboarding",
        disabled=not batch_ready,
        type="primary",
        key="run_batch_btn",
        use_container_width=True,
    )

    if not creds_ok:
        st.caption("Set credentials in the sidebar to enable onboarding.")
    elif manifest is None:
        st.caption("Upload a manifest JSON to enable batch onboarding.")

    # --- Run ----------------------------------------------------------------
    if run_batch_btn:
        from okta_onboarding.saml import (
            load_sp_metadata, create_saml_app, fetch_idp_metadata,
            validate_saml_config, create_sign_on_policy, create_sign_on_policy_rules,
        )
        from okta_onboarding.oidc import (
            create_oidc_app, get_or_create_auth_server,
            create_scopes, create_claims,
            create_access_policy, create_policy_rules,
            validate_oidc_config, build_auth_server_endpoints,
        )
        from okta_onboarding.assignments import assign_users, assign_groups
        from okta_onboarding.reporter import generate_html_report, save_run_log

        # Build filename → bytes maps for uploaded support files
        cfg_map  = {f.name: f.getvalue() for f in (config_files   or [])}
        meta_map = {f.name: f.getvalue() for f in (metadata_files or [])}

        batch_results = []
        all_logs: list[str] = []

        progress = st.progress(0, text="Starting…")
        total    = len(manifest)

        for idx, entry in enumerate(manifest):
            app_type   = (entry.get("type") or "").lower()
            cfg_path   = entry.get("config", "")
            meta_path  = entry.get("sp_metadata", "")
            cfg_name   = Path(cfg_path).name
            meta_name  = Path(meta_path).name if meta_path else ""
            label      = cfg_name

            progress.progress((idx) / total, text=f"[{idx+1}/{total}] {app_type.upper()} — {cfg_name}")

            log_records_b: list[str] = []
            handler_b = _attach(log_records_b)

            try:
                if app_type not in ("saml", "oidc"):
                    raise ValueError(f"type must be 'saml' or 'oidc' (got {app_type!r})")
                if cfg_name not in cfg_map:
                    raise FileNotFoundError(
                        f"Config '{cfg_name}' not found in uploaded files. "
                        f"Uploaded: {list(cfg_map.keys()) or 'none'}"
                    )

                cfg = json.loads(cfg_map[cfg_name].decode())
                label = cfg.get("app_label", cfg_name)
                client = _make_client(dry_run)

                if app_type == "saml":
                    validate_saml_config(cfg)

                    if meta_name and meta_name in meta_map:
                        with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
                            tmp.write(meta_map[meta_name])
                            tmp_path = tmp.name
                        sp = load_sp_metadata(tmp_path)
                        os.unlink(tmp_path)
                        cfg["acs_url"]      = sp["acs_url"]
                        cfg["sp_entity_id"] = sp["sp_entity_id"]
                        if sp["slo_url"] and not cfg.get("slo_url"):
                            cfg["slo_url"]     = sp["slo_url"]
                            cfg["slo_enabled"] = True
                        if sp["name_id_format"] and not cfg.get("name_id_format"):
                            cfg["name_id_format"] = sp["name_id_format"]
                        if sp["sp_cert"] and not cfg.get("sp_cert"):
                            cfg["sp_cert"] = sp["sp_cert"]

                    app_id = create_saml_app(client, cfg)
                    policy_id = create_sign_on_policy(client, app_id, cfg)
                    create_sign_on_policy_rules(client, policy_id, cfg)
                    if cfg.get("users"):
                        assign_users(client, app_id, cfg["users"])
                    if cfg.get("groups"):
                        assign_groups(client, app_id, cfg["groups"])
                    with tempfile.TemporaryDirectory() as out_dir:
                        fetch_idp_metadata(client, app_id, out_dir)

                    batch_results.append({
                        "type": "SAML", "label": label,
                        "status": "OK", "app_id": app_id,
                    })

                else:  # oidc
                    validate_oidc_config(cfg)
                    app_id, client_id, client_secret = create_oidc_app(client, cfg)
                    server_id = get_or_create_auth_server(client, cfg)
                    if cfg.get("scopes"):
                        create_scopes(client, server_id, cfg["scopes"])
                    if cfg.get("claims"):
                        create_claims(client, server_id, cfg["claims"])
                    pol_id = create_access_policy(client, server_id, app_id, cfg)
                    create_policy_rules(client, server_id, pol_id, cfg.get("policy_rules", []))
                    if cfg.get("users"):
                        assign_users(client, app_id, cfg["users"])
                    if cfg.get("groups"):
                        assign_groups(client, app_id, cfg["groups"])

                    endpoints_b = build_auth_server_endpoints(client.domain, server_id)
                    batch_results.append({
                        "type":                   "OIDC",
                        "label":                  label,
                        "status":                 "OK",
                        "app_id":                 app_id,
                        "app_type_key":           cfg.get("oidc_app_type", "web").lower(),
                        "client_id":              client_id,
                        "client_secret":          client_secret,
                        "auth_server_id":         server_id,
                        "issuer":                 endpoints_b["issuer"],
                        "authorization_endpoint": endpoints_b["authorization_endpoint"],
                        "token_endpoint":         endpoints_b["token_endpoint"],
                        "userinfo_endpoint":      endpoints_b["userinfo_endpoint"],
                        "jwks_uri":               endpoints_b["jwks_uri"],
                        "okta_domain":            client.domain,
                    })

            except Exception as exc:
                batch_results.append({
                    "type": app_type.upper() or "?", "label": label,
                    "status": "FAILED", "app_id": str(exc)[:100],
                })

            finally:
                all_logs.extend(log_records_b)
                _detach(handler_b)

        progress.progress(1.0, text="Batch complete.")

        # ── Summary table ────────────────────────────────────────────────
        st.divider()
        st.subheader("Batch Results")

        ok     = sum(1 for r in batch_results if r["status"] == "OK")
        failed = len(batch_results) - ok

        if failed == 0:
            st.success(f"All {ok} app(s) onboarded successfully.")
        else:
            st.warning(f"{ok} succeeded, {failed} failed.")

        table_data = [
            {
                "#":             i + 1,
                "Type":          r["type"],
                "App":           r["label"],
                "Status":        r["status"],
                "App ID / Error": r.get("app_id", ""),
                "Client ID":     r.get("client_id", ""),
            }
            for i, r in enumerate(batch_results)
        ]
        st.dataframe(table_data, use_container_width=True)

        # ── OIDC credentials detail (one expander per successful app) ─────
        oidc_ok = [r for r in batch_results if r["type"] == "OIDC" and r["status"] == "OK"]
        if oidc_ok:
            st.subheader("OIDC Credentials & Endpoints")
            import json as _json_b

            all_creds = []
            for r in oidc_ok:
                is_spa_b = r.get("app_type_key", "web") == "spa"
                with st.expander(f"{r['label']}  —  App ID: {r['app_id']}"):
                    # Credentials
                    st.markdown("**Credentials**")
                    c1, c2 = st.columns(2)
                    c1.text_input("Client ID", value=r["client_id"],
                                  key=f"b_cid_{r['app_id']}", disabled=True)
                    if not is_spa_b:
                        secret_val_b = r.get("client_secret")
                        if secret_val_b:
                            c2.text_input(
                                "Client Secret (copy now)",
                                value=secret_val_b, type="password",
                                key=f"b_sec_{r['app_id']}",
                                help="Okta only returns this at creation time.",
                            )
                        else:
                            c2.info("Secret not available (pre-existing app). Rotate via Okta Console.")

                    # Endpoints
                    st.markdown("**Endpoints**")
                    ep_labels = [
                        ("Auth Server ID",         r.get("auth_server_id")),
                        ("Issuer",                 r.get("issuer")),
                        ("Authorization Endpoint", r.get("authorization_endpoint")),
                        ("Token Endpoint",         r.get("token_endpoint")),
                        ("UserInfo Endpoint",      r.get("userinfo_endpoint")),
                        ("JWKS URI",               r.get("jwks_uri")),
                    ]
                    for lbl, val in ep_labels:
                        ec1, ec2 = st.columns([1, 3])
                        ec1.markdown(f"**{lbl}**")
                        ec2.code(val or "—", language=None)

                # Collect for combined download
                cred_entry = {
                    "app_label":               r["label"],
                    "app_id":                  r["app_id"],
                    "app_type":                r.get("app_type_key"),
                    "client_id":               r["client_id"],
                    "auth_server_id":          r.get("auth_server_id"),
                    "issuer":                  r.get("issuer"),
                    "authorization_endpoint":  r.get("authorization_endpoint"),
                    "token_endpoint":          r.get("token_endpoint"),
                    "userinfo_endpoint":       r.get("userinfo_endpoint"),
                    "jwks_uri":                r.get("jwks_uri"),
                    "okta_domain":             r.get("okta_domain"),
                }
                if not is_spa_b and r.get("client_secret"):
                    cred_entry["client_secret"] = r["client_secret"]
                all_creds.append(cred_entry)

            st.download_button(
                "Download All OIDC Credentials (JSON)",
                data=_json_b.dumps(all_creds, indent=2).encode(),
                file_name="batch_oidc_credentials.json",
                mime="application/json",
                key="batch_dl_oidc_creds",
            )

        _show_logs(all_logs)
