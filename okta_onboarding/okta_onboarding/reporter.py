"""
okta_onboarding/reporter.py
===========================
CLI output formatting (Rich) and HTML summary report generation.

Rich gives us:
  - Colored progress steps with spinners
  - Summary table after completion
  - Boxed success / failure banners

HTML report gives the team a shareable artifact with all app details.
"""

import html
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

# Try importing Rich — gracefully degrade to plain logging if not installed
try:
    from rich.console import Console
    from rich.table   import Table
    from rich.panel   import Panel
    from rich.text    import Text
    from rich         import box as rich_box
    from rich.spinner import Spinner
    from rich.live    import Live
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False
    log.debug("Rich not installed — falling back to plain logging output")

console = Console() if RICH_AVAILABLE else None


# =============================================================================
# Step printer — used throughout onboarding flow
# =============================================================================

def step(msg: str, status: str = "info") -> None:
    """
    Print a single step line.
    status: 'info' | 'success' | 'warning' | 'error'
    """
    if RICH_AVAILABLE:
        icons   = {"info": "[dim]→[/]", "success": "[green]✓[/]", "warning": "[yellow]![/]", "error": "[red]✗[/]"}
        colours = {"info": "white", "success": "green", "warning": "yellow", "error": "red"}
        icon    = icons.get(status, "→")
        colour  = colours.get(status, "white")
        console.print(f"  {icon}  [{colour}]{msg}[/]")
    else:
        prefix = {"info": "INFO", "success": "OK  ", "warning": "WARN", "error": "ERR "}.get(status, "INFO")
        print(f"  [{prefix}] {msg}")


def section(title: str) -> None:
    """Print a section header."""
    if RICH_AVAILABLE:
        console.rule(f"[bold]{title}[/]", style="dim")
    else:
        print(f"\n{'=' * 60}")
        print(f"  {title}")
        print(f"{'=' * 60}")


def dry_run_banner() -> None:
    if RICH_AVAILABLE:
        console.print(Panel(
            "[bold yellow]DRY RUN MODE[/]\nNo changes will be made to Okta.",
            border_style="yellow",
            padding=(0, 2),
        ))
    else:
        print("\n[DRY RUN] No changes will be made to Okta.\n")


# =============================================================================
# Summary table — printed to terminal after successful onboarding
# =============================================================================

def print_saml_summary(
    app_id:            str,
    app_label:         str,
    acs_url:           str,
    entity_id:         str,
    sso_url:           Optional[str],
    metadata_url:      Optional[str],
    users:             list,
    groups:            list,
    output_dir:        str,
    duration_s:        float,
    sign_on_policy_id: Optional[str] = None,
) -> None:
    if RICH_AVAILABLE:
        table = Table(
            title="SAML Onboarding Complete",
            box=rich_box.ROUNDED,
            border_style="green",
            show_header=False,
            padding=(0, 1),
        )
        table.add_column("Field", style="dim", width=22)
        table.add_column("Value", style="bold")

        table.add_row("App label",      app_label)
        table.add_row("App ID",         app_id)
        table.add_row("ACS URL",        acs_url)
        table.add_row("Entity ID",      entity_id)
        table.add_row("SSO URL",        sso_url or "—")
        table.add_row("Metadata URL",   metadata_url or "—")
        table.add_row("Sign-On Policy", sign_on_policy_id or "—")
        table.add_row("Users",          str(len(users)) if users else "0")
        table.add_row("Groups",         str(len(groups)) if groups else "0")
        table.add_row("Output dir",     output_dir)
        table.add_row("Duration",       f"{duration_s:.1f}s")

        console.print()
        console.print(table)
        console.print()
    else:
        print("\n✅ SAML Onboarding Complete")
        print(f"   App label       : {app_label}")
        print(f"   App ID          : {app_id}")
        print(f"   ACS URL         : {acs_url}")
        print(f"   Entity ID       : {entity_id}")
        print(f"   SSO URL         : {sso_url or '—'}")
        print(f"   Metadata URL    : {metadata_url or '—'}")
        print(f"   Sign-On Policy  : {sign_on_policy_id or '—'}")
        print(f"   Output dir      : {output_dir}")
        print(f"   Duration        : {duration_s:.1f}s\n")


def print_oidc_summary(
    app_id:                 str,
    client_id:              str,
    server_id:              str,
    app_label:              str,
    app_type:               str,
    token_endpoint:         Optional[str],
    authorization_endpoint: Optional[str],
    users:                  list,
    groups:                 list,
    output_dir:             str,
    duration_s:             float,
    client_secret:          Optional[str] = None,
) -> None:
    is_spa = app_type.lower() == "spa"

    if RICH_AVAILABLE:
        table = Table(
            title="OIDC Onboarding Complete",
            box=rich_box.ROUNDED,
            border_style="green",
            show_header=False,
            padding=(0, 1),
        )
        table.add_column("Field", style="dim", width=26)
        table.add_column("Value", style="bold")

        table.add_row("App label",              app_label)
        table.add_row("App type",               app_type)
        table.add_row("App ID",                 app_id)
        table.add_row("Client ID",              client_id)
        if not is_spa:
            table.add_row("Client Secret",      client_secret or "(not returned — app pre-existed)")
        table.add_row("Auth server",            server_id)
        table.add_row("Authorization endpoint", authorization_endpoint or "—")
        table.add_row("Token endpoint",         token_endpoint or "—")
        table.add_row("Users",                  str(len(users)) if users else "0")
        table.add_row("Groups",                 str(len(groups)) if groups else "0")
        table.add_row("Output dir",             output_dir)
        table.add_row("Duration",               f"{duration_s:.1f}s")

        console.print()
        console.print(table)
        console.print()
    else:
        print("\n✅ OIDC Onboarding Complete")
        print(f"   App label              : {app_label}")
        print(f"   App type               : {app_type}")
        print(f"   App ID                 : {app_id}")
        print(f"   Client ID              : {client_id}")
        if not is_spa:
            print(f"   Client Secret          : {client_secret or '(not returned — app pre-existed)'}")
        print(f"   Auth server            : {server_id}")
        print(f"   Authorization endpoint : {authorization_endpoint or '—'}")
        print(f"   Token endpoint         : {token_endpoint or '—'}")
        print(f"   Output dir             : {output_dir}")
        print(f"   Duration               : {duration_s:.1f}s\n")


def print_failure(error: str) -> None:
    if RICH_AVAILABLE:
        console.print(Panel(
            f"[bold red]Onboarding failed[/]\n\n{error}",
            border_style="red",
            padding=(0, 2),
        ))
    else:
        print(f"\n❌ Onboarding failed: {error}\n")


def print_batch_summary(results: list) -> None:
    """Print a summary table for a batch run.

    results: list of dicts with keys: type, label, status ('OK'|'FAILED'), detail.
    """
    ok     = sum(1 for r in results if r["status"] == "OK")
    failed = len(results) - ok

    if RICH_AVAILABLE:
        table = Table(
            title=f"Batch Summary — {ok} ok, {failed} failed",
            box=rich_box.ROUNDED,
            border_style="green" if failed == 0 else "yellow",
            padding=(0, 1),
        )
        table.add_column("#", style="dim", width=3)
        table.add_column("Type", width=6)
        table.add_column("App", style="bold")
        table.add_column("Status", width=8)
        table.add_column("App ID / Error")

        for i, r in enumerate(results, 1):
            status = "[green]OK[/]" if r["status"] == "OK" else "[red]FAILED[/]"
            table.add_row(str(i), r["type"].upper(), r["label"], status, str(r["detail"]))

        console.print()
        console.print(table)
        console.print()
    else:
        print(f"\nBatch Summary — {ok} ok, {failed} failed")
        for i, r in enumerate(results, 1):
            print(f"  {i}. [{r['status']:6}] {r['type'].upper():4} {r['label']} — {r['detail']}")
        print()


# =============================================================================
# HTML summary report
# =============================================================================

def generate_html_report(data: dict, output_dir: str) -> Path:
    """
    Generate a branded HTML summary report and save to output_dir/report.html.
    data keys (all optional except app_type and app_label):
      app_type, app_label, app_id, client_id, auth_server_id,
      acs_url, entity_id, sso_url, metadata_url,
      users_assigned, groups_assigned,
      okta_domain, run_by, duration_s, dry_run, timestamp
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    report_path = out / "report.html"

    app_type    = data.get("app_type", "SAML").upper()
    app_label   = data.get("app_label", "—")
    app_id      = data.get("app_id", "—")
    timestamp   = data.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    dry_run     = data.get("dry_run", False)
    duration_s  = data.get("duration_s", 0)
    okta_domain = data.get("okta_domain", "—")

    status_badge = (
        '<span class="badge badge-dry">Dry run</span>' if dry_run
        else '<span class="badge badge-ok">Success</span>'
    )

    # Build rows for the details table
    rows = []

    def row(label, value, mono=False):
        safe = html.escape(str(value)) if value else ""
        val  = f'<code>{safe}</code>' if (mono and safe) else safe
        rows.append(f"<tr><td class='label'>{label}</td><td>{val or '—'}</td></tr>")

    row("App label",   app_label)
    row("App type",    app_type)
    row("App ID",      app_id,                       mono=True)
    row("Okta domain", okta_domain,                  mono=True)
    row("Timestamp",   timestamp)
    row("Duration",    f"{float(duration_s):.1f}s")

    if app_type == "SAML":
        row("ACS URL",         data.get("acs_url"),           mono=True)
        row("Entity ID",       data.get("entity_id"),         mono=True)
        row("SSO URL",         data.get("sso_url"),           mono=True)
        row("Metadata URL",    data.get("metadata_url"),      mono=True)
        row("Sign-On Policy",  data.get("sign_on_policy_id"), mono=True)
    else:
        is_spa = (data.get("app_type_key") or "").lower() == "spa"
        row("Client ID",               data.get("client_id"),             mono=True)
        if not is_spa:
            row("Client Secret",       data.get("client_secret") or "(not returned — app pre-existed)", mono=True)
        row("Auth Server ID",          data.get("auth_server_id"),        mono=True)
        row("Issuer",                  data.get("issuer"),                mono=True)
        row("Authorization Endpoint",  data.get("authorization_endpoint"), mono=True)
        row("Token Endpoint",          data.get("token_endpoint"),         mono=True)
        row("UserInfo Endpoint",       data.get("userinfo_endpoint"),      mono=True)
        row("JWKS URI",                data.get("jwks_uri"),               mono=True)

    users_assigned  = data.get("users_assigned",  [])
    groups_assigned = data.get("groups_assigned", [])
    row("Users assigned",  str(len(users_assigned))  + (f" — {', '.join(users_assigned)}"  if users_assigned  else ""))
    row("Groups assigned", str(len(groups_assigned)) + (f" — {', '.join(groups_assigned)}" if groups_assigned else ""))

    rows_html    = "\n".join(rows)
    json_summary = json.dumps({k: v for k, v in data.items() if v is not None}, indent=2)

    # Escape everything interpolated directly into the HTML template below.
    # (Table cells are already escaped via row(); these are the standalone
    # substitutions in the f-string.)
    app_label    = html.escape(str(app_label))
    app_type     = html.escape(str(app_type))
    timestamp    = html.escape(str(timestamp))
    run_by       = html.escape(str(data.get("run_by", "—")))
    json_summary = html.escape(json_summary)

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Okta Onboarding Report — {app_label}</title>
<style>
  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 15px;
    line-height: 1.6;
    background: #f4f6f9;
    color: #1a1a2e;
    padding: 2rem;
  }}
  .wrapper {{ max-width: 780px; margin: 0 auto; }}

  /* Header */
  .header {{
    background: #1a1a2e;
    color: #fff;
    border-radius: 12px 12px 0 0;
    padding: 2rem 2.5rem 1.5rem;
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
  }}
  .header h1 {{ font-size: 1.4rem; font-weight: 600; margin-bottom: 4px; }}
  .header p  {{ font-size: 0.85rem; opacity: 0.65; }}
  .app-type-pill {{
    background: #00d4ff22;
    border: 1px solid #00d4ff55;
    color: #00d4ff;
    font-size: 0.75rem;
    font-weight: 600;
    letter-spacing: 0.08em;
    padding: 4px 12px;
    border-radius: 20px;
    margin-top: 4px;
  }}

  /* Badge */
  .badge {{
    display: inline-block;
    font-size: 0.75rem;
    font-weight: 600;
    padding: 3px 10px;
    border-radius: 20px;
    letter-spacing: 0.04em;
  }}
  .badge-ok  {{ background: #d1fae5; color: #065f46; }}
  .badge-dry {{ background: #fef3c7; color: #92400e; }}

  /* Body card */
  .card {{
    background: #fff;
    border-radius: 0 0 12px 12px;
    padding: 2rem 2.5rem;
    box-shadow: 0 2px 12px rgba(0,0,0,0.06);
  }}

  /* Section heading */
  .section-title {{
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: #6b7280;
    margin: 1.8rem 0 0.75rem;
    padding-bottom: 6px;
    border-bottom: 1px solid #e5e7eb;
  }}
  .section-title:first-child {{ margin-top: 0; }}

  /* Details table */
  table {{ width: 100%; border-collapse: collapse; }}
  tr {{ border-bottom: 1px solid #f3f4f6; }}
  tr:last-child {{ border-bottom: none; }}
  td {{ padding: 9px 0; vertical-align: top; }}
  td.label {{ width: 170px; color: #6b7280; font-size: 0.875rem; padding-right: 12px; white-space: nowrap; }}
  code {{
    font-family: "SF Mono", "Fira Code", monospace;
    font-size: 0.8rem;
    background: #f3f4f6;
    padding: 2px 6px;
    border-radius: 4px;
    word-break: break-all;
  }}

  /* JSON block */
  pre {{
    background: #1e1e2e;
    color: #cdd6f4;
    border-radius: 8px;
    padding: 1.25rem;
    font-size: 0.8rem;
    overflow-x: auto;
    line-height: 1.5;
    margin-top: 0.5rem;
  }}

  /* Footer */
  .footer {{
    text-align: center;
    font-size: 0.78rem;
    color: #9ca3af;
    margin-top: 1.5rem;
  }}
</style>
</head>
<body>
<div class="wrapper">

  <div class="header">
    <div>
      <h1>Okta Onboarding Report</h1>
      <p>{app_label}</p>
      <div style="margin-top:10px; display:flex; gap:8px; align-items:center;">
        {status_badge}
        <span class="app-type-pill">{app_type}</span>
      </div>
    </div>
    <div style="text-align:right; font-size:0.8rem; opacity:0.6;">
      <div>{timestamp}</div>
      <div style="margin-top:4px;">Run by: {run_by}</div>
    </div>
  </div>

  <div class="card">

    <div class="section-title">Application details</div>
    <table>
      {rows_html}
    </table>

    <div class="section-title">Full run summary (JSON)</div>
    <pre>{json_summary}</pre>

  </div>

  <div class="footer">Generated by okta-onboarding-automation &bull; {timestamp}</div>

</div>
</body>
</html>"""

    report_path.write_text(html_doc, encoding="utf-8")
    log.info(f"  ✓ HTML report saved → {report_path}")
    return report_path


# =============================================================================
# JSON run log — machine-readable audit trail
# =============================================================================

def save_run_log(data: dict, output_dir: str) -> Path:
    """Save a machine-readable JSON run log to output_dir/run_log.json."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    log_path = out / "run_log.json"
    log_path.write_text(json.dumps(data, indent=2, default=str))
    log.info(f"  ✓ Run log saved → {log_path}")
    return log_path
