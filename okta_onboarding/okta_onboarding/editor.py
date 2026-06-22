"""
okta_onboarding/editor.py
=========================
Interactive terminal config editor.

Displays the loaded config as a numbered table and lets the user
edit individual fields before the onboarding run starts.

Usage (called from __main__.py when --edit is passed):
    from .editor import interactive_edit_config
    cfg = interactive_edit_config(cfg, app_type="saml")
"""

import json
import sys
from typing import Any

try:
    from rich.console import Console
    from rich.table   import Table
    from rich.panel   import Panel
    from rich         import box as rich_box
    from rich.prompt  import Prompt, Confirm
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

console = Console() if RICH_AVAILABLE else None

_TRUNCATE = 72  # max display width for a field value in the table


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _fmt(v: Any) -> str:
    """One-line display representation of a config value."""
    if isinstance(v, (list, dict)):
        s = json.dumps(v, ensure_ascii=False)
    else:
        s = str(v)
    return (s[:_TRUNCATE] + "…") if len(s) > _TRUNCATE else s


def _prompt(prompt_text: str, default: str = "") -> str:
    if RICH_AVAILABLE:
        return Prompt.ask(prompt_text, default=default, console=console)
    suffix = f" [{default}]" if default else ""
    raw = input(f"{prompt_text}{suffix}: ").strip()
    return raw if raw else default


def _confirm(prompt_text: str, default: bool = True) -> bool:
    if RICH_AVAILABLE:
        return Confirm.ask(prompt_text, default=default, console=console)
    suffix = " [Y/n]" if default else " [y/N]"
    raw = input(f"{prompt_text}{suffix}: ").strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes")


def _edit_scalar(key: str, current: Any) -> Any:
    """Edit a single scalar (string, int, float, bool)."""
    if isinstance(current, bool):
        new_val = _confirm(
            f"  [cyan]{key}[/cyan]" if RICH_AVAILABLE else f"  {key}",
            default=current,
        )
        return new_val

    new_str = _prompt(
        f"  [cyan]{key}[/cyan]" if RICH_AVAILABLE else f"  {key}",
        default=str(current) if current is not None else "",
    )
    # Preserve numeric types
    if isinstance(current, int):
        try:
            return int(new_str)
        except ValueError:
            pass
    if isinstance(current, float):
        try:
            return float(new_str)
        except ValueError:
            pass
    return new_str


def _edit_complex(key: str, current: Any) -> Any:
    """Edit a list or dict value via raw JSON input."""
    pretty = json.dumps(current, indent=2, ensure_ascii=False)
    if RICH_AVAILABLE:
        console.print(f"\n  Current [bold cyan]{key}[/bold cyan]:")
        console.print(f"  [yellow]{pretty}[/yellow]")
        console.print("  Paste new JSON value, or press [bold]Enter[/bold] to keep as-is:")
    else:
        print(f"\n  Current {key}:")
        print(f"  {pretty}")
        print("  Paste new JSON value, or press Enter to keep as-is:")

    raw = input("  > ").strip()
    if not raw:
        return current
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        _warn(f"Invalid JSON ({exc}) — keeping original value.")
        return current


def _info(msg: str) -> None:
    if RICH_AVAILABLE:
        console.print(f"  [dim]{msg}[/dim]")
    else:
        print(f"  {msg}")


def _warn(msg: str) -> None:
    if RICH_AVAILABLE:
        console.print(f"  [yellow]{msg}[/yellow]")
    else:
        print(f"  WARNING: {msg}")


def _ok(msg: str) -> None:
    if RICH_AVAILABLE:
        console.print(f"  [green]✓ {msg}[/green]")
    else:
        print(f"  ✓ {msg}")


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def _actions_panel(n: int) -> None:
    """Render the actions help block below the config table."""
    if RICH_AVAILABLE:
        console.print(Panel(
            f"  [bold cyan][1–{n}][/bold cyan]  Enter a field number to [bold]edit[/bold] its value\n"
            "  [bold green]done[/bold green]   Proceed with onboarding  [dim](or just press Enter)[/dim]\n"
            "  [bold red]q[/bold red]      Abort and exit",
            title="[bold]Actions[/bold]",
            border_style="dim",
            padding=(0, 2),
            expand=False,
        ))
    else:
        print(f"  Actions:  [1-{n}] edit field  |  done  proceed  |  q  abort")


def interactive_edit_config(cfg: dict, app_type: str) -> dict:
    """
    Show all config fields in a numbered table and let the user edit them
    interactively before the onboarding run starts.

    Returns the updated config dict (always a new copy — original unchanged).
    """
    cfg = dict(cfg)  # shallow copy; nested objects shared until actually replaced

    if RICH_AVAILABLE:
        console.rule(f"[bold cyan]Config Editor — {app_type.upper()}[/bold cyan]", style="cyan")
    else:
        print(f"\n{'=' * 60}")
        print(f"  Config Editor — {app_type.upper()}")
        print(f"{'=' * 60}")

    while True:
        keys = list(cfg.keys())

        # ── config table ─────────────────────────────────────────────────────
        if RICH_AVAILABLE:
            table = Table(
                box=rich_box.ROUNDED,
                border_style="cyan",
                padding=(0, 1),
                show_header=True,
            )
            table.add_column("#",      style="dim",       width=4)
            table.add_column("Field",  style="bold cyan", width=30)
            table.add_column("Value",  style="white")

            for i, k in enumerate(keys, 1):
                table.add_row(str(i), k, _fmt(cfg[k]))

            console.print()
            console.print(table)
        else:
            print()
            for i, k in enumerate(keys, 1):
                print(f"  {i:>3}.  {k:<32} {_fmt(cfg[k])}")

        # ── actions block (always visible below the table) ───────────────────
        console.print() if RICH_AVAILABLE else print()
        _actions_panel(len(keys))
        console.print() if RICH_AVAILABLE else print()

        choice = _prompt("  Choice", default="done")

        # ── handle choice ─────────────────────────────────────────────────────
        choice = choice.strip()

        if choice.lower() in ("done", ""):
            _ok("Config confirmed. Proceeding with onboarding.")
            break

        if choice.lower() in ("q", "quit", "exit", "abort"):
            _warn("Aborted by user.")
            sys.exit(0)

        try:
            idx = int(choice) - 1
            if not (0 <= idx < len(keys)):
                raise ValueError
        except ValueError:
            _warn(f"Invalid choice {choice!r} — enter a number between 1 and {len(keys)}, 'done', or 'q'.")
            continue

        key = keys[idx]
        current = cfg[key]

        if isinstance(current, (list, dict)):
            cfg[key] = _edit_complex(key, current)
        else:
            cfg[key] = _edit_scalar(key, current)

        _ok(f"{key} updated -> {_fmt(cfg[key])}")

    return cfg
