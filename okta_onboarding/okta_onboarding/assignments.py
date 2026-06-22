"""
okta_onboarding/assignments.py
==============================
User and group assignment helpers for both SAML and OIDC apps.
"""

import logging
from typing import Optional

from .client import OktaClient

log = logging.getLogger(__name__)


def assign_users(client: OktaClient, app_id: str, users: list[dict]) -> list[str]:
    """Assign users to an Okta app. Returns list of successfully assigned user IDs."""
    if not users:
        return []
    log.info(f"Assigning {len(users)} user(s) to app {app_id}")
    assigned = []
    for user in users:
        user_id = _resolve_user_id(client, user)
        if not user_id:
            log.warning(f"  ✗ Could not resolve user: {user} — skipping")
            continue
        client.post(
            f"/apps/{app_id}/users",
            {"id": user_id, "scope": "USER", "credentials": {}},
        )
        log.info(f"  ✓ Assigned user {user_id}")
        assigned.append(user_id)
    return assigned


def assign_groups(client: OktaClient, app_id: str, groups: list[dict]) -> list[str]:
    """Assign groups to an Okta app. Returns list of successfully assigned group IDs."""
    if not groups:
        return []
    log.info(f"Assigning {len(groups)} group(s) to app {app_id}")
    assigned = []
    for group in groups:
        group_id = _resolve_group_id(client, group)
        if not group_id:
            log.warning(f"  ✗ Could not resolve group: {group} — skipping")
            continue
        client.put(f"/apps/{app_id}/groups/{group_id}", {})
        log.info(f"  ✓ Assigned group {group_id}")
        assigned.append(group_id)
    return assigned


# ------------------------------------------------------------------
# Internal resolvers
# ------------------------------------------------------------------

def _resolve_user_id(client: OktaClient, user: dict) -> Optional[str]:
    if "id" in user:
        return user["id"]
    if "login" in user:
        results = client.get(
            "/users",
            params={"filter": f'profile.login eq "{user["login"]}"'},
        )
        if isinstance(results, list) and results:
            return results[0]["id"]
    return None


def _resolve_group_id(client: OktaClient, group: dict) -> Optional[str]:
    if "id" in group:
        return group["id"]
    if "name" in group:
        # Exact-match search (not the fuzzy `q` startsWith search) so e.g.
        # "IT Admins" can't resolve to "IT Admins - Contractors".
        # NOTE: the Groups API exposes profile.name via the `search` param,
        # NOT `filter` (filter only supports type/id/source.id/timestamps),
        # so `filter=profile.name ...` returns E0000031.
        results = client.get(
            "/groups",
            params={"search": f'profile.name eq "{group["name"]}"'},
        )
        if isinstance(results, list) and results:
            if len(results) > 1:
                log.warning(
                    f"  ! Multiple groups named {group['name']!r} "
                    f"({len(results)}) — using first"
                )
            return results[0]["id"]
    return None
