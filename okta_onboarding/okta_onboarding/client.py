"""
okta_onboarding/client.py
=========================
Okta REST API client with rate-limit handling and dry-run support.
"""

import json
import time
import logging
from typing import Any

import requests
from requests.exceptions import ConnectionError, Timeout, SSLError

log = logging.getLogger(__name__)

MAX_RETRIES   = 4    # attempts on 429 / transient 5xx / connection errors
MAX_BACKOFF_S = 60   # cap on any single wait, so we never sleep forever

# Connection-level errors that are safe to retry (corporate TLS interception,
# transient DNS hiccups, proxy resets).
_RETRYABLE_EXC = (ConnectionError, Timeout, SSLError)


class OktaClient:
    """Thin wrapper around the Okta v1 REST API."""

    def __init__(self, domain: str, api_token: str, dry_run: bool = False):
        # Strip accidental scheme prefix so callers can pass either
        # "myorg.okta.com" or "https://myorg.okta.com".
        clean = domain.rstrip("/")
        for prefix in ("https://", "http://"):
            if clean.lower().startswith(prefix):
                clean = clean[len(prefix):]
                break
        self.domain    = clean
        self.base_url  = f"https://{self.domain}/api/v1"
        self.headers   = {
            "Authorization": f"SSWS {api_token}",
            "Content-Type":  "application/json",
            "Accept":        "application/json",
        }
        self.dry_run               = dry_run
        self._rate_limit_remaining = 100

    # ------------------------------------------------------------------
    # Core request
    # ------------------------------------------------------------------

    def _request(self, method: str, path: str, **kwargs) -> Any:
        url = f"{self.base_url}{path}"

        if self.dry_run:
            log.info(
                f"[DRY RUN] {method.upper()} {url}  "
                f"body={json.dumps(kwargs.get('json', {}), indent=2)}"
            )
            return {
                "id":          "dry-run-id",
                "status":      "ACTIVE",
                "_links":      {},
                "credentials": {},
                "client_id":   "dry-run-client-id",
                "name":        "dry-run-app-name",
                "label":       "dry-run-label",
            }

        last_exc: Exception | None = None

        for attempt in range(1, MAX_RETRIES + 1):
            if self._rate_limit_remaining < 5:
                log.warning("Approaching Okta rate limit — sleeping 2s")
                time.sleep(2)

            try:
                resp = requests.request(
                    method, url, headers=self.headers, timeout=30, **kwargs
                )
            except _RETRYABLE_EXC as exc:
                last_exc = exc
                if attempt < MAX_RETRIES:
                    wait = min(2 ** (attempt - 1), MAX_BACKOFF_S)
                    log.warning(
                        f"Connection error on {method.upper()} {url} "
                        f"(try {attempt}/{MAX_RETRIES}) — retrying in {wait}s: {exc}"
                    )
                    time.sleep(wait)
                    continue
                raise RuntimeError(
                    f"Could not reach Okta after {MAX_RETRIES} attempts "
                    f"({method.upper()} {url}): {exc}"
                ) from exc

            self._rate_limit_remaining = int(
                resp.headers.get("X-Rate-Limit-Remaining", self._rate_limit_remaining)
            )

            # Retry on rate-limit (429) and transient server errors (5xx).
            if resp.status_code == 429 or resp.status_code >= 500:
                if attempt < MAX_RETRIES:
                    wait = self._retry_wait(resp, attempt)
                    log.warning(
                        f"Okta {resp.status_code} on {method.upper()} {url} — "
                        f"retry {attempt}/{MAX_RETRIES - 1} in {wait:.1f}s"
                    )
                    time.sleep(wait)
                    continue

            if not resp.ok:
                try:
                    err = resp.json()
                except Exception:
                    err = resp.text
                raise RuntimeError(
                    f"Okta API error {resp.status_code} on {method.upper()} {url}: {err}"
                )

            return resp.json() if resp.content else {}

    @staticmethod
    def _retry_wait(resp: requests.Response, attempt: int) -> float:
        """
        Seconds to wait before retrying. Prefers Okta's own hints
        (Retry-After header, or X-Rate-Limit-Reset epoch), then falls
        back to exponential backoff. Capped at MAX_BACKOFF_S.
        """
        retry_after = resp.headers.get("Retry-After")
        if retry_after:
            try:
                return min(float(retry_after), MAX_BACKOFF_S)
            except ValueError:
                pass

        reset = resp.headers.get("X-Rate-Limit-Reset")
        if reset:
            try:
                # +1s cushion so we wake up just after the window resets.
                wait = float(reset) - time.time() + 1
                if wait > 0:
                    return min(wait, MAX_BACKOFF_S)
            except ValueError:
                pass

        # Exponential backoff: 1s, 2s, 4s, ...
        return min(2 ** (attempt - 1), MAX_BACKOFF_S)

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    def get(self, path: str, **kwargs) -> Any:
        return self._request("get", path, **kwargs)

    def post(self, path: str, body: dict) -> Any:
        return self._request("post", path, json=body)

    def put(self, path: str, body: dict) -> Any:
        return self._request("put", path, json=body)

    def delete(self, path: str) -> Any:
        return self._request("delete", path)
