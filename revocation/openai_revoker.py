"""
OpenAI Revoker
==============
Liveness check uses the leaked key itself (cheap GET /models).
Live revocation requires an organisation admin key configured as
GHOSTCRED_OPENAI_ADMIN_KEY — the leaked key cannot delete itself.

Service layer wires the env var through automatically so no manual
credential passing is needed in production CI.
"""
from __future__ import annotations

import os

import requests

from ghostcred.revocation.base import RevocationResult, match_key_id

# Points to the mock provider in demo mode, real API in production.
# Override with GHOSTCRED_OPENAI_API_ROOT for self-hosted / proxy setups.
_API_ROOT = os.environ.get("GHOSTCRED_OPENAI_API_ROOT", "https://api.openai.com/v1")


_MAX_PAGES = 100  # per list; stops a misbehaving server from looping us forever


class _ListError(Exception):
    pass


class OpenAIRevoker:
    provider = "openai_api_key"

    @staticmethod
    def _paged(url: str, headers: dict):
        """Yield every item of a cursor-paged list (`after`, `has_more`, `last_id`)."""
        params: dict = {"limit": 100}
        for _ in range(_MAX_PAGES):
            resp = requests.get(url, headers=headers, params=params, timeout=10)
            if resp.status_code != 200:
                raise _ListError(f"Failed to list {url.rsplit('/organization/', 1)[1]}: HTTP {resp.status_code}")
            page = resp.json()
            yield from page.get("data", [])
            if not page.get("has_more") or not page.get("last_id"):
                return
            params = {**params, "after": page["last_id"]}

    # ── service layer: reads credentials from environment at call time ────────
    @staticmethod
    def _admin_key() -> str | None:
        return os.environ.get("GHOSTCRED_OPENAI_ADMIN_KEY")

    def check_live(self, secret: str) -> bool:
        """
        Cheap, read-only check: GET /models with the leaked key.
        200 → still live. Anything else → inactive or invalid.
        """
        try:
            resp = requests.get(
                f"{_API_ROOT}/models",
                headers={"Authorization": f"Bearer {secret}"},
                timeout=8,
            )
            return resp.status_code == 200
        except requests.RequestException:
            return False

    def revoke(self, secret: str, fingerprint: str, dry_run: bool = True) -> RevocationResult:
        if dry_run:
            return RevocationResult(
                provider=self.provider,
                fingerprint=fingerprint,
                success=True,
                detail=(
                    "DRY RUN: would list projects and their API keys via admin API, "
                    "match by redacted_value, then DELETE /organization/projects/{project}/api_keys/{id}"
                ),
                dry_run=True,
            )

        admin_key = self._admin_key()
        if not admin_key:
            return RevocationResult(
                provider=self.provider,
                fingerprint=fingerprint,
                success=False,
                detail=(
                    "Live revocation requires GHOSTCRED_OPENAI_ADMIN_KEY "
                    "(organisation admin key). Set it in .env or as a CI secret."
                ),
            )

        # Step 1: collect every project's keys with the admin key. The API returns only a
        # redacted_value, so we match on its visible head and tail.
        try:
            headers = {"Authorization": f"Bearer {admin_key}"}
            keys: list[dict] = []
            project_of: dict[str, str] = {}
            for project in self._paged(f"{_API_ROOT}/organization/projects", headers):
                for key in self._paged(f"{_API_ROOT}/organization/projects/{project['id']}/api_keys", headers):
                    keys.append(key)
                    project_of[key.get("id")] = project["id"]

            key_id = match_key_id(keys, secret)

            if not key_id:
                return RevocationResult(
                    provider=self.provider,
                    fingerprint=fingerprint,
                    success=False,
                    detail=(
                        "Could not uniquely match a key_id — nothing deleted "
                        "(key may already be deleted, or the listed value is too truncated to identify it)"
                    ),
                )

            # Step 2: delete the key by ID, in its own project
            path = f"/organization/projects/{project_of[key_id]}/api_keys/{key_id}"
            del_resp = requests.delete(f"{_API_ROOT}{path}", headers=headers, timeout=10)
            success = del_resp.status_code in (200, 204)
            return RevocationResult(
                provider=self.provider,
                fingerprint=fingerprint,
                success=success,
                detail=f"DELETE {path} → HTTP {del_resp.status_code}",
            )

        except (requests.RequestException, _ListError) as exc:
            return RevocationResult(
                provider=self.provider,
                fingerprint=fingerprint,
                success=False,
                detail=f"Request error during revocation: {exc}",
            )
