"""
Anthropic Revoker
=================
Liveness check uses the leaked key itself (GET /v1/models).
Live revocation requires an admin Console API key configured as
GHOSTCRED_ANTHROPIC_ADMIN_KEY — same pattern as the OpenAI revoker.

Service layer wires the env var through automatically.
"""
from __future__ import annotations

import os

import requests

from ghostcred.revocation.base import RevocationResult, match_key_id

_API_ROOT = os.environ.get("GHOSTCRED_ANTHROPIC_API_ROOT", "https://api.anthropic.com/v1")
_ANTHROPIC_VERSION = "2023-06-01"
_MAX_PAGES = 50  # 50 pages x 1000 keys; stops a misbehaving server from looping us forever


def _admin_headers(admin_key: str) -> dict[str, str]:
    # The docs show both header styles for the Admin API; sending both works with either.
    return {
        "x-api-key": admin_key,
        "Authorization": f"Bearer {admin_key}",
        "anthropic-version": _ANTHROPIC_VERSION,
    }


class AnthropicRevoker:
    provider = "anthropic_api_key"

    @staticmethod
    def _admin_key() -> str | None:
        return os.environ.get("GHOSTCRED_ANTHROPIC_ADMIN_KEY")

    def check_live(self, secret: str) -> bool:
        """
        Cheap read-only check: GET /models with the leaked key.
        Returns True only on HTTP 200.
        """
        try:
            resp = requests.get(
                f"{_API_ROOT}/models",
                headers={
                    "x-api-key": secret,
                    "anthropic-version": _ANTHROPIC_VERSION,
                },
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
                    "DRY RUN: would list API keys via Console admin API, "
                    "match by partial_key_hint, then POST /organizations/api_keys/{id} status=inactive"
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
                    "Live revocation requires GHOSTCRED_ANTHROPIC_ADMIN_KEY "
                    "(Console admin API key). Set it in .env or as a CI secret."
                ),
            )

        # Step 1: list active keys (Admin API, paged). It returns only a partial_key_hint, never the secret.
        try:
            keys: list[dict] = []
            params: dict = {"limit": 1000, "status": "active"}
            for _ in range(_MAX_PAGES):
                list_resp = requests.get(
                    f"{_API_ROOT}/organizations/api_keys",
                    headers=_admin_headers(admin_key),
                    params=params,
                    timeout=10,
                )
                if list_resp.status_code != 200:
                    return RevocationResult(
                        provider=self.provider,
                        fingerprint=fingerprint,
                        success=False,
                        detail=f"Failed to list API keys: HTTP {list_resp.status_code}",
                    )
                page = list_resp.json()
                keys.extend(page.get("data", []))
                if not page.get("has_more") or not page.get("last_id"):
                    break
                params = {**params, "after_id": page["last_id"]}

            key_id = match_key_id(keys, secret)

            if not key_id:
                return RevocationResult(
                    provider=self.provider,
                    fingerprint=fingerprint,
                    success=False,
                    detail=(
                        "Could not uniquely match a key_id — nothing changed "
                        "(key may already be inactive, or its partial_key_hint is ambiguous)"
                    ),
                )

            # Step 2: deactivate. The Admin API has no delete; inactive stops the key and is reversible.
            upd_resp = requests.post(
                f"{_API_ROOT}/organizations/api_keys/{key_id}",
                headers=_admin_headers(admin_key),
                json={"status": "inactive"},
                timeout=10,
            )
            success = upd_resp.status_code == 200
            return RevocationResult(
                provider=self.provider,
                fingerprint=fingerprint,
                success=success,
                detail=f"POST /organizations/api_keys/{key_id} status=inactive → HTTP {upd_resp.status_code}",
            )

        except requests.RequestException as exc:
            return RevocationResult(
                provider=self.provider,
                fingerprint=fingerprint,
                success=False,
                detail=f"Request error during revocation: {exc}",
            )
