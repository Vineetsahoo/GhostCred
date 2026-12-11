from __future__ import annotations

import os

import requests

from ghostcred.revocation.base import RevocationResult


def _api_root() -> str:
    """Real GitHub API unless GHOSTCRED_GITHUB_API_ROOT points elsewhere (e.g. the demo mock
    at http://localhost:5001). Read per call so tests and demos can switch it at runtime."""
    return os.environ.get("GHOSTCRED_GITHUB_API_ROOT", "https://api.github.com").rstrip("/")


class GitHubRevoker:
    provider = "github_pat"

    def check_live(self, secret: str) -> bool:
        try:
            resp = requests.get(
                f"{_api_root()}/user",
                headers={"Authorization": f"token {secret}"},
                timeout=8,
            )
            return resp.status_code == 200
        except requests.RequestException:
            return False

    def revoke(self, secret: str, fingerprint: str, dry_run: bool = True) -> RevocationResult:
        """
        User tokens (ghp_, github_pat_, gho_, ghu_, ghr_) are revoked through GitHub's public
        POST /credentials/revoke, which takes no authentication (an authenticated call gets 403).
        It answers 202 and revokes shortly after; revocation is permanent and the owner is notified.
        Installation tokens (ghs_) are not accepted there; they delete themselves with
        DELETE /installation/token.
        """
        installation = secret.startswith("ghs_")
        if dry_run:
            return RevocationResult(
                provider=self.provider,
                fingerprint=fingerprint,
                success=True,
                detail=(
                    "DRY RUN: would DELETE /installation/token"
                    if installation
                    else "DRY RUN: would POST /credentials/revoke (permanent; token owner is notified)"
                ),
                dry_run=True,
            )
        try:
            if installation:
                resp = requests.delete(
                    f"{_api_root()}/installation/token",
                    headers={"Authorization": f"token {secret}"},
                    timeout=8,
                )
                success, label = resp.status_code == 204, "DELETE /installation/token"
            else:
                resp = requests.post(
                    f"{_api_root()}/credentials/revoke",
                    headers={"Accept": "application/vnd.github+json"},
                    json={"credentials": [secret]},
                    timeout=8,
                )
                success, label = resp.status_code == 202, "POST /credentials/revoke"
            return RevocationResult(
                provider=self.provider,
                fingerprint=fingerprint,
                success=success,
                detail=f"{label} → HTTP {resp.status_code}",
            )
        except requests.RequestException as exc:
            return RevocationResult(
                provider=self.provider, fingerprint=fingerprint, success=False, detail=str(exc)
            )
