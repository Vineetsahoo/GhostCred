from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol

_MASK = re.compile(r"\*+|\.{3}|…")
# Provider key prefixes ("sk-ant-api03-", "sk-proj-") are shared by every key, so a match
# must rest on more visible characters than that.
_MIN_VISIBLE_CHARS = 12


def match_key_id(keys: list[dict[str, Any]], secret: str) -> str | None:
    """
    Return the id of the single key in `keys` that is `secret`, or None.

    A listed `value` matches when it equals the secret, or when it is masked
    ("sk-ant-api03-Ab…wXyZ") and its visible head and tail both agree with the secret.
    None is returned when nothing matches *or* when more than one key does, so callers
    never delete a key they could not positively identify.
    """
    hits: list[str] = []
    for key in keys:
        if not isinstance(key, dict):
            continue
        # Real list APIs never return the secret: Anthropic gives `partial_key_hint`, OpenAI `redacted_value`.
        value = key.get("value") or key.get("partial_key_hint") or key.get("redacted_value")
        key_id = key.get("id")
        if not isinstance(value, str) or not isinstance(key_id, str) or not value or not key_id:
            continue
        parts = _MASK.split(value, maxsplit=1)
        if len(parts) == 1:
            matched = value == secret
        else:
            head, tail = parts
            matched = (
                len(head) + len(tail) >= _MIN_VISIBLE_CHARS
                and len(secret) >= len(head) + len(tail)
                and secret.startswith(head)
                and secret.endswith(tail)
            )
        if matched:
            hits.append(key_id)
    return hits[0] if len(hits) == 1 else None


@dataclass
class RevocationResult:
    provider: str
    fingerprint: str
    success: bool
    detail: str
    dry_run: bool = False


class Revoker(Protocol):
    provider: str

    def check_live(self, secret: str) -> bool:
        """Cheap, read-only call to confirm the secret is still active before revoking."""
        ...

    def revoke(self, secret: str, fingerprint: str, dry_run: bool = True) -> RevocationResult:
        """Call the provider's revocation endpoint. dry_run=True by default — logs intent only."""
        ...
