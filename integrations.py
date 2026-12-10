import copy
import json
import logging
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

_REDACTED = "[REDACTED_FOR_SIEM_INGEST]"


def _redact_raw_secrets(node: Any) -> None:
    """Replace every `raw_secret` value, at any depth (findings, lineage origins, ...)."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "raw_secret":
                node[key] = _REDACTED
            else:
                _redact_raw_secrets(value)
    elif isinstance(node, list):
        for item in node:
            _redact_raw_secrets(item)


def webhook_label(url: str) -> str:
    """Host only: webhook URLs often carry a token in the path or query string."""
    try:
        return urlsplit(url).hostname or "<invalid URL>"
    except ValueError:
        return "<invalid URL>"


def send_webhook_report(report: dict[str, Any], url: str) -> bool:
    """
    Sends the GhostCred JSON report to the provided webhook/SIEM URL.
    Explicitly redacts raw_secret from the payload before transmission to satisfy enterprise logging rules.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        logger.error("Refusing to send webhook: malformed URL")
        return False
    if parts.scheme not in ("http", "https") or not parts.netloc:
        # urlopen would also happily read file:// and other schemes.
        logger.error("Refusing to send webhook: only http(s) URLs are allowed")
        return False

    # Create a deep copy to avoid modifying the original report object which might be written to disk
    payload = copy.deepcopy(report)
    _redact_raw_secrets(payload)

    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "GhostCred-Webhook/1.0"},
            method="POST",
        )

        with urllib.request.urlopen(req, timeout=10) as response:  # nosec B310 - scheme checked above
            if 200 <= response.status < 300:
                return True
            logger.error("Webhook failed with status %s", response.status)
            return False
    except Exception as e:
        # Log the host only: webhook URLs often carry a token in the path or query string.
        logger.error("Failed to send webhook to %s: %s", parts.hostname, e)
        return False
