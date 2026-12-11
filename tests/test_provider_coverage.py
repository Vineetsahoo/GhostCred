"""Format-accurate fake credentials (built by concatenation so this file never scans dirty)."""
from __future__ import annotations

import time

import pytest

from ghostcred.scanners.base import scan_text

SALT = "s"
HEX = "0123456789abcdef"
BEGIN, END = "-----BEGIN ", "-----"

POSITIVE = [
    ("gitlab_pat", "GITLAB_TOKEN=glpat-" + "x1" * 10),
    ("npm_token", "//registry.npmjs.org/:_authToken=npm_" + "a1B2" * 9),
    ("sendgrid_key", "SENDGRID_API_KEY=SG." + "a" * 22 + "." + "b" * 43),
    ("huggingface_token", "HF_TOKEN=hf_" + "aB3" * 11 + "xy"),
    ("slack_app_token", "SLACK_APP_TOKEN=xapp-1-A0123456789-1234567890123-" + "a" * 64),
    ("stripe_webhook_secret", "STRIPE_WEBHOOK_SECRET=whsec_" + "a1" * 16),
    ("twilio_api_key", "TWILIO_API_KEY=SK" + HEX * 2),
    ("private_key_block", BEGIN + "ENCRYPTED PRIVATE KEY" + END),
    ("private_key_block", BEGIN + "PGP PRIVATE KEY BLOCK" + END),
    ("database_uri", "MONGO_URL=mongodb+srv://admin:" + "p4ssw0rd" + "@cluster0.abcde.mongodb.net/db"),
    ("database_uri", "REDIS_URL=redis://:" + "p4ssw0rd" + "@cache.internal:6379/0"),
]

NEGATIVE = [
    "risk-assessment-for-the-whole-organization-2024",
    "You are a helpful assistant for our docs site",
    "author = 'someone'  # authored by",
    "git checkout feature/sk-learn-integration-branch-name",
    "uuid=123e4567-e89b-12d3-a456-426614174000",
    "sha256: " + HEX * 4,
    "commit " + HEX * 2 + "abcd1234",
    "docs say: use glpat- tokens, npm_ tokens and SG. keys carefully",
]


@pytest.mark.parametrize("provider,text", POSITIVE, ids=[f"{p}-{i}" for i, (p, _) in enumerate(POSITIVE)])
def test_known_provider_format_is_detected(provider: str, text: str):
    assert any(f.provider == provider for f in scan_text(text, "x.env", "env", SALT)), text


@pytest.mark.parametrize("text", NEGATIVE)
def test_benign_text_is_not_flagged(text: str):
    assert scan_text(text, "x.txt", "code", SALT) == []


def test_openai_legacy_key_with_digits_and_project_key_still_found():
    assert scan_text("OPENAI_API_KEY=sk-" + "aB3dE5fG7h" * 5, "x.env", "env", SALT)
    assert scan_text("key=sk-proj-" + "x" * 40, "x.py", "code", SALT)  # existing demo-style fake


def test_new_patterns_stay_linear_on_hostile_input():
    for hostile in ("sk-" * 50_000, "SG." * 30_000, "hf_" * 50_000, "glpat-" * 30_000):
        start = time.perf_counter()
        scan_text(hostile, "x.txt", "code", SALT)
        assert time.perf_counter() - start < 0.5, hostile[:6]
