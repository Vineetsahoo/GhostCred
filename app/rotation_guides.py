"""Static rotation instructions per provider. Console URLs are fixed constants; no secret is ever handled."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Guide:
    title: str
    steps: list[str]
    console_url: str
    cli_example: str


def _g(title: str, url: str, steps: list[str], provider: str | None = None) -> Guide:
    cli = f"ghostcred revoke --provider {provider} --dry-run   # reads the key from $GHOSTCRED_SECRET" if provider else ""
    return Guide(title, steps, url, cli)


_COMMON = ["Update every place that used the old key (CI secrets, .env, tools), then rescan here."]
_GITHUB = _g("Rotate a GitHub token", "https://github.com/settings/tokens",
             ["Open the token list and delete the leaked token.", "Create a new token with the least scopes needed."] + _COMMON,
             "github_pat")
_GUIDES: dict[str, Guide] = {
    "github_pat": _GITHUB,
    "github_fine_grained_pat": _g("Rotate a GitHub fine-grained token", "https://github.com/settings/personal-access-tokens",
                                  ["Open the token list and revoke the leaked token.", "Create a new token limited to the repos it needs."] + _COMMON,
                                  "github_fine_grained_pat"),
    "openai_api_key": _g("Rotate an OpenAI API key", "https://platform.openai.com/api-keys",
                         ["Create a new key in the same project.", "Delete the leaked key.", "Check usage for calls you do not recognise."] + _COMMON,
                         "openai_api_key"),
    "anthropic_api_key": _g("Rotate an Anthropic API key", "https://console.anthropic.com/settings/keys",
                            ["Create a new key.", "Disable or delete the leaked key.", "Check usage for calls you do not recognise."] + _COMMON,
                            "anthropic_api_key"),
    "aws_access_key": _g("Rotate an AWS access key", "https://console.aws.amazon.com/iam/home#/security_credentials",
                         ["Create a second access key for the IAM user.", "Switch your tools to it.", "Make the leaked key inactive, then delete it.",
                          "Review CloudTrail for activity you do not recognise."] + _COMMON),
}
_GUIDES["aws_secret_key"] = _GUIDES["aws_access_key"]


def guide_for(provider: str) -> Guide:
    return _GUIDES.get(provider) or Guide(
        title=f"Rotate a {provider} credential",
        steps=["Open the provider's console and revoke or regenerate this credential.",
               "Check its activity log for use you do not recognise."] + _COMMON,
        console_url="",
        cli_example="",
    )
