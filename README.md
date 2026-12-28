<div align="center">
  <img src="docs/images/logo.svg" alt="GhostCred logo" width="96" height="96">
  <h1>GhostCred</h1>
  <p><strong>Find the API keys your AI tools leaked.</strong><br>It scans your code and the config files AI tools write, traces how far each key spread, and helps you replace it.</p>
  <p>
    <img alt="Python 3.10 or newer" src="https://img.shields.io/badge/Python-3.10+-2A0E2E">
    <img alt="Command line" src="https://img.shields.io/badge/CLI-Click-2A0E2E">
    <img alt="Local app: FastAPI" src="https://img.shields.io/badge/Local_app-FastAPI-2A0E2E">
    <img alt="Metrics: Prometheus" src="https://img.shields.io/badge/Metrics-Prometheus-2A0E2E">
    <a href="https://github.com/Vineetsahoo/GhostCred/actions/workflows/tests.yml"><img alt="Tests" src="https://github.com/Vineetsahoo/GhostCred/actions/workflows/tests.yml/badge.svg?branch=main"></a>
    <a href="https://github.com/Vineetsahoo/GhostCred/actions/workflows/security.yml"><img alt="Security scans" src="https://github.com/Vineetsahoo/GhostCred/actions/workflows/security.yml/badge.svg?branch=main"></a>
    <a href="LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/licence-MIT-C1272D"></a>
  </p>
  <p>
    <a href="https://ghostcred-site.vercel.app">Website</a> |
    <a href="#features">Features</a> |
    <a href="#install">Install</a> |
    <a href="#commands">Commands</a> |
    <a href="#use-it-in-ci">Use it in CI</a> |
    <a href="DEMO.md">Demo guide</a>
  </p>
</div>

[![The GhostCred website: "Your keys got out." over a key seen through a keyhole](docs/images/landing.webp)](https://ghostcred-site.vercel.app)

> **Early version (0.1.0).** It is not on PyPI yet, so you install it from GitHub. Nothing is revoked unless you ask for it with two separate options.

## Why GhostCred

AI coding tools want API keys, and the keys end up in places people forget: an MCP config, an editor setting, a line in the shell history. GhostCred looks there as well as in your code.

- Every finding shows the provider, the file and line, and a masked version of the key.
- A blast radius score from 0 to 100 shows how far the same key has spread.
- You get the steps to replace the key. Revoking is a dry run until you turn that off.

## Try it

This scans a small sample project full of fake keys. No real keys are needed.

```sh
git clone https://github.com/Vineetsahoo/GhostCred.git
cd GhostCred
pip install -e .
cd demo-repo
ghostcred scan --path . --no-global-configs --lineage
```

It also reads your own shell history, so a real key of yours may show up in the list, masked. Part of the result:

```text
  PROVIDER                  KIND          CONF  BLAST  LOCATION
  ───────────────────────── ──────────── ─────  ─────  ────────────────────
  github_pat                env          100%    100  demo-repo/.env:5
  github_pat                mcp_config   100%    100  .cursor/mcp.json:7
```

[DEMO.md](DEMO.md) walks through every feature, including revoking against a mock provider.

## Screenshots

These show the local app on a copy of the sample project.

| Findings | Replacing a key |
|---|---|
| ![A table of findings with status, provider, file, masked key and blast radius](docs/images/findings.webp) | ![Numbered steps to rotate a GitHub token, with a link to the provider and a dry-run command](docs/images/rotate.webp) |

## Features

| Area | What you get |
|---|---|
| **Code scan** | Source files, `.env` files, logs and build files, with an ignore list |
| **AI tool scan** | MCP configs, editor settings, desktop AI app configs and shell history |
| **Lineage** | Finds the same key in git history, Docker builds and images, CI logs, test output and local credential files, then scores the spread |
| **Revoke** | Checks whether a key still works, then revokes it at the provider. Dry run by default |
| **Local app** | A browser page on your own machine with scan history and replacement steps |
| **Watch** | Rescans on a timer and serves Prometheus metrics. A Grafana dashboard is included |
| **Decoys** | Plants fake keys in your project's `.cursor/mcp.json` and in a `.zsh_history` file |
| **Reports** | JSON, webhook, and an optional mapping to SOC 2, ISO 27001 and PCI-DSS |

### Where it looks

| Place | Files |
|---|---|
| Inside your project | Your code, plus `.cursor/`, `.vscode/`, `.windsurf/` and `.continue/` configs, `mcp.json`, `*.mcp.json`, `claude_desktop_config.json` and `*.code-workspace` |
| Your computer | The Claude Desktop config and Cursor settings. Turn off with `--no-global-configs` |
| Shell history | zsh, bash and fish. Turn off with `--no-ai-toolchain` |

### What it recognises

| Key | Found | Can revoke |
|---|---|---|
| GitHub tokens, classic and fine-grained | Yes | Yes |
| OpenAI and Anthropic API keys | Yes | Yes, with your own admin key |
| AWS access and secret keys | Yes | No, you get the steps |
| Slack, Stripe, GitLab, npm, SendGrid, Hugging Face, Twilio, Google | Yes | No |
| Private keys, JWTs, bearer tokens, database URLs | Yes | No |

It also flags prompt injection text and suspicious MCP server configs. The patterns are in [`scanners/patterns.py`](scanners/patterns.py), and you can add your own as a [plugin](CONTRIBUTING.md#writing-a-plugin-revokers--scanners).

<details>
<summary><strong>How the blast radius is scored</strong></summary>

Each finding starts at 10. Every other place the same key turns up adds points, up to 100.

| Also found in | Points |
|---|---|
| CI log | 40 |
| Git commit | 35 |
| Docker image layer | 30 |
| Docker build log | 25 |
| `~/.aws/credentials`, `~/.netrc` or the GitHub CLI config | 20 |
| Test output | 10 |

</details>

### Not built yet

- Publishing to PyPI. The release workflow is ready, but no release has been made.
- Revoking AWS, Slack, Stripe and other keys.
- Real secret managers. `--rotate-manager` only has a mock one, for the demo.
- Confirming with the provider that a key you marked "rotated" is really dead.

## Install

You need Python 3.10 or newer. Linux and macOS come first; [DEMO.md](DEMO.md) has Windows commands.

```sh
# The command line tool
pip install 'ghostcred @ git+https://github.com/Vineetsahoo/GhostCred.git'

# The same, with the local app
pip install 'ghostcred[app] @ git+https://github.com/Vineetsahoo/GhostCred.git'
```

## Commands

```sh
ghostcred scan --path . --lineage          # scan code and AI tool configs, and trace the spread
ghostcred app --path ~/code                # open the local app
ghostcred watch --path . --interval 120    # rescan every 2 minutes, with metrics on port 9308
ghostcred plant-decoys --path .            # plant fake keys
ghostcred list-providers                   # providers it can revoke
```

Run any command with `--help` to see every option.

### Revoke a key

Pass the key in an environment variable, so it is not on the command line.

```sh
read -rs GHOSTCRED_SECRET && export GHOSTCRED_SECRET          # paste the key, then press Enter
ghostcred revoke --provider github_pat                        # dry run
ghostcred revoke --provider github_pat --no-dry-run           # really revokes it, for good
```

A dry run still asks the provider whether the key works. To revoke during a scan, you need both `--revoke-live` and `--no-dry-run`.

### The local app

`ghostcred app` listens on `127.0.0.1` only and prints a link with a one-time access token. Its history file keeps masked findings, never the key itself, and it never revokes anything for you.

| Status | Meaning |
|---|---|
| **new** | First time a scan has seen it |
| **open** | Still there on a later scan |
| **gone** | No longer in the folders you scan. The key may still work at the provider |
| **rotated** | You said you replaced it. GhostCred cannot check that |

## Use it in CI

Fail the build when a key is found:

```sh
ghostcred scan --path . --no-global-configs --fail-on-finding --redact-report --json-out report.json
```

> **Always add `--redact-report` in CI.** Without it, the JSON report contains the raw keys.

- **GitHub Actions:** [`ghostcred-scan.yml`](.github/workflows/ghostcred-scan.yml) is the workflow this repository uses on itself.
- **Before each commit:** `cp scripts/pre-commit-hook.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit`
- **Before a Docker build:** `scripts/docker-build-guard.sh -t myapp:latest .`

## Settings

Nothing is required. To change the defaults for a project, copy [`.ghostcred.yml.example`](.ghostcred.yml.example) to `.ghostcred.yml`.

<details>
<summary><strong>All settings</strong></summary>

In `.ghostcred.yml`:

| Setting | What it does | Default |
|---|---|---|
| `min_confidence` | Hides findings below this confidence, 0 to 1 | `0.6` |
| `ignore_paths` | Paths to skip, such as `docs/**` | none |
| `include_global_configs` | For `watch`: scans desktop app configs outside the project. `scan` uses `--no-global-configs` instead | `true` |
| `ci_log_dir` | Folder of downloaded CI logs for lineage, relative to where you run the command | none |
| `docker_image_tags` | Local images to check for lineage | none |
| `metrics_port` | Port for `ghostcred watch` | `9308` |
| `webhook_url` | Sends the report here after a scan | none |

The example file also lists `include_ai_toolchain`, `auto_revoke` and `dry_run_revocations`. They have no effect yet; use the command options `--no-ai-toolchain`, `--revoke-live` and `--no-dry-run`.

As environment variables:

| Variable | What it does |
|---|---|
| `GHOSTCRED_SALT` | Keeps key fingerprints the same between runs. Without it they change every time |
| `GHOSTCRED_SECRET` | The key for `ghostcred revoke` |
| `GHOSTCRED_OPENAI_ADMIN_KEY` | Your organisation's admin key, needed to revoke OpenAI keys |
| `GHOSTCRED_ANTHROPIC_ADMIN_KEY` | Your admin key, needed to revoke Anthropic keys |
| `GHOSTCRED_WEBHOOK_URL` | The same as `webhook_url` |
| `GHOSTCRED_APP_PASSWORD` | Access token for `ghostcred app --allow-network`, 16 characters or more. That mode has no TLS, so use it only on a network you trust |

</details>

## How it works

```mermaid
flowchart LR
  C[Code and .env files] --> S[Scan]
  A[AI tool configs and shell history] --> S
  S -->|masked findings| L[Lineage and blast radius]
  L --> R[Terminal, JSON or webhook]
  L --> M[Prometheus and Grafana]
  S -->|only if you ask| K{Still works?}
  K -->|dry run by default| V[Revoke at the provider]
```

Keys are matched between places by a salted fingerprint. The terminal, metrics and app history show only masked keys. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) goes deeper.

## Built with

| Part | Tools |
|---|---|
| Command line | Python, Click, Pluggy, Requests |
| Local app | FastAPI, Jinja, htmx, SQLite |
| Metrics | Prometheus, Grafana |
| Website | React, TypeScript, Vite, GSAP, Lenis, WebGL shaders |
| Checks | pytest, Hypothesis, Bandit, Semgrep, Trivy, on every pull request |

To run the scanner with Prometheus and Grafana, use `docker compose -f docker/docker-compose.yml up`. Set `GRAFANA_PASSWORD` first.

## Work on it

```sh
pip install -e '.[app,dev]'
pytest tests
```

The website is in `site/` and needs Node.js 22 or newer. Vercel publishes it when `main` changes.

```sh
cd site
npm install
npm run dev
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## Where things are

| Folder | What's in it |
|---|---|
| [`cli.py`](cli.py) | Every command |
| [`scanners`](scanners/README.md) | What to look for and where |
| [`lineage`](lineage/README.md) | Tracing and scoring the spread |
| [`revocation`](revocation/README.md) | Checking and revoking, one file for each provider |
| `app` | The local app |
| [`metrics`](metrics/README.md), [`prometheus`](prometheus/README.md), [`grafana`](grafana/README.md) | Metrics, alerts and the dashboard |
| [`scripts`](scripts/README.md) | Git and Docker guards, and the demo |
| [`tests`](tests/README.md) | The test suite |
| `site` | The website. Logo files are in `site/logo` |
| [`docs`](docs/README.md) | Architecture, and the images on this page |

## Licence

[MIT](LICENSE). The website also uses components from [React Bits](site/src/bits/LICENSE.md) (MIT with Commons Clause) and Magic UI (MIT).
