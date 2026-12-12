# GhostCred local app: design

Status: draft for approval. Nothing is built until this is approved.

## Intent and why
GhostCred is a CLI. The owner wants a real app people use. Research (below) shows hardcoded credentials in AI-tool configs are common and growing, and GhostCred is one of the few scanners that looks at those places (AI configs, desktop configs, shell history) and already has lineage and revokers. First audience: **individual developers and AI power users**. The core is built so a self-hosted team product can reuse it later.

## Evidence (sources read, Dec 2026)
- Hush Security, via Help Net Security (2026-09-18): about 82,000 public MCP config files; 12% of credential slots held a hardcoded secret; 55% of those had no vendor-recognizable format; 243 of 7,681 histories still held a removed secret.
- GitGuardian 2026, via SC World: AI-service leaks up 81%; Claude Code co-authored commits leaked about 2x baseline.
- Betterleaks (Help Net Security, 2026-03-19): no mention of AI configs; auto-revocation only planned for v2.
- MCP July 2026 revision (Descope): remote servers move to OAuth/CIMD; says nothing that removes static credentials from client configs. Sampling deprecated, so servers need their own LLM provider keys.
- Anthropic desktop extensions: packaged extensions keep sensitive values in the OS keychain.

## Prediction (inferred, not proven)
- 1-3 years: hardcoded keys in local stdio MCP configs, `.env`, shell history persist; demand holds. Remote MCP and packaged extensions shrink the share over time.
- Durable value is therefore not "regex over config files" but **inventory and history**: what credential lives where, who/what uses it, when first seen, what to rotate, and proof it was fixed. The app is built around that.

## Goals
1. One command starts a local web UI showing every finding on this machine (repos, AI configs, shell history), with blast radius and history over time.
2. Scan results are stored as history so "new since last scan", "fixed", and "still open" are answerable.
3. Guided rotation: per finding, say exactly where to rotate and how; mark fixed only after a rescan confirms.
4. Works offline; no account; no data leaves the machine unless the user configures a webhook.

## Non-goals (for the first release)
- Accounts, teams, SSO, multi-user, hosted SaaS.
- Scanning remote GitHub orgs.
- Auto-revoke from the UI (CLI `revoke` stays; UI links to it with a dry-run first).

## Anti-goals (failure even if it works)
- Storing a raw secret in the database, logs, UI responses, or browser history.
- The UI reachable from the network by default.
- Any action that changes a provider account without an explicit, typed confirmation.

## Constraints
- Reuse the existing engine (scanners, lineage, reporting, metrics); no rewrite.
- Python only; no JS build step required to run.
- Existing CLI behaviour and tests keep working.
- Never read or send real keys in tests; fake keys built by concatenation.

## Approaches considered
| | Local app (chosen) | Self-hosted team dashboard | Security-team platform |
|---|---|---|---|
| Who | Individuals | Small teams | Companies |
| Size | Smallest | Medium | Large |
| Rivals | Almost none | GitGuardian free tier, Betterleaks | Commercial vendors |
| Trust burden | Low | Medium | High |

Chosen: local app first. Rejected for now: team dashboard (needs auth, multi-repo, GitHub App, more attack surface) and platform (competes with funded vendors, holds keys). Both stay possible because storage and API are server-shaped.

## Technology choices (my calls, with reason)
Reliability ranking is my judgement from component maturity, not a benchmark.
1. **UI:** FastAPI + server-rendered HTML with HTMX. Same language as the engine, no Node build, small surface. Rejected: React SPA (build chain, more supply-chain risk), Electron (large, needs a JS runtime), Tauri (needs Rust toolchain; revisit only if a native tray is wanted).
2. **Storage:** SQLite (stdlib `sqlite3`). One file, no server, mature. Server mode can move to Postgres later behind the same repository layer.
3. **Packaging:** `pipx`/`uv tool install` plus the existing Docker image. Desktop wrapper (pywebview) is optional, later.
4. **Binding:** `127.0.0.1` only by default; a random per-run token in the URL; refuse non-loopback unless `--allow-network` plus a password.
5. **Stable identity:** a per-install random salt stored with the DB, so fingerprints stay stable across runs (fixes the salted-per-run problem for history).

## Architecture
- `ghostcred/app/` new package: `server.py` (routes), `store.py` (SQLite), `templates/`.
- `store.py` tables: `scans(id, started_at, root, duration)`, `findings(fingerprint, provider, source_kind, path, line, redacted, blast_score, first_seen, last_seen, status)`, `events(fingerprint, scan_id, kind)`. No raw secret column exists.
- Scan flow: UI "Scan now" calls the existing engine in a worker thread, writes redacted records, diffs against previous scan to set `new / open / fixed`.
- CLI addition: `ghostcred app [--port] [--path]` starts the server.

## Milestones
1. Read-only UI over one scan (list, detail, blast radius).
2. SQLite history and new/open/fixed.
3. Guided rotation pages per provider; rescan-to-confirm.
4. Opaque-token detection in MCP config credential fields (key-name based, not regex) because 55% of hardcoded MCP secrets have no vendor format. Unchecked how well the current scanner handles this.
5. Optional: server mode for teams.

## Decided by the owner
- Audience first: individuals; core reusable for teams (chosen "A").
- No real API keys are available now; everything is built and tested with fake keys.

## Left to the builder
Route names, template layout, CSS, exact table indexes, worker-thread mechanics, test fixtures.

## Open questions for the owner
1. Browser tab on localhost (my call), or a tray/desktop window?
2. Should the UI ever run a live revoke, or only show the CLI command? (my call: only show it)
3. Which OSes must work first: Linux, macOS, Windows?
