"""Wraps the scan engine. Output carries no raw secret."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ghostcred.lineage import build_lineage
from ghostcred.scanners import scan_ai_toolchain, scan_codebase

_SLOT = re.compile(r"""["']?([A-Za-z_][\w.\-]*)["']?\s*[:=]""")


@dataclass(frozen=True)
class FindingRecord:
    fingerprint: str
    provider: str
    source_kind: str
    path: str
    line: int | None
    slot: str
    redacted: str
    blast_score: float


def slot_for(path: str, line: int | None) -> str:
    """Key name on the finding's line (e.g. OPENAI_API_KEY), or '' if unreadable."""
    if not line:
        return ""
    try:
        text = Path(path).read_text(errors="replace").splitlines()[line - 1]
    except (OSError, IndexError):
        return ""
    m = _SLOT.search(text)
    return m.group(1) if m else ""


def run_scan(roots: list[str], salt: str, global_configs: bool = True) -> list[FindingRecord]:
    """Scan every root. Engine errors propagate so callers never mark findings gone on a failed scan."""
    out: dict[tuple[str, str, str], FindingRecord] = {}
    for r in roots:
        root = Path(r).resolve()
        found = scan_codebase(root, salt=salt)
        found += scan_ai_toolchain(root, salt=salt, include_global_configs=global_configs)
        for f in found:
            p = Path(f.source_path)
            path = str(p if p.is_absolute() else (root / p).resolve())
            try:
                score = float(build_lineage(f, root).blast_radius_score)
            except Exception:  # lineage is best-effort; never abort a scan for it
                score = 0.0
            slot = slot_for(path, f.line)
            out.setdefault(
                (f.fingerprint, path, slot),
                FindingRecord(f.fingerprint, f.provider, f.source_kind, path, f.line, slot, f.redacted, score),
            )
    return list(out.values())
