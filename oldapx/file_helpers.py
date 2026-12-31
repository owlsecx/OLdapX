from __future__ import annotations

import re
import stat
from pathlib import Path
from typing import Optional

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# FILE HELPERS
# ═══════════════════════════════════════════════════════════════


def read_text(path: Path) -> Optional[str]:
    """Read a file tolerantly; returns None when unreadable or too big."""
    try:
        if not path.is_file():
            return None
        limit = int(CONFIG.get("max_file_mb", 20)) * 1024 * 1024
        if path.stat().st_size > limit:
            return None
        data = path.read_bytes()
    except (OSError, ValueError):
        return None
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="replace")

def file_mode(path: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None

def world_readable(path: Path) -> bool:
    m = file_mode(path)
    return bool(m is not None and m & stat.S_IROTH)

def group_or_world_readable(path: Path) -> bool:
    m = file_mode(path)
    return bool(m is not None and m & (stat.S_IROTH | stat.S_IRGRP))

def mask(value: str, keep: int = 2) -> str:
    """Mask a secret for display unless masking is disabled."""
    v = re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(value))
    if not CONFIG.get("mask_secrets", True):
        return v
    if len(v) <= keep:
        return "*" * len(v)
    return v[:keep] + "*" * min(12, max(3, len(v) - keep))

def short(s: str, n: int = 120) -> str:
    s = re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", re.sub(r"\s+", " ", str(s))).strip()
    return s if len(s) <= n else s[:n - 1] + "…"
