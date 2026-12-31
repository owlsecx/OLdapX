from __future__ import annotations

from typing import Dict, List, Optional

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]
_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SEV_PENALTY: Dict[str, int] = {"critical": 30, "high": 15, "medium": 7, "low": 3, "info": 0}
_SEV_COLOR: Dict[str, str] = {
    "critical": C.BG_RED + C.WHITE + C.BOLD, "high": C.RED + C.BOLD,
    "medium": C.ORANGE, "low": C.YELLOW, "info": C.BLUE,
}
_SARIF_LEVEL: Dict[str, str] = {"critical": "error", "high": "error", "medium": "warning", "low": "note",
                                "info": "note"}

def sev_rank(sev: str) -> int:
    return _SEV_RANK.get(str(sev).lower(), 0)

def sev_label(sev: str) -> str:
    s = str(sev).lower()
    return color(f"[{s.upper():<8}]", _SEV_COLOR.get(s, C.WHITE))

def norm_sev(s: Optional[str], default: str = "info") -> str:
    if not s:
        return default
    s = s.strip().lower()
    aliases = {"crit": "critical", "hi": "high", "med": "medium", "moderate": "medium",
               "lo": "low", "informational": "info", "note": "info"}
    s = aliases.get(s, s)
    return s if s in _SEV_RANK else default
