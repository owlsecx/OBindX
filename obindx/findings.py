from __future__ import annotations

from typing import Dict, List

from .ansi import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]


_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


_SEV_PENALTY: Dict[str, int] = {
    "critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0,
}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}


_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]",
}


_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note",
}


PRODUCTS: Dict[str, str] = {
    "bind":     "BIND 9 (named.conf)",
    "zone":     "DNS zone files",
    "pdns":     "PowerDNS Authoritative",
    "recursor": "PowerDNS Recursor",
    "unbound":  "Unbound",
    "knot":     "Knot Resolver",
    "generic":  "Generic / filesystem",
}


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


def sev_at_least(sev: str, minimum: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(minimum, 0)
