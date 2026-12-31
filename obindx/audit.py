from __future__ import annotations

from .presence import path_exists
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity import __version__
from .ansi import C
from .context import Audit
from .bind9 import audit_bind
from .discovery import expand_bind_target
from .findings import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .knot import audit_knot
from .powerdns import audit_pdns, audit_recursor
from .ui import stamp
from .unbound import audit_unbound
from .zonefile import audit_zone_file

def run_audit(targets: List[Tuple[str, Path]], root: Optional[str] = None,
              zone_origins: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Run every requested auditor and return a report dict."""
    a = Audit(root)
    t0 = time.time()
    products: List[str] = []
    for prod, p in targets:
        if not path_exists(p):
            a.add("GEN-002", p, 0, "file not found")
            continue
        try:
            if prod == "bind":
                for f in expand_bind_target(p):
                    audit_bind(a, f)
            elif prod == "pdns":
                audit_pdns(a, p)
            elif prod == "recursor":
                audit_recursor(a, p)
            elif prod == "unbound":
                audit_unbound(a, p)
            elif prod == "knot":
                audit_knot(a, p)
            elif prod == "zone":
                origin = (zone_origins or {}).get(str(p)) or _origin_from_name(p)
                audit_zone_file(a, p, origin)
            products.append(prod)
        except Exception as e:  # defensive: never crash a whole run on one file
            a.add("GEN-002", p, 0, f"internal error: {type(e).__name__}: {e}")
            a.errors.append(f"{p}: {e}")
    if not targets:
        a.add("GEN-003", root or "", 0, "no configuration files discovered")
    report = {
        "tool": "OBindX", "version": __version__, "generated": stamp(),
        "root": str(a.root) if a.root else "",
        "targets": [{"product": pr, "path": str(pp)} for pr, pp in targets],
        "files": a.files, "errors": a.errors,
        "findings": sorted(a.findings, key=lambda f: (-_SEV_RANK[f["severity"]], f["rule"],
                                                       f["file"], f["line"])),
        "elapsed": round(time.time() - t0, 3),
    }
    report["score"] = compute_score(report["findings"])
    return report


def _origin_from_name(p: Path) -> str:
    n = p.name
    for pre in ("db.", "zone."):
        if n.startswith(pre):
            n = n[len(pre):]
    for suf in (".zone", ".db", ".signed", ".hosts"):
        if n.endswith(suf):
            n = n[: -len(suf)]
    return n or "."


def _letter(score: float) -> str:
    for thr, g in ((97, "A+"), (90, "A"), (80, "B"), (70, "C"), (60, "D"), (45, "E")):
        if score >= thr:
            return g
    return "F"


def grade_color(g: str) -> str:
    return {"A+": C.GREEN, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)


def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """100 minus per-rule penalties (repeat hits add a small extra, capped)."""
    per_rule: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        per_rule.setdefault(f["rule"], []).append(f)
    penalty = 0.0
    by_prod: Dict[str, float] = {}
    for rid, hits in per_rule.items():
        sev = hits[0]["severity"]
        p = _SEV_PENALTY.get(sev, 0) + min(len(hits) - 1, 3) * (_SEV_PENALTY.get(sev, 0) / 5.0)
        penalty += p
        by_prod[hits[0]["product"]] = by_prod.get(hits[0]["product"], 0.0) + p
    score = max(0.0, 100.0 - penalty)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    g = _letter(score)
    if counts["critical"] and g in ("A+", "A", "B", "C", "D"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B"):
        g = "C"
    elif counts["high"] and g == "A+":
        g = "A"
    return {"score": round(score, 1), "grade": g, "counts": counts,
            "by_product": {k: round(max(0.0, 100 - v), 1) for k, v in by_prod.items()}}


def filter_findings(findings: List[Dict[str, Any]], min_sev: str) -> List[Dict[str, Any]]:
    return [f for f in findings if sev_at_least(f["severity"], min_sev)]


def fail_triggered(report: Dict[str, Any], fail_on: str) -> bool:
    if not fail_on or fail_on == "none":
        return False
    return any(sev_at_least(f["severity"], fail_on) for f in report["findings"])
