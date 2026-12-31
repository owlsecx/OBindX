from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .presence import denied_notes
from .accepted import load_accepted
from .accepted import apply_accepted
from .presence import path_exists, path_is_dir
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity import __author__, __version__, __website__
from .ansi import C, color
from .context import Audit
from .audit import _origin_from_name, compute_score, run_audit
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .discovery import classify_file, discover
from .findings import PRODUCTS, SEVERITIES, _SEV_COLOR, _SEV_PENALTY, sev_label
from .hardened_templates import TEMPLATES, render_template
from .render import render_report
from .rules import RULES
from .save import offer_clipboard, offer_export, offer_save
from .demo import run_demo
from .ui import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, spinner_run, stamp, table, warn, wrap_print
from .zonefile import audit_zone_file

_LAST: Dict[str, Any] = {"report": None}


def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip("'\"")
    if not raw:
        err("No path given."); return None
    p = Path(raw).expanduser()
    if not path_exists(p):
        err(f"Not found: {p}"); return None
    if must_dir and not path_is_dir(p):
        err(f"Not a directory: {p}"); return None
    return p


def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    for note in denied_notes():
        warn(note)
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _run_and_show(targets: List[Tuple[str, Path]], root: Optional[str], label: str) -> None:
    info(f"Auditing {len(targets)} target(s) offline — no network queries are sent.")
    for _, p in targets:
        why = why_unknown(p)
        if why:
            err(f"Not graded: {p} ({why})")
    targets = [t for t in targets if not why_unknown(t[1])]
    if not targets:
        return
    rep = _without_accepted(spinner_run(lambda: run_audit(targets, root), "auditing"))
    _LAST["report"] = rep
    render_report(rep, CONFIG.get("min_severity", "info"))
    offer_export(rep, label)


def module_bind() -> None:
    print_header("BIND 9 — named.conf Audit")
    hint("Give named.conf or a directory containing it; includes and zone files are followed.")
    p = _ask_path("named.conf path or directory", False)
    if p is None:
        return
    root = ask("Audit root for absolute include paths (blank = none)").strip("'\"") or None
    _run_and_show([("bind", p)], root, "bind")


def module_pdns() -> None:
    print_header("PowerDNS — Authoritative / Recursor Audit")
    p = _ask_path("pdns.conf or recursor.conf path")
    if p is None:
        return
    prod = "recursor" if classify_file(p) == "recursor" else "pdns"
    if confirm(f"Detected {PRODUCTS[prod]} — switch type?", False):
        prod = "pdns" if prod == "recursor" else "recursor"
    _run_and_show([(prod, p)], None, prod)


def module_unbound() -> None:
    print_header("Unbound — unbound.conf Audit")
    p = _ask_path("unbound.conf path")
    if p is not None:
        _run_and_show([("unbound", p)], None, "unbound")


def module_knot() -> None:
    print_header("Knot Resolver — kresd.conf Audit")
    p = _ask_path("kresd.conf path")
    if p is not None:
        _run_and_show([("knot", p)], None, "knot")


def module_zone() -> None:
    print_header("Zone File Analyzer")
    p = _ask_path("Zone file path")
    if p is None:
        return
    why = why_unknown(p)
    if why:
        err(f"Not graded: {p} ({why})")
        return
    origin = ask("Zone origin", _origin_from_name(p))
    a = Audit(None)
    audit_zone_file(a, p, origin, confirm("Is this zone expected to be DNSSEC-signed?", False))
    rep = {"tool": "OBindX", "version": __version__, "generated": stamp(), "root": "",
           "targets": [{"product": "zone", "path": str(p)}], "files": a.files,
           "errors": a.errors, "findings": a.findings, "elapsed": 0.0}
    rep["score"] = compute_score(rep["findings"])
    rep = _without_accepted(rep)
    _LAST["report"] = rep
    render_report(rep, CONFIG.get("min_severity", "info"))
    offer_export(rep, "zone")


def module_discover() -> None:
    print_header("Auto-Discover & Audit")
    hint("Point at '/' for the live system or at an extracted image / backup tree.")
    p = _ask_path("Root directory", True)
    if p is None:
        return
    found = spinner_run(lambda: discover(str(p)), "discovering")
    if not found:
        warn("No DNS server configuration found.")
        return
    section(f"Discovered {len(found)} file(s)")
    table(["Type", "Path"], [[PRODUCTS[pr], str(pp)] for pr, pp in found], max_col=70)
    if confirm("Audit all?", True):
        _run_and_show(found, str(p), "discover")


def print_rules(product: Optional[str] = None) -> None:
    rows = []
    for r in RULES.values():
        if product and r.product != product:
            continue
        rows.append([r.rid, color(r.severity, _SEV_COLOR[r.severity]), r.title, r.cwe, r.mitre])
    table(["Rule", "Severity", "Title", "CWE", "MITRE"], rows, max_col=58)
    print()
    info(f"{len(rows)} rule(s)")


def explain_rule(rid: str) -> bool:
    r = RULES.get(rid.strip().upper())
    if r is None:
        err(f"Unknown rule '{rid}'. Use --list-rules.")
        return False
    print_header(f"{r.rid} — {r.title}")
    print(f"  {color('Product    :', C.DIM)} {PRODUCTS.get(r.product, r.product)}")
    print(f"  {color('Severity   :', C.DIM)} {sev_label(r.severity)}")
    print(f"  {color('CWE        :', C.DIM)} {r.cwe or '-'}")
    print(f"  {color('MITRE      :', C.DIM)} {r.mitre or '-'}")
    section("Description")
    wrap_print(r.description, 4, C.WHITE)
    section("Remediation")
    wrap_print(r.remediation, 4, C.GREEN)
    if r.refs:
        hint(f"Reference: {r.refs}")
    return True


def module_rules() -> None:
    print_header("Rule Catalogue")
    opts = {str(i): PRODUCTS[p] for i, p in enumerate(PRODUCTS, 1)}
    opts["A"] = "All rules"
    ch = menu_choice(opts, "Product")
    if ch is None:
        return
    print()
    print_rules(None if ch == "A" else list(PRODUCTS)[int(ch) - 1])


def module_explain() -> None:
    print_header("Explain Rule")
    rid = ask("Rule ID (e.g. BIND-001)")
    if rid:
        explain_rule(rid)


def module_templates() -> None:
    print_header("Hardened Configuration Templates")
    prods = list(TEMPLATES)
    opts = {str(i): PRODUCTS[p] for i, p in enumerate(prods, 1)}
    ch = menu_choice(opts, "Template")
    if ch is None:
        return
    prod = prods[int(ch) - 1]
    text = render_template(prod)
    print()
    print(color(text, C.GREEN))
    offer_save(text, f"obindx-hardened-{prod}.conf")
    offer_clipboard(text)


def module_demo() -> None:
    rc = run_demo(False)
    if rc:
        warn(f"Self-test exit code {rc}")


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OBindX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "obindx-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if k in ("min_severity", "fail_on"):
                    allowed = SEVERITIES + (["none"] if k == "fail_on" else [])
                    if v not in allowed:
                        raise ValueError("one of " + ", ".join(allowed))
                    nv: Any = v
                elif isinstance(cur, int):
                    nv = int(v)
                    if nv < 0:
                        raise ValueError("must be ≥ 0")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OBindX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Coverage")
    for prod, name in PRODUCTS.items():
        n = sum(1 for r in RULES.values() if r.product == prod)
        print(f"  │ {name:<26} {color('■' * n, C.CYAN)} {n}")
    print()
    section("Scoring")
    for s in SEVERITIES:
        print(f"  │ {sev_label(s)} −{_SEV_PENALTY[s]} per rule (+20% per repeat, max 3)")
    print()
    hint("Any critical finding caps the grade at E; ≥3 high findings cap it at C.")
    hint("OBindX is read-only and offline: it never sends DNS queries.")
    hint("For live reconnaissance use ODNSHunt / ODNSHuntX.")
