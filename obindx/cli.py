from __future__ import annotations

from .ansi import set_no_color

import argparse
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import ansi as ui
from . import __version__, __website__
from .context import Audit
from .audit import _origin_from_name, compute_score, fail_triggered, run_audit
from .configuration import CONFIG
from .discovery import classify_file, discover
from .findings import PRODUCTS, SEVERITIES
from .hardened_templates import TEMPLATES, render_template
from .modules import explain_rule, print_rules
from .render import EXPORTERS, render_report
from .demo import run_demo
from .ui import banner
from .zonefile import audit_zone_file

_EPILOG = """examples:
  OBindX --bind /etc/bind/named.conf               audit BIND (+includes, zones)
  OBindX --bind /etc/bind --min-severity medium
  OBindX --pdns /etc/powerdns/pdns.conf --recursor /etc/powerdns/recursor.conf
  OBindX --unbound /etc/unbound/unbound.conf --knot /etc/knot-resolver/kresd.conf
  OBindX --zone db.example.com --origin example.com --signed
  OBindX --root /mnt/image                         discover under an image tree
  OBindX --scan --format sarif -o dns.sarif --fail-on high
  OBindX --list-rules --product unbound
  OBindX --explain BIND-001
  OBindX --template bind
  OBindX --demo                                    self-test (exit 3 on miss)

exit codes: 0 ok, 1 error, 2 --fail-on threshold hit, 3 self-test failed
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OBindX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OBindX — offline BIND / PowerDNS / Unbound / Knot Resolver "
                    "configuration auditor (read-only, never queries DNS).")
    g = parser.add_argument_group("targets")
    g.add_argument("--bind", action="append", metavar="FILE|DIR", default=[],
                   help="BIND named.conf file or directory (repeatable)")
    g.add_argument("--pdns", action="append", metavar="FILE", default=[],
                   help="PowerDNS pdns.conf (recursor.conf auto-detected)")
    g.add_argument("--recursor", action="append", metavar="FILE", default=[],
                   help="PowerDNS Recursor recursor.conf")
    g.add_argument("--unbound", action="append", metavar="FILE", default=[],
                   help="Unbound unbound.conf")
    g.add_argument("--knot", action="append", metavar="FILE", default=[],
                   help="Knot Resolver kresd.conf")
    g.add_argument("--zone", action="append", metavar="FILE", default=[],
                   help="standalone zone file")
    g.add_argument("--origin", metavar="NAME", help="origin for --zone (default from file name)")
    g.add_argument("--signed", action="store_true", help="--zone is expected to be DNSSEC-signed")
    g.add_argument("--root", metavar="DIR",
                   help="audit root: resolve absolute paths inside it and auto-discover")
    g.add_argument("--scan", action="store_true", help="auto-discover on the live system (root /)")
    o = parser.add_argument_group("output")
    o.add_argument("--min-severity", choices=SEVERITIES, default=None,
                   help="hide findings below this severity")
    o.add_argument("--fail-on", choices=SEVERITIES + ["none"], default=None,
                   help="exit 2 if any finding at/above this severity")
    o.add_argument("--format", choices=["text"] + list(EXPORTERS), default="text",
                   help="output format (default coloured text)")
    o.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    o.add_argument("--brief", action="store_true", help="omit remediation lines in text output")
    o.add_argument("--score-only", action="store_true", help="print only score and grade")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    i = parser.add_argument_group("info")
    i.add_argument("--list-rules", action="store_true", help="print rule catalogue")
    i.add_argument("--product", choices=list(PRODUCTS), help="filter --list-rules")
    i.add_argument("--explain", metavar="RULE", help="explain one rule")
    i.add_argument("--template", choices=list(TEMPLATES), help="print hardened template")
    i.add_argument("--demo", action="store_true", help="run built-in self-test")
    i.add_argument("--version", action="version",
                   version=f"OBindX {__version__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")

    if args.list_rules:
        print_rules(args.product)
        return 0
    if args.explain:
        return 0 if explain_rule(args.explain) else 1
    if args.template:
        return _emit(render_template(args.template), args.output)
    if args.demo:
        return run_demo(False)

    targets: List[Tuple[str, Path]] = []
    for b in args.bind:
        targets.append(("bind", Path(b).expanduser()))
    for f in args.pdns:
        p = Path(f).expanduser()
        targets.append(("recursor" if p.exists() and classify_file(p) == "recursor" else "pdns", p))
    for f in args.recursor:
        targets.append(("recursor", Path(f).expanduser()))
    for f in args.unbound:
        targets.append(("unbound", Path(f).expanduser()))
    for f in args.knot:
        targets.append(("knot", Path(f).expanduser()))
    root = args.root
    if args.scan and not root:
        root = "/"
    discovered = False
    if root and not targets:
        if not Path(root).is_dir():
            print(f"[ERROR] root is not a directory: {root}", file=sys.stderr)
            return 1
        targets = discover(root)
        discovered = True
    if not targets and not args.zone:
        parser.print_help()
        return 1
    origins: Dict[str, str] = {}
    for zf in args.zone:
        p = Path(zf).expanduser()
        targets.append(("zone", p))
        if args.origin:
            origins[str(p)] = args.origin

    if discovered and not targets:
        rep = run_audit([], root)
    elif args.signed and args.zone:
        a = Audit(root)
        for zf in args.zone:
            p = Path(zf).expanduser()
            audit_zone_file(a, p, args.origin or _origin_from_name(p), True)
        rest = [t for t in targets if t[0] != "zone"]
        rep = run_audit(rest, root) if rest else run_audit([], root)
        rep["findings"] = [f for f in rep["findings"] if f["rule"] != "GEN-003"] + a.findings
        rep["files"] += a.files
        rep["score"] = compute_score(rep["findings"])
    else:
        rep = run_audit(targets, root, origins)

    if args.score_only:
        sc = rep["score"]
        print(f"{sc['score']} {sc['grade']} " + " ".join(f"{k}={v}" for k, v in sc["counts"].items()))
    elif args.format == "text" and not args.output:
        banner() if not ui._NO_COLOR else None
        render_report(rep, min_sev, verbose=not args.brief)
    else:
        fmt = "txt" if args.format == "text" else args.format
        rc = _emit(EXPORTERS[fmt][0](rep, min_sev), args.output)
        if rc:
            return rc
    if fail_triggered(rep, fail_on):
        print(f"[FAIL] findings at or above '{fail_on}' present", file=sys.stderr)
        return 2
    return 0
