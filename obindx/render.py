from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
import csv
import hashlib
import io
import json
import re
import textwrap
from pathlib import Path
from typing import Any, Dict

from .identity import __version__, __website__
from .ansi import C, color
from .audit import filter_findings, grade_color
from .findings import PRODUCTS, SEVERITIES, _SARIF_LEVEL, _SEV_COLOR, _SEV_RANK, sev_label
from .rules import RULES
from .ui import ok, section, table, wrap_print

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * score / 100.0))
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)


def _short(path: str, keep: int = 2) -> str:
    parts = Path(path).parts
    return str(Path(*parts[-keep:])) if len(parts) > keep else path


def render_files(report: Dict[str, Any]) -> None:
    section(f"Files audited ({len(report['files'])})")
    if not report["files"]:
        print(f"  │ {color('none', C.DIM)}")
        return
    rows = [[PRODUCTS.get(f["product"], f["product"]), f["mode"], f["path"]] for f in report["files"]]
    table(["Type", "Mode", "Path"], rows, max_col=70)


def render_findings(report: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    fs = filter_findings(report["findings"], min_sev)
    section(f"Findings ({len(fs)} at ≥ {min_sev})")
    if not fs:
        ok("No findings at this severity threshold.")
        return
    cur_prod = ""
    for f in sorted(fs, key=lambda x: (x["product"], -_SEV_RANK[x["severity"]], x["rule"])):
        if f["product"] != cur_prod:
            cur_prod = f["product"]
            print()
            print(color(f"  ■ {PRODUCTS.get(cur_prod, cur_prod)}", C.MAGENTA + C.BOLD))
        loc = _short(f["file"]) + (f":{f['line']}" if f["line"] else "")
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.CYAN)}  {color(f['title'], C.WHITE)}")
        print(f"      {color('at', C.DIM)} {color(loc, C.BLUE)}"
              + (f"   {color(f['cwe'], C.DIM)}" if f["cwe"] else "")
              + (f" {color(f['mitre'], C.DIM)}" if f["mitre"] else ""))
        if f["evidence"]:
            print(f"      {color('›', C.DIM)} {color(f['evidence'][:150], C.YELLOW)}")
        if verbose:
            wrap_print("Fix: " + f["remediation"], indent=6, clr=C.GREEN)


def render_summary(report: Dict[str, Any]) -> None:
    sc = report["score"]
    section("Summary")
    g = sc["grade"]
    print(f"  │ Score  {score_bar(sc['score'])} {color(str(sc['score']), C.BOLD)}/100   "
          f"Grade {color(g, grade_color(g) + C.BOLD)}")
    cnt = sc["counts"]
    print("  │ " + "  ".join(color(f"{s.upper()} {cnt[s]}", _SEV_COLOR[s]) for s in SEVERITIES))
    if sc["by_product"]:
        for prod, v in sorted(sc["by_product"].items()):
            print(f"  │ {PRODUCTS.get(prod, prod):<26} {score_bar(v, 14)} {v}")
    nfiles, secs = len(report["files"]), report["elapsed"]
    print(f"  │ {color(f'{nfiles} file(s) audited in {secs}s', C.DIM)}")


def render_report(report: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    render_files(report)
    render_findings(report, min_sev, verbose)
    render_summary(report)
    top = [f for f in report["findings"] if f["severity"] in ("critical", "high")][:5]
    if top:
        section("Top priorities")
        for f in top:
            print(f"  │ {sev_label(f['severity'])} {f['rule']} {f['title']}")
    print(accepted_text(report), end="")


def report_to_txt(report: Dict[str, Any], min_sev: str = "info") -> str:
    out = io.StringIO()
    sc = report["score"]
    out.write(f"OBindX v{__version__} — Offline DNS Server Configuration Audit\n")
    out.write(f"Generated : {report['generated']}\n")
    if report.get("root"):
        out.write(f"Root      : {report['root']}\n")
    out.write(f"Score     : {sc['score']}/100  Grade {sc['grade']}\n")
    out.write("Counts    : " + ", ".join(f"{k}={v}" for k, v in sc["counts"].items()) + "\n")
    out.write("=" * 72 + "\n\nFILES\n")
    for f in report["files"]:
        out.write(f"  [{f['product']:<8}] {f['mode']}  {f['path']}\n")
    fs = filter_findings(report["findings"], min_sev)
    out.write(f"\nFINDINGS ({len(fs)})\n")
    for f in fs:
        loc = f["file"] + (f":{f['line']}" if f["line"] else "")
        out.write("-" * 72 + "\n")
        out.write(f"[{f['severity'].upper()}] {f['rule']} {f['title']}\n")
        out.write(f"  Location   : {loc}\n")
        out.write(f"  Mapping    : {f['cwe']} {f['mitre']}\n")
        if f["evidence"]:
            out.write(f"  Evidence   : {f['evidence']}\n")
        out.write(textwrap.fill(f["detail"], 70, initial_indent="  Detail     : ",
                                subsequent_indent=" " * 15) + "\n")
        out.write(textwrap.fill(f["remediation"], 70, initial_indent="  Remediation: ",
                                subsequent_indent=" " * 15) + "\n")
    out.write("\n— owlsec.org\n")
    return out.getvalue() + accepted_text(report)


def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def report_to_md(report: Dict[str, Any], min_sev: str = "info") -> str:
    sc = report["score"]
    lines = [f"# OBindX DNS Configuration Audit", "",
             f"*Generated {report['generated']} by OBindX v{__version__}*", "",
             f"**Score:** {sc['score']}/100 — **Grade {sc['grade']}**", "",
             "| Severity | Count |", "|---|---|"]
    for k, v in sc["counts"].items():
        lines.append(f"| {k} | {v} |")
    lines += ["", "## Files", "", "| Type | Mode | Path |", "|---|---|---|"]
    for f in report["files"]:
        lines.append(f"| {f['product']} | `{f['mode']}` | `{_md_escape(f['path'])}` |")
    fs = filter_findings(report["findings"], min_sev)
    lines += ["", f"## Findings ({len(fs)})", "",
              "| Sev | Rule | Title | Location | CWE | MITRE |", "|---|---|---|---|---|---|"]
    for f in fs:
        loc = _md_escape(_short(f["file"], 3) + (f":{f['line']}" if f["line"] else ""))
        lines.append(f"| {f['severity']} | {f['rule']} | {_md_escape(f['title'])} | `{loc}` | "
                     f"{f['cwe']} | {f['mitre']} |")
    lines += ["", "## Details", ""]
    for f in fs:
        lines.append(f"### {f['rule']} — {_md_escape(f['title'])} ({f['severity']})")
        lines.append("")
        if f["evidence"]:
            lines.append(f"- **Evidence:** `{_md_escape(f['evidence'])}`")
        lines.append(f"- **Detail:** {_md_escape(f['detail'])}")
        lines.append(f"- **Remediation:** {_md_escape(f['remediation'])}")
        lines.append("")
    return "\n".join(lines) + "\n" + accepted_text(report, "md")


def report_to_json(report: Dict[str, Any], min_sev: str = "info") -> str:
    r = dict(report)
    r["findings"] = filter_findings(report["findings"], min_sev)
    return json.dumps(r, indent=2, ensure_ascii=False)


def report_to_csv(report: Dict[str, Any], min_sev: str = "info") -> str:
    buf = io.StringIO()
    cols = ["severity", "rule", "product", "title", "file", "line", "evidence",
            "cwe", "mitre", "remediation"]
    w = csv.writer(buf)
    w.writerow(cols)
    for f in filter_findings(report["findings"], min_sev):
        w.writerow([f[c] for c in cols])
    return buf.getvalue()


def _sarif_uri(path: str, root: str) -> str:
    try:
        if root and Path(path).resolve().is_relative_to(Path(root)):
            return Path(path).resolve().relative_to(Path(root)).as_posix()
    except (OSError, ValueError, AttributeError):
        pass
    return Path(path).as_posix()


def report_to_sarif(report: Dict[str, Any], min_sev: str = "info") -> str:
    fs = filter_findings(report["findings"], min_sev)
    used = sorted({f["rule"] for f in fs})
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", r.title.title())[:60],
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {"text": r.remediation},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]},
            "properties": {"security-severity": {"critical": "9.5", "high": "7.5",
                                                 "medium": "5.0", "low": "3.0",
                                                 "info": "0.0"}[r.severity],
                           "tags": [t for t in ("security", r.cwe, r.mitre, r.product) if t]},
        })
    results = []
    for f in fs:
        loc: Dict[str, Any] = {"physicalLocation": {
            "artifactLocation": {"uri": _sarif_uri(f["file"], report.get("root", ""))}}}
        if f["line"]:
            loc["physicalLocation"]["region"] = {"startLine": f["line"]}
        results.append({
            "ruleId": f["rule"], "ruleIndex": used.index(f["rule"]),
            "level": _SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['title']}: {f['evidence']}" if f["evidence"] else f["title"]},
            "locations": [loc],
            "partialFingerprints": {"obindx/v1": hashlib.sha256(
                f"{f['rule']}|{f['file']}|{f['line']}|{f['evidence']}".encode()).hexdigest()[:32]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "OBindX", "version": __version__,
                                      "informationUri": f"https://{__website__}",
                                      "rules": rules}},
                  "results": results}],
    }
    return json.dumps(sarif, indent=2)


EXPORTERS = {"txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
             "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
             "sarif": (report_to_sarif, ".sarif"),
    "html": (report_to_html, ".html"),
}
