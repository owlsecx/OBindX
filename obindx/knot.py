from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .context import Audit, is_any_net, is_loopback, mode_str, read_text, world_writable

def strip_lua_comments(text: str) -> str:
    """Remove --[[ ]] block and -- line comments while keeping line numbers."""
    def _blk(m: "re.Match[str]") -> str:
        return "\n" * m.group(0).count("\n")
    text = re.sub(r"--\[(=*)\[.*?\]\1\]", _blk, text, flags=re.S)
    out = []
    for line in text.split("\n"):
        q: Optional[str] = None
        cut = len(line)
        for i, ch in enumerate(line):
            if q:
                if ch == q and line[i - 1] != "\\":
                    q = None
            elif ch in "'\"":
                q = ch
            elif ch == "-" and line[i:i + 2] == "--":
                cut = i
                break
        out.append(line[:cut])
    return "\n".join(out)


def _lua_calls(text: str, fname: str) -> List[Tuple[str, int]]:
    """Return argument strings of every call fname(...) with balanced parentheses."""
    res: List[Tuple[str, int]] = []
    for m in re.finditer(re.escape(fname) + r"\s*\(", text):
        i, depth = m.end(), 1
        while i < len(text) and depth:
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
            i += 1
        res.append((text[m.end():i - 1], text.count("\n", 0, m.start()) + 1))
    return res


def _lua_strings(s: str) -> List[str]:
    return [a or b for a, b in re.findall(r"'([^']*)'|\"([^\"]*)\"", s)]


def audit_knot(audit: Audit, path: Path) -> Dict[str, Any]:
    if not audit.track(path, "knot"):
        return {}
    raw = read_text(path)
    if raw is None:
        audit.add("GEN-002", path, 0, "unreadable or too large")
        return {}
    text = strip_lua_comments(raw)
    lines = raw.splitlines()

    def ev(ln: int) -> str:
        return lines[ln - 1].strip() if 0 < ln <= len(lines) else ""

    public = False
    wild = False
    listens = _lua_calls(text, "net.listen")
    for args, ln in listens:
        strs = _lua_strings(args)
        first = args.split(",")[0].strip()
        addrs = strs[:1] if first.startswith(("'", '"', "{")) else []
        if first.startswith("{"):
            addrs = [s for s in strs if re.match(r"^[0-9a-fA-F:.\[\]]+$", s)]
        iface = first.startswith("net.") and not first.startswith("net.lo")
        is_pub = iface or any(is_any_net(a) or not is_loopback(a) for a in addrs)
        is_wild = iface or any(is_any_net(a) for a in addrs)
        mgmt = "webmgmt" in args or "'http'" in args
        if is_wild:
            wild = True
            audit.add("KRES-001", path, ln, ev(ln))
        if mgmt and is_pub:
            audit.add("KRES-004", path, ln, ev(ln))
        elif is_pub:
            public = True
    for args, ln in _lua_calls(text, "http.config"):
        if re.search(r"host\s*=\s*['\"](0\.0\.0\.0|::)['\"]", args):
            audit.add("KRES-004", path, ln, ev(ln))
    views = _lua_calls(text, "view:addr")
    deny = False
    for args, ln in views:
        s = _lua_strings(args)
        if s and is_any_net(s[0]):
            if re.search(r"policy\.(DENY|REFUSE|DROP)", args):
                deny = True
            elif "policy.PASS" in args or "policy.all(policy.PASS" in args:
                audit.add("KRES-002", path, ln, ev(ln))
    if public and not deny:
        ln = listens[0][1] if listens else 0
        audit.add("KRES-002", path, ln, "public net.listen without view:addr deny-all")
    for pat in (r"trust_anchors\.remove\s*\(\s*['\"]\.['\"]", r"trust_anchors\.off",
                r"trust_anchors\s*=\s*nil", r"modules\.unload\s*\(\s*['\"]validate['\"]",
                r"DNSSEC_CD", r"policy\.FLAGS\s*\(\s*['\"]DNSSEC_CD"):
        for m in re.finditer(pat, text):
            ln = text.count("\n", 0, m.start()) + 1
            audit.add("KRES-003", path, ln, ev(ln))
    for m in re.finditer(r"policy\.(FORWARD|STUB)\s*\(", text):
        ln = text.count("\n", 0, m.start()) + 1
        audit.add("KRES-005", path, ln, ev(ln))
    if wild and not re.search(r"rrl|ratelimit|rate_limit|rate-limiting", text, re.I):
        audit.add("KRES-006", path, listens[0][1] if listens else 0, "wildcard listener, no rate limiting")
    if world_writable(path):
        audit.add("GEN-001", path, 0, f"mode {mode_str(path)}")
    return {"listen": len(listens), "views": len(views), "public": public}
