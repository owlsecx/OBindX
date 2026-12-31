from __future__ import annotations

from .presence import path_is_dir
import re
from pathlib import Path
from typing import Dict, List, Tuple

from .context import Audit, is_any_net, is_loopback, mode_str, read_text, world_readable, world_writable
from .configuration import CONFIG
from .powerdns import _no, _yes
from .ui import section

class UnboundConf:
    """unbound.conf: sections → key → list of (value, line, file)."""

    def __init__(self, audit: Audit, path: Path) -> None:
        self.audit = audit
        self.path = path
        self.sections: Dict[str, Dict[str, List[Tuple[str, int, str]]]] = {}
        self.files: List[Path] = []
        self._load(path, 0, "server")

    def _load(self, path: Path, depth: int, section: str) -> str:
        if depth > int(CONFIG.get("max_depth", 8)) or not self.audit.track(path, "unbound"):
            return section
        text = read_text(path)
        if text is None:
            self.audit.add("GEN-002", path, 0, "unreadable or too large")
            return section
        self.files.append(path)
        for ln, raw in enumerate(text.splitlines(), 1):
            line = raw
            q = False
            for i, ch in enumerate(raw):
                if ch == '"':
                    q = not q
                elif ch == "#" and not q:
                    line = raw[:i]
                    break
            line = line.strip()
            if not line:
                continue
            m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
            if not m:
                continue
            key, val = m.group(1).lower(), m.group(2).strip()
            if key in ("include", "include-toplevel"):
                pattern = val.strip('"')
                base = self.audit.resolve(pattern, path.parent) if "*" not in pattern else None
                targets: List[Path] = []
                if base is not None:
                    targets = [base]
                elif "*" in pattern:
                    pp = Path(pattern)
                    pdir = self.audit.resolve(str(pp.parent), path.parent)
                    if pdir is not None and path_is_dir(pdir):
                        targets = sorted(pdir.glob(pp.name))
                for t in targets:
                    section = self._load(t, depth + 1, section if key == "include" else "server")
                continue
            if not val:
                section = key
                self.sections.setdefault(section, {})
                continue
            self.sections.setdefault(section, {}).setdefault(key, []).append(
                (val.strip('"'), ln, str(path)))
        return section

    def get(self, section: str, key: str) -> List[Tuple[str, int, str]]:
        return self.sections.get(section, {}).get(key, [])

    def last(self, section: str, key: str, default: str = "") -> str:
        v = self.get(section, key)
        return v[-1][0] if v else default


_HARDEN_OPTS = ["harden-glue", "harden-dnssec-stripped", "harden-below-nxdomain",
                "harden-referral-path", "harden-algo-downgrade", "harden-large-queries",
                "harden-short-bufsize", "harden-unknown-additional"]


def audit_unbound(audit: Audit, path: Path) -> UnboundConf:
    uc = UnboundConf(audit, path)
    first = (str(path), 0)

    def loc(section: str, key: str) -> Tuple[str, int]:
        v = uc.get(section, key)
        return (v[-1][2], v[-1][1]) if v else first

    def add(rid: str, section: str, key: str, ev: str = "") -> None:
        f, ln = loc(section, key)
        audit.add(rid, f, ln, ev or f"{key}: {uc.last(section, key, '(not set)')}")

    S = "server"
    for v, ln, f in uc.get(S, "interface"):
        if is_any_net(v.split("@")[0]):
            audit.add("UNB-001", f, ln, f"interface: {v}")
    for v, ln, f in uc.get(S, "access-control"):
        parts = v.split()
        if len(parts) >= 2 and is_any_net(parts[0]) and parts[1].lower() in (
                "allow", "allow_snoop", "allow_setrd", "allow_cookie"):
            audit.add("UNB-002", f, ln, f"access-control: {v}")
    off = [k for k in _HARDEN_OPTS if _no(uc.last(S, k, "yes"))]
    for k in off:
        add("UNB-003", S, k)
    if _no(uc.last(S, "qname-minimisation", "yes")) or _no(uc.last(S, "qname-minimization", "yes")):
        add("UNB-004", S, "qname-minimisation" if uc.get(S, "qname-minimisation") else "qname-minimization")
    if _no(uc.last(S, "aggressive-nsec", "yes")):
        add("UNB-005", S, "aggressive-nsec")
    if _yes(uc.last(S, "val-permissive-mode", "no")):
        add("UNB-006", S, "val-permissive-mode")
    R = "remote-control"
    if _yes(uc.last(R, "control-enable", "no")):
        ifs = [v for v, _, _ in uc.get(R, "control-interface")] or ["127.0.0.1"]
        unix_only = all(i.startswith("/") for i in ifs)
        if any(not is_loopback(i) for i in ifs):
            add("UNB-008", R, "control-interface", "control-interface: " + ", ".join(ifs))
        if _no(uc.last(R, "control-use-cert", "yes")) and not unix_only:
            add("UNB-007", R, "control-use-cert")
        for k in ("control-key-file", "server-key-file"):
            kv = uc.last(R, k, "")
            if kv:
                kp = audit.resolve(kv, path.parent)
                if kp is not None and world_readable(kp) and CONFIG.get("check_perms", True):
                    audit.add("UNB-015", kp, 0, f"{k} mode {mode_str(kp)}")
    for k in ("hide-identity", "hide-version"):
        if not _yes(uc.last(S, k, "no")):
            add("UNB-009", S, k)
    anchors = any(uc.get(S, k) for k in ("auto-trust-anchor-file", "trust-anchor-file",
                                          "trust-anchor", "trusted-keys-file"))
    mc = uc.last(S, "module-config", "validator iterator")
    if not anchors or "validator" not in mc:
        add("UNB-010", S, "module-config" if "validator" not in mc else "auto-trust-anchor-file",
            f"module-config: {mc}; trust anchor {'set' if anchors else 'missing'}")
    if not _yes(uc.last(S, "deny-any", "no")):
        add("UNB-011", S, "deny-any")
    if uc.get(S, "username") and uc.last(S, "username") == "":
        add("UNB-012", S, "username", 'username: ""')
    if uc.get(S, "chroot") and uc.last(S, "chroot") == "":
        add("UNB-012", S, "chroot", 'chroot: ""')
    if not uc.get(S, "private-address"):
        add("UNB-013", S, "private-address", "no private-address entries")
    if not (uc.get(S, "ratelimit") or uc.get(S, "ip-ratelimit")):
        add("UNB-014", S, "ratelimit", "no ratelimit / ip-ratelimit")
    for f in uc.files:
        if world_writable(f):
            audit.add("GEN-001", f, 0, f"mode {mode_str(f)}")
    return uc
