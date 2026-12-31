from __future__ import annotations

from .presence import path_is_dir, path_is_file
import os
import re
from pathlib import Path
from typing import Dict, List, Tuple

from .context import read_text

_KNOWN_PATHS: Dict[str, List[str]] = {
    "bind": ["etc/bind/named.conf", "etc/named.conf", "etc/named/named.conf",
             "etc/namedb/named.conf", "usr/local/etc/namedb/named.conf",
             "var/named/chroot/etc/named.conf", "opt/bind/etc/named.conf"],
    "pdns": ["etc/powerdns/pdns.conf", "etc/pdns/pdns.conf", "usr/local/etc/pdns.conf",
             "usr/local/etc/pdns/pdns.conf"],
    "recursor": ["etc/powerdns/recursor.conf", "etc/pdns-recursor/recursor.conf",
                 "etc/pdns/recursor.conf", "usr/local/etc/pdns-recursor/recursor.conf"],
    "unbound": ["etc/unbound/unbound.conf", "usr/local/etc/unbound/unbound.conf",
                "var/unbound/etc/unbound.conf"],
    "knot": ["etc/knot-resolver/kresd.conf", "etc/kresd/kresd.conf",
             "usr/local/etc/knot-resolver/kresd.conf"],
}


_BASENAMES: Dict[str, str] = {
    "named.conf": "bind", "pdns.conf": "pdns", "recursor.conf": "recursor",
    "unbound.conf": "unbound", "kresd.conf": "knot",
}


_SKIP_DIRS = {"proc", "sys", "dev", "run", "tmp", "snap", "lost+found", "node_modules",
              ".git", "__pycache__", "boot", "media", "mnt",
              "tmpfiles.d", "sysusers.d"}


def discover(root: str, max_depth: int = 7) -> List[Tuple[str, Path]]:
    """Find DNS server configs under root (known locations + bounded walk)."""
    base = Path(root).expanduser()
    found: List[Tuple[str, Path]] = []
    seen: set = set()

    def push(prod: str, p: Path) -> None:
        try:
            k = str(p.resolve())
        except OSError:
            k = str(p)
        if k not in seen and path_is_file(p):
            seen.add(k)
            found.append((prod, p))

    for prod, rels in _KNOWN_PATHS.items():
        for rel in rels:
            push(prod, base / rel)
    walk_roots = [base]
    if str(base.resolve()) == "/":
        walk_roots = [base / d for d in ("etc", "usr/local/etc", "opt", "srv", "var/named",
                                         "var/lib/named")]
    for wr in walk_roots:
        if not path_is_dir(wr):
            continue
        start_depth = len(wr.parts)
        for dirpath, dirnames, filenames in os.walk(wr, followlinks=False):
            d = Path(dirpath)
            if len(d.parts) - start_depth >= max_depth:
                dirnames[:] = []
            dirnames[:] = [x for x in dirnames if x not in _SKIP_DIRS]
            for fn in filenames:
                if fn in _BASENAMES:
                    push(_BASENAMES[fn], d / fn)
            if len(found) > 200:
                break
    return found


def classify_file(path: Path) -> str:
    """Guess the server type of an arbitrary config file."""
    n = path.name.lower()
    if n in _BASENAMES:
        return _BASENAMES[n]
    if n.startswith("named"):
        return "bind"
    if "recursor" in n:
        return "recursor"
    if "pdns" in n or "powerdns" in str(path.parent).lower():
        return "pdns"
    if "unbound" in n:
        return "unbound"
    if "kres" in n or n.endswith(".lua"):
        return "knot"
    if n.startswith("db.") or n.endswith((".zone", ".db")):
        return "zone"
    text = read_text(path) or ""
    head = text[:4000]
    if re.search(r"^\s*server:\s*$", head, re.M):
        return "unbound"
    if "net.listen" in head or "modules.load" in head:
        return "knot"
    if re.search(r"^\s*(options|zone|acl|view)\s+.*\{", head, re.M):
        return "bind"
    if re.search(r"^\s*(launch|api-key|allow-axfr-ips)\s*=", head, re.M):
        return "pdns"
    if re.search(r"^\s*allow-from\s*=", head, re.M):
        return "recursor"
    if re.search(r"\bIN\s+SOA\b", head):
        return "zone"
    return "bind"


def expand_bind_target(p: Path) -> List[Path]:
    if path_is_dir(p):
        main = p / "named.conf"
        if path_is_file(main):
            return [main]
        return sorted(x for x in p.glob("named.conf*") if path_is_file(x))
    return [p]
