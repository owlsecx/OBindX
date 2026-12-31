from __future__ import annotations

from .presence import path_exists
import re
import stat
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .configuration import CONFIG
from .rules import RULES
from .ui import stamp

_SECRET_PATTERNS: List[Tuple["re.Pattern[str]", int]] = [
    (re.compile(r'(\bsecret\s+)"([^"]*)"', re.I), 2),
    (re.compile(r"(\bsecret\s+)'([^']*)'", re.I), 2),
    (re.compile(r"(\bsecret\s+)([^\s;\"']+)", re.I), 2),
    (re.compile(r"(\b(?:api-key|webserver-password|[a-z0-9]*sql-password|password|"
                r"ldap-secret|lmdb-password|gmysql-password|gpgsql-password|"
                r"carbon-api-key|control-key|tls-key-password)\s*[=:]\s*)(\S+)", re.I), 2),
    (re.compile(r"(\bpassword\s*=\s*['\"])([^'\"]+)", re.I), 2),
]


def mask_secret(value: str) -> str:
    """Mask a secret value; never show more than two leading characters."""
    v = value.strip().strip('"').strip("'")
    if not v:
        return "<empty>"
    if len(v) <= 6:
        return "*" * len(v) + f" ({len(v)} chars)"
    return v[:2] + "*" * 6 + f" ({len(v)} chars)"


def redact(text: str) -> str:
    """Redact every known secret construct from a line of evidence."""
    out = text
    for pat, grp in _SECRET_PATTERNS:
        def _sub(m: "re.Match[str]") -> str:
            val = m.group(grp)
            if val.startswith("<") or "*" * 6 in val or val.startswith("*"):
                return m.group(0)
            return m.group(1) + mask_secret(val)
        out = pat.sub(_sub, out)
    return out


def file_mode(path: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None


def world_readable(path: Path) -> bool:
    m = file_mode(path)
    return m is not None and bool(m & stat.S_IROTH)


def world_writable(path: Path) -> bool:
    m = file_mode(path)
    return m is not None and bool(m & stat.S_IWOTH)


def mode_str(path: Path) -> str:
    m = file_mode(path)
    return "?" if m is None else oct(m)[2:].rjust(4, "0")


def read_text(path: Path) -> Optional[str]:
    try:
        if path.stat().st_size > int(CONFIG.get("max_file_bytes", 8 * 1024 * 1024)):
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


_ANY_NETS = {"any", "0.0.0.0/0", "::/0", "0/0", "*", "0.0.0.0", "::", "[::]",
             "::0", "0.0.0.0/0.0.0.0"}


def is_any_net(v: str) -> bool:
    return v.strip().strip('"').strip("'").lower() in _ANY_NETS


_PRIVATE_V4 = [
    (10, 0, 0, 0, 8), (172, 16, 0, 0, 12), (192, 168, 0, 0, 16),
    (100, 64, 0, 0, 10), (169, 254, 0, 0, 16),
]


def _v4_int(a: str) -> Optional[int]:
    parts = a.split(".")
    if len(parts) != 4:
        return None
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return None
    if any(n < 0 or n > 255 for n in nums):
        return None
    return (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]


def is_private_ip(addr: str) -> bool:
    a = addr.strip().lower()
    if ":" in a:
        return a.startswith("fd") or a.startswith("fc") or a.startswith("fe80")
    n = _v4_int(a)
    if n is None:
        return False
    for o1, o2, o3, o4, bits in _PRIVATE_V4:
        net = (o1 << 24) | (o2 << 16) | (o3 << 8) | o4
        mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
        if n & mask == net:
            return True
    return False


def is_loopback(addr: str) -> bool:
    a = addr.strip().strip('"').strip("'").lower()
    return a.startswith("127.") or a in ("::1", "localhost", "[::1]") or a.startswith("/")


_WEAK_KEYS = {"changeme", "change-me", "secret", "password", "pdns", "powerdns", "admin",
              "apikey", "api-key", "test", "default", "123456", "12345678", "changeit",
              "letmein", "key", "example", "unbound", "knot"}


def is_weak_key(v: str) -> bool:
    s = v.strip().strip('"').strip("'")
    if not s:
        return True
    if s.startswith("$scrypt$") or s.startswith("$argon2"):
        return False
    if s.lower() in _WEAK_KEYS:
        return True
    return len(s) < int(CONFIG.get("min_api_key_len", 16))


class Audit:
    """Collects findings and file bookkeeping for one audit run."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).resolve() if root else None
        self.findings: List[Dict[str, Any]] = []
        self.files: List[Dict[str, str]] = []
        self.errors: List[str] = []
        self.started = stamp()
        self._seen: set = set()
        self._dedup: set = set()

    def add(self, rid: str, file: Any = "", line: int = 0, evidence: str = "",
            detail: str = "", severity: Optional[str] = None) -> None:
        rule = RULES.get(rid)
        if rule is None:
            return
        f = str(file)
        key = (rid, f, line, evidence)
        if key in self._dedup:
            return
        self._dedup.add(key)
        self.findings.append({
            "rule": rid,
            "product": rule.product,
            "severity": severity or rule.severity,
            "title": rule.title,
            "file": f,
            "line": int(line or 0),
            "evidence": redact(str(evidence))[:300],
            "detail": redact(detail or rule.description),
            "remediation": rule.remediation,
            "cwe": rule.cwe,
            "mitre": rule.mitre,
        })

    def track(self, path: Path, product: str) -> bool:
        """Register a file; returns False if already audited."""
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        if key in self._seen:
            return False
        if len(self._seen) >= int(CONFIG.get("max_files", 500)):
            self.errors.append(f"max_files limit reached, skipped {path}")
            return False
        self._seen.add(key)
        self.files.append({"path": str(path), "product": product, "mode": mode_str(path)})
        return True

    def check_generic_perms(self, path: Path, has_secret: bool, secret_rule: str,
                            line: int = 0) -> None:
        if not CONFIG.get("check_perms", True):
            return
        if world_writable(path):
            self.add("GEN-001", path, 0, f"mode {mode_str(path)}")
        if has_secret and world_readable(path):
            self.add(secret_rule, path, line, f"mode {mode_str(path)} (key material present)")

    def resolve(self, ref: str, base_dir: Path, extra_dirs: Iterable[Path] = ()) -> Optional[Path]:
        """Resolve a referenced path the way the daemon would, relative to the audit root."""
        ref = ref.strip().strip('"').strip("'")
        if not ref:
            return None
        p = Path(ref)
        cands: List[Path] = []
        if p.is_absolute():
            if self.root is not None:
                cands.append(self.root / ref.lstrip("/"))
            else:
                cands.append(p)
            cands.append(base_dir / p.name)
        else:
            cands.append(base_dir / p)
            for d in extra_dirs:
                cands.append(d / p)
                cands.append(d / p.name)
            cands.append(base_dir / p.name)
        for c in cands:
            if path_exists(c):
                return c
        return None
