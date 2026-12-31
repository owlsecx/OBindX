from __future__ import annotations

from .presence import path_is_dir
from typing import Dict, List, Optional, Tuple
import re
from pathlib import Path

from .context import Audit, is_any_net, is_weak_key, mask_secret, mode_str, read_text, world_readable, world_writable
from .configuration import CONFIG

def parse_kv_conf(audit: Audit, path: Path, product: str, depth: int = 0,
                  before: Optional[Dict[str, Tuple[str, int, str]]] = None) -> Dict[str, Tuple[str, int, str]]:
    """Parse pdns.conf / recursor.conf style 'key=value' files (+include-dir).

    `before` holds the settings of the including file, for `launch+=bind`."""
    out: Dict[str, Tuple[str, int, str]] = {}
    if depth > 3 or not audit.track(path, product):
        return out
    text = read_text(path)
    if text is None:
        audit.add("GEN-002", path, 0, "unreadable or too large")
        return out
    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if k.startswith("+") or k.endswith("+"):
            k = k.strip("+").strip()
            old = out.get(k) or (before or {}).get(k)
            if old and old[0]:
                v = old[0] + "," + v
        out[k] = (v, ln, str(path))
    inc = out.get("include-dir")
    if inc:
        d = audit.resolve(inc[0], path.parent)
        if d is not None and path_is_dir(d):
            for f in sorted(d.glob("*.conf")):
                sub = parse_kv_conf(audit, f, product, depth + 1, out)
                out.update(sub)
    return out


def _kv(cfg: Dict[str, Tuple[str, int, str]], key: str, default: str = "") -> str:
    v = cfg.get(key)
    return v[0] if v else default


def _kvloc(cfg: Dict[str, Tuple[str, int, str]], key: str, path: Path) -> Tuple[str, int]:
    v = cfg.get(key)
    return (v[2], v[1]) if v else (str(path), 0)


def _netlist(v: str) -> List[str]:
    return [x.strip() for x in re.split(r"[,\s]+", v) if x.strip()]


def _has_any_net(v: str) -> bool:
    return any(is_any_net(x) for x in _netlist(v) if not x.startswith("!"))


def _yes(v: str) -> bool:
    return v.strip().lower() in ("yes", "true", "on", "1")


def _no(v: str) -> bool:
    return v.strip().lower() in ("no", "false", "off", "0")


def audit_pdns(audit: Audit, path: Path) -> Dict[str, Tuple[str, int, str]]:
    """Audit a PowerDNS Authoritative pdns.conf."""
    cfg = parse_kv_conf(audit, path, "pdns")
    if not cfg and not audit.files:
        return cfg

    def add(rid: str, key: str, ev: str = "") -> None:
        f, ln = _kvloc(cfg, key, path)
        audit.add(rid, f, ln, ev or (f"{key}={_kv(cfg, key)}" if key in cfg else f"{key} not set"))

    api = _yes(_kv(cfg, "api", "no"))
    web = _yes(_kv(cfg, "webserver", "no")) or api
    key = _kv(cfg, "api-key")
    if api and not key:
        add("PDNS-001", "api", "api=yes, api-key empty")
    elif api and is_weak_key(key):
        add("PDNS-002", "api-key", f"api-key={mask_secret(key)}")
    if web:
        allow = _kv(cfg, "webserver-allow-from", "127.0.0.1,::1")
        if _has_any_net(allow):
            add("PDNS-003", "webserver-allow-from")
        addr = _kv(cfg, "webserver-address", "127.0.0.1")
        if is_any_net(addr):
            add("PDNS-004", "webserver-address")
        if not _kv(cfg, "webserver-password") and _yes(_kv(cfg, "webserver", "no")):
            add("PDNS-010", "webserver", "webserver=yes, webserver-password empty")
    axfr_disabled = _yes(_kv(cfg, "disable-axfr", "no"))
    if not axfr_disabled:
        ips = _kv(cfg, "allow-axfr-ips", "127.0.0.0/8,::1")
        if _has_any_net(ips):
            add("PDNS-005", "allow-axfr-ips")
        elif "disable-axfr" in cfg:
            add("PDNS-006", "disable-axfr")
    for k, (v, ln, f) in cfg.items():
        if k.endswith("-password") and k not in ("webserver-password",) and v:
            if world_readable(Path(f)) and CONFIG.get("check_perms", True):
                audit.add("PDNS-007", f, ln, f"{k}={mask_secret(v)} mode {mode_str(Path(f))}")
            else:
                audit.add("PDNS-008", f, ln, f"{k}={mask_secret(v)}")
    if key and world_readable(path) and CONFIG.get("check_perms", True):
        f, ln = _kvloc(cfg, "api-key", path)
        audit.add("PDNS-007", f, ln, f"api-key={mask_secret(key)} mode {mode_str(Path(f))}",
                  "The API key is stored in a world-readable file.")
    launch = _kv(cfg, "launch")
    if not launch.strip():
        add("PDNS-009", "launch")
    vs = _kv(cfg, "version-string", "full")
    if vs.lower() not in ("anonymous", "none", ""):
        add("PDNS-011", "version-string", f"version-string={vs}")
    if not _kv(cfg, "setuid") or _kv(cfg, "setuid") in ("0", "root"):
        add("PDNS-012", "setuid")
    if _yes(_kv(cfg, "dnsupdate", "no")):
        if _has_any_net(_kv(cfg, "allow-dnsupdate-from", "127.0.0.0/8,::1")):
            add("PDNS-013", "allow-dnsupdate-from")
    if _yes(_kv(cfg, "secondary", "no")) or _yes(_kv(cfg, "slave", "no")):
        if _has_any_net(_kv(cfg, "allow-notify-from", "0.0.0.0/0,::/0")):
            add("PDNS-014", "allow-notify-from", "allow-notify-from=" +
                _kv(cfg, "allow-notify-from", "0.0.0.0/0,::/0 (default)"))
    for k in ("default-ksk-algorithm", "default-zsk-algorithm"):
        v = _kv(cfg, k).lower()
        if v in ("rsasha1", "rsasha1-nsec3-sha1", "rsamd5", "dsa", "5", "7", "1"):
            add("PDNS-015", k)
    for f in {v[2] for v in cfg.values()} | {str(path)}:
        if world_writable(Path(f)):
            audit.add("GEN-001", f, 0, f"mode {mode_str(Path(f))}")
    return cfg


def audit_recursor(audit: Audit, path: Path) -> Dict[str, Tuple[str, int, str]]:
    """Audit a PowerDNS Recursor recursor.conf."""
    cfg = parse_kv_conf(audit, path, "recursor")

    def add(rid: str, key: str, ev: str = "") -> None:
        f, ln = _kvloc(cfg, key, path)
        audit.add(rid, f, ln, ev or (f"{key}={_kv(cfg, key)}" if key in cfg else f"{key} not set"))

    if _has_any_net(_kv(cfg, "allow-from", "127.0.0.0/8,10.0.0.0/8,192.168.0.0/16")):
        add("REC-001", "allow-from")
    web = _yes(_kv(cfg, "webserver", "no")) or _yes(_kv(cfg, "api", "no"))
    key = _kv(cfg, "api-key")
    if web:
        if not key:
            add("REC-002", "webserver", "webserver/api enabled, api-key empty")
        elif is_weak_key(key):
            add("REC-008", "api-key", f"api-key={mask_secret(key)}")
        if _has_any_net(_kv(cfg, "webserver-allow-from", "127.0.0.1,::1")):
            add("REC-003", "webserver-allow-from")
    d = _kv(cfg, "dnssec", "process").lower()
    if d in ("off", "process-no-validate"):
        add("REC-004", "dnssec", f"dnssec={d}")
    if _no(_kv(cfg, "qname-minimization", "yes")):
        add("REC-005", "qname-minimization")
    vs = _kv(cfg, "version-string", "PowerDNS Recursor")
    if "powerdns" in vs.lower() or re.search(r"\d+\.\d+", vs):
        add("REC-006", "version-string", f"version-string={vs}")
    if any(is_any_net(x) for x in _netlist(_kv(cfg, "local-address", "127.0.0.1"))):
        add("REC-007", "local-address")
    if key and world_readable(path) and CONFIG.get("check_perms", True):
        f, ln = _kvloc(cfg, "api-key", path)
        audit.add("PDNS-007", f, ln, f"api-key={mask_secret(key)} mode {mode_str(Path(f))}",
                  "Recursor API key stored in a world-readable file.")
    if world_writable(path):
        audit.add("GEN-001", path, 0, f"mode {mode_str(path)}")
    return cfg
