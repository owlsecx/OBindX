from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional

from .context import Audit, is_any_net, is_loopback, mode_str, world_readable
from .configuration import CONFIG
from .named_conf import NamedConf, Stmt, find, find_all
from .zonefile import audit_zone_file

_VERSION_RE = re.compile(r"\b9\.\d+(\.\d+)?|bind|\d+\.\d+\.\d+", re.I)


class Scope:
    """Option lookup for a view with fallback to global options."""

    def __init__(self, name: str, view: Optional[List[Stmt]], options: Optional[List[Stmt]]) -> None:
        self.name = name
        self.view = view
        self.options = options

    def get(self, key: str) -> Optional[Stmt]:
        if self.view is not None:
            s = find(self.view, key)
            if s is not None:
                return s
        return find(self.options, key)

    def val(self, key: str, default: str = "") -> str:
        s = self.get(key)
        return s.arg0.lower() if s is not None and s.arg0 else default


def _ev(s: Optional[Stmt]) -> str:
    return s.text()[:200] if s is not None else ""


def _zone_type(z: Stmt) -> str:
    t = find(z.block, "type")
    return t.arg0.lower() if t is not None else ""


def audit_bind(audit: Audit, path: Path) -> Optional[NamedConf]:
    """Audit a named.conf (with includes) plus referenced zone files."""
    nc = NamedConf(audit, path)
    if not nc.files:
        return None
    opts = nc.options
    optstmt = find(nc.stmts, "options")
    ofile = optstmt.file if optstmt else str(path)
    oline = optstmt.line if optstmt else 0
    for src, line, ref in nc.unresolved:
        audit.add("BIND-035", src, line, f'include "{ref}"')

    zones = nc.zones()
    primaries = [(v, z) for v, z in zones if _zone_type(z) in ("master", "primary")]
    scopes = [Scope("global", None, opts)]
    for v in nc.views():
        scopes.append(Scope(f"view {v.arg0}", v.block, opts))
    if len(scopes) > 1:
        scopes = scopes[1:]

    for sc in scopes:
        rec = sc.get("recursion")
        recursion = rec.arg0.lower() if rec is not None else "yes"
        ar, aqc, aq = sc.get("allow-recursion"), sc.get("allow-query-cache"), sc.get("allow-query")
        tag = "" if sc.name == "global" else f" [{sc.name}]"
        if recursion != "no":
            open_res = False
            ev = None
            if ar is not None and nc.matches_any(ar.block):
                open_res, ev = True, ar
            elif ar is None and aqc is not None and nc.matches_any(aqc.block):
                open_res, ev = True, aqc
            elif ar is None and aqc is None and rec is not None and aq is not None \
                    and nc.matches_any(aq.block):
                open_res, ev = True, aq
            if open_res and ev is not None:
                audit.add("BIND-001", ev.file, ev.line, f"recursion {recursion}; {_ev(ev)}{tag}")
            if aqc is not None and nc.matches_any(aqc.block):
                audit.add("BIND-021", aqc.file, aqc.line, _ev(aqc) + tag)
            if primaries and rec is not None:
                audit.add("BIND-037", rec.file, rec.line,
                          f"recursion {recursion} with {len(primaries)} primary zone(s){tag}")
            dv = sc.get("dnssec-validation")
            if dv is not None and dv.arg0.lower() == "no":
                audit.add("BIND-008", dv.file, dv.line, _ev(dv) + tag)
            elif dv is not None and dv.arg0.lower() == "yes":
                anchors = [s for s in nc.stmts if s.name in ("trust-anchors", "managed-keys", "trusted-keys")]
                if not anchors:
                    audit.add("BIND-009", dv.file, dv.line, _ev(dv) + tag)
            fwd, fonly = sc.get("forwarders"), sc.val("forward")
            if fwd is not None and fwd.block and fonly == "only" and (dv is not None and dv.arg0.lower() == "no"):
                audit.add("BIND-032", fwd.file, fwd.line, _ev(fwd) + tag)
        an = sc.get("auth-nxdomain")
        if an is not None and an.arg0.lower() == "yes":
            audit.add("BIND-025", an.file, an.line, _ev(an) + tag)
        mr = sc.get("minimal-responses")
        if mr is not None and mr.arg0.lower() == "no":
            audit.add("BIND-029", mr.file, mr.line, _ev(mr) + tag)
        if sc.get("rate-limit") is None:
            audit.add("BIND-011", ofile, oline, f"no rate-limit block{tag}")
        rp = sc.get("response-policy")
        if rp is not None and not (rp.block or []):
            audit.add("BIND-012", rp.file, rp.line, _ev(rp) + tag)
        ez = sc.get("empty-zones-enable")
        if ez is not None and ez.arg0.lower() == "no":
            audit.add("BIND-031", ez.file, ez.line, _ev(ez) + tag)
        for k in ("allow-transfer",):
            s = sc.get(k)
            if s is not None and nc.matches_any(s.block):
                audit.add("BIND-002", s.file, s.line, _ev(s) + tag)
        s = sc.get("allow-notify")
        if s is not None and nc.matches_any(s.block):
            audit.add("BIND-033", s.file, s.line, _ev(s) + tag)
        s = sc.get("allow-update-forwarding")
        if s is not None and nc.matches_any(s.block):
            audit.add("BIND-022", s.file, s.line, _ev(s) + tag)
        s = sc.get("allow-update")
        if s is not None and nc.matches_any(s.block):
            audit.add("BIND-018", s.file, s.line, "options: " + _ev(s) + tag)

    # ── global-only options ──
    if primaries and find(opts, "allow-transfer") is None:
        if not all(find(z.block, "allow-transfer") is not None for _, z in primaries):
            audit.add("BIND-003", ofile, oline, f"{len(primaries)} primary zone(s), no global allow-transfer")
    ver = find(opts, "version")
    if ver is None:
        audit.add("BIND-004", ofile, oline, "no 'version' statement in options")
    elif ver.arg0.lower() != "none" and _VERSION_RE.search(ver.arg0):
        audit.add("BIND-005", ver.file, ver.line, _ev(ver))
    for k in ("hostname", "server-id"):
        s = find(opts, k)
        if s is not None and s.arg0.lower() != "none":
            audit.add("BIND-006", s.file, s.line, _ev(s))
    for k in ("listen-on", "listen-on-v6"):
        for s in find_all(opts, k):
            if nc.matches_any(s.block):
                audit.add("BIND-007", s.file, s.line, _ev(s))
    for k in ("query-source", "query-source-v6", "transfer-source", "notify-source"):
        for s in find_all(opts, k):
            p = s.kw_value("port")
            if k.startswith("query-source") and p is not None and p != "*":
                audit.add("BIND-013", s.file, s.line, _ev(s))
    for k in ("tkey-gssapi-keytab", "tkey-gssapi-credential", "tkey-domain"):
        s = find(opts, k)
        if s is not None:
            audit.add("BIND-014", s.file, s.line, _ev(s))
            if k == "tkey-gssapi-keytab":
                kt = audit.resolve(s.arg0, path.parent, [nc.directory] if nc.directory else [])
                if kt is not None and world_readable(kt) and CONFIG.get("check_perms", True):
                    audit.add("BIND-017", kt, 0, f"keytab mode {mode_str(kt)}")
    de = find(opts, "dnssec-enable")
    if de is not None and de.arg0.lower() == "no":
        audit.add("BIND-030", de.file, de.line, _ev(de))
    an = find(opts, "also-notify")
    if an is not None:
        audit.add("BIND-034", an.file, an.line, _ev(an))
    for s in nc.stmts:
        if s.name in ("managed-keys", "trusted-keys"):
            audit.add("BIND-010", s.file, s.line, s.name + " { … }")
    if find(nc.stmts, "logging") is None:
        audit.add("BIND-028", path, 0, "no logging block")
    else:
        lg = find(nc.stmts, "logging")
        cats = {c.arg0.lower() for c in find_all(lg.block if lg else None, "category")}
        if not cats & {"security", "default"}:
            audit.add("BIND-028", lg.file if lg else path, lg.line if lg else 0,
                      "logging has no security/default category")

    # ── controls (rndc) ──
    for ctl in find_all(nc.stmts, "controls"):
        for ch in find_all(ctl.block, "inet"):
            addr = ch.arg0
            allow = ch.kw_block("allow")
            keys = ch.kw_block("keys")
            if nc.matches_any(allow) or (is_any_net(addr) and allow is None):
                audit.add("BIND-015", ch.file, ch.line, "controls " + _ev(ch))
            if keys is None or not keys:
                audit.add("BIND-016", ch.file, ch.line, "controls " + _ev(ch))

    # ── statistics channels ──
    for sc_ in find_all(nc.stmts, "statistics-channels"):
        for ch in find_all(sc_.block, "inet"):
            allow = ch.kw_block("allow")
            if not is_loopback(ch.arg0) and (allow is None or nc.matches_any(allow)):
                audit.add("BIND-026", ch.file, ch.line, "statistics-channels " + _ev(ch))

    # ── keys / TSIG ──
    for k in nc.keys():
        alg = find(k.block, "algorithm")
        if alg is not None and alg.arg0.lower() in ("hmac-md5", "hmac-sha1", "hmac-md5.sig-alg.reg.int"):
            audit.add("BIND-024", alg.file, alg.line, f'key "{k.arg0}" algorithm {alg.arg0}')
        sec = find(k.block, "secret")
        if sec is not None and Path(k.file).name.startswith("named.conf"):
            audit.add("BIND-036", sec.file, sec.line, f'key "{k.arg0}" secret {sec.arg0}')
    for f, line in nc.secret_files.items():
        audit.check_generic_perms(Path(f), True, "BIND-017", line)
    for f in nc.files:
        if str(f) not in nc.secret_files:
            audit.check_generic_perms(f, False, "BIND-017")

    # ── zones ──
    zdirs = [d for d in (nc.directory, path.parent) if d is not None]
    for view, z in zones:
        vt = f" [view {view}]" if view else ""
        zt = _zone_type(z)
        zname = z.arg0
        if not z.block or not zt:
            audit.add("BIND-019", z.file, z.line, f'zone "{zname}" has no type{vt}')
            continue
        fstmt = find(z.block, "file")
        if zt in ("master", "primary"):
            for k, rid in (("allow-update", "BIND-018"), ("allow-transfer", "BIND-002"),
                           ("allow-update-forwarding", "BIND-022"), ("allow-notify", "BIND-033")):
                s = find(z.block, k)
                if s is not None and nc.matches_any(s.block):
                    audit.add(rid, s.file, s.line, f'zone "{zname}": {_ev(s)}{vt}')
            up = find(z.block, "update-policy")
            for g in find_all(up.block if up else None, "grant"):
                a = [x.lower() for x in g.args]
                if (a and a[0] == "*") or ("wildcard" in a and "*" in a) or \
                        (len(a) >= 3 and a[1] in ("zonesub", "subdomain") and "any" in a and a[0] in ("*", "any")):
                    audit.add("BIND-023", g.file, g.line, f'zone "{zname}": {_ev(g)}')
            if fstmt is None:
                audit.add("BIND-019", z.file, z.line, f'primary zone "{zname}" has no file{vt}')
                continue
            zp = audit.resolve(fstmt.arg0, path.parent, zdirs)
            if zp is None:
                audit.add("BIND-020", fstmt.file, fstmt.line, f'zone "{zname}" file "{fstmt.arg0}"{vt}')
                continue
            pol = find(z.block, "dnssec-policy") or find(opts, "dnssec-policy")
            inl = find(z.block, "inline-signing")
            auto = find(z.block, "auto-dnssec")
            signed = ((pol is not None and pol.arg0.lower() not in ("none", "insecure")) or
                      (inl is not None and inl.arg0.lower() == "yes") or
                      (auto is not None and auto.arg0.lower() == "maintain"))
            if CONFIG.get("check_zone_files", True):
                audit_zone_file(audit, zp, zname, signed, z.line)
        elif zt in ("slave", "secondary"):
            if find(z.block, "masters") is None and find(z.block, "primaries") is None:
                audit.add("BIND-027", z.file, z.line, f'zone "{zname}" type {zt}{vt}')
            s = find(z.block, "allow-update-forwarding")
            if s is not None and nc.matches_any(s.block):
                audit.add("BIND-022", s.file, s.line, f'zone "{zname}": {_ev(s)}')
            s = find(z.block, "allow-transfer")
            if s is not None and nc.matches_any(s.block):
                audit.add("BIND-002", s.file, s.line, f'zone "{zname}": {_ev(s)}')
    return nc
