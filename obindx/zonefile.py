from __future__ import annotations

from .presence import path_exists
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .context import Audit, is_private_ip, read_text
from .configuration import CONFIG

_RR_TYPES = {
    "A", "AAAA", "NS", "CNAME", "SOA", "MX", "TXT", "PTR", "SRV", "CAA", "DNSKEY",
    "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "DS", "CDS", "CDNSKEY", "HINFO", "SPF",
    "TLSA", "SSHFP", "NAPTR", "DNAME", "HTTPS", "SVCB", "LOC", "RP", "AFSDB", "ZONEMD",
    "TYPE65534", "CERT", "OPENPGPKEY", "URI", "KEY", "SIG",
}


_CLASSES = {"IN", "CH", "HS", "CS"}


_TTL_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_ttl(v: str) -> Optional[int]:
    """Parse a BIND TTL value: 3600, 1h, 1w2d, 30M."""
    s = v.strip().lower()
    if not s:
        return None
    if s.isdigit():
        return int(s)
    total, num = 0, ""
    for ch in s:
        if ch.isdigit():
            num += ch
        elif ch in _TTL_UNITS and num:
            total += int(num) * _TTL_UNITS[ch]
            num = ""
        else:
            return None
    if num:
        total += int(num)
    return total


def _strip_zone_comment(line: str) -> str:
    out, q = [], False
    for i, ch in enumerate(line):
        if ch == '"' and (i == 0 or line[i - 1] != "\\"):
            q = not q
        if ch == ";" and not q:
            break
        out.append(ch)
    return "".join(out)


def _zone_split(s: str) -> List[str]:
    toks, buf, q = [], "", False
    for ch in s:
        if ch == '"':
            q = not q
            buf += ch
            continue
        if ch.isspace() and not q:
            if buf:
                toks.append(buf); buf = ""
            continue
        buf += ch
    if buf:
        toks.append(buf)
    return toks


def parse_zone(text: str, origin: str = ".") -> Dict[str, Any]:
    """Parse RFC 1035 master-file text into records (owner, ttl, type, rdata, line)."""
    origin = origin.rstrip(".") + "." if origin not in (".", "") else "."
    records: List[Dict[str, Any]] = []
    default_ttl: Optional[int] = None
    last_owner = origin
    logical: List[Tuple[int, str, bool]] = []
    depth, buf, start, lead_ws = 0, "", 0, False
    for ln, raw in enumerate(text.splitlines(), 1):
        line = _strip_zone_comment(raw)
        if depth == 0:
            if not line.strip():
                continue
            start, lead_ws, buf = ln, line[:1] in (" ", "\t"), ""
        depth += line.count("(") - line.count(")")
        buf += " " + line.replace("(", " ").replace(")", " ")
        if depth <= 0:
            depth = 0
            logical.append((start, buf.strip(), lead_ws))
    for ln, line, lead in logical:
        toks = _zone_split(line)
        if not toks:
            continue
        if toks[0].upper() == "$TTL" and len(toks) > 1:
            default_ttl = parse_ttl(toks[1])
            continue
        if toks[0].upper() == "$ORIGIN" and len(toks) > 1:
            o = toks[1]
            origin = o if o.endswith(".") else o + "." + origin.lstrip(".")
            continue
        if toks[0].startswith("$"):
            continue
        if lead:
            owner = last_owner
            rest = toks
        else:
            owner = toks[0]
            rest = toks[1:]
            if owner == "@":
                owner = origin
            elif not owner.endswith("."):
                owner = owner + "." + (origin if origin != "." else "")
            last_owner = owner
        ttl: Optional[int] = None
        rtype = ""
        idx = 0
        while idx < len(rest):
            t = rest[idx]
            tu = t.upper()
            if tu in _CLASSES:
                idx += 1; continue
            if tu in _RR_TYPES:
                rtype = tu
                idx += 1
                break
            pt = parse_ttl(t)
            if pt is not None and ttl is None:
                ttl = pt
                idx += 1
                continue
            break
        if not rtype:
            continue
        records.append({"owner": owner.lower(), "ttl": ttl if ttl is not None else default_ttl,
                        "type": rtype, "rdata": rest[idx:], "line": ln})
    return {"origin": origin.lower(), "default_ttl": default_ttl, "records": records}


_WEAK_DNSSEC_ALGS = {"1": "RSAMD5", "3": "DSA", "5": "RSASHA1", "6": "DSA-NSEC3-SHA1",
                     "7": "RSASHA1-NSEC3-SHA1", "12": "ECC-GOST"}


_INTERNAL_SUFFIXES = (".local.", ".internal.", ".lan.", ".home.arpa.", ".in-addr.arpa.",
                      ".ip6.arpa.", ".corp.", ".intranet.", ".localdomain.")


_DISCLOSE_RE = re.compile(r"(internal|password|passwd|admin|server room|windows|"
                          r"linux|ubuntu|debian|centos|rack|vpn|backup|do not)", re.I)


def audit_zone_file(audit: Audit, path: Path, origin: str, expect_signed: bool = False,
                    zone_line: int = 0) -> Optional[Dict[str, Any]]:
    """Analyze one zone file; returns a small summary."""
    if not audit.track(path, "zone"):
        return None
    text = read_text(path)
    if text is None:
        audit.add("GEN-002", path, 0, "zone file unreadable")
        return None
    z = parse_zone(text, origin)
    recs = z["records"]
    apex = z["origin"]
    soa = [r for r in recs if r["type"] == "SOA"]
    if not soa:
        audit.add("ZONE-001", path, 0, f"zone {apex}")
    else:
        rd = soa[0]["rdata"]
        if len(rd) >= 7:
            vals = [parse_ttl(x) for x in rd[3:7]]
            names = ["refresh", "retry", "expire", "minimum"]
            weak: List[str] = []
            refresh, retry, expire, minimum = vals
            if refresh is not None and refresh < 1200:
                weak.append(f"refresh={refresh}s (<1200)")
            if retry is not None and refresh is not None and retry >= refresh:
                weak.append(f"retry={retry}s (>= refresh)")
            if expire is not None and expire < int(CONFIG.get("min_soa_expire", 604800)):
                weak.append(f"expire={expire}s (<1 week)")
            if minimum is not None and minimum > 86400:
                weak.append(f"minimum={minimum}s (>1 day)")
            if weak:
                audit.add("ZONE-002", path, soa[0]["line"], ", ".join(weak),
                          "SOA timers: " + ", ".join(f"{n}={v}" for n, v in zip(names, vals)))
        else:
            audit.add("ZONE-001", path, soa[0]["line"], "malformed SOA rdata")
    apex_ns = [r for r in recs if r["type"] == "NS" and r["owner"] == apex]
    if soa and len(apex_ns) < 2:
        audit.add("ZONE-003", path, apex_ns[0]["line"] if apex_ns else 0,
                  f"{len(apex_ns)} NS record(s) at {apex}")
    has_sig = any(r["type"] in ("DNSKEY", "RRSIG", "NSEC", "NSEC3") for r in recs)
    if expect_signed and not has_sig:
        signed_side = Path(str(path) + ".signed")
        if not path_exists(signed_side):
            audit.add("ZONE-004", path, zone_line, f"zone {apex}: no DNSKEY/RRSIG, no {signed_side.name}")
    for r in recs:
        if r["type"] in ("DNSKEY", "CDNSKEY") and len(r["rdata"]) >= 3:
            alg = r["rdata"][2]
            if alg in _WEAK_DNSSEC_ALGS:
                audit.add("ZONE-005", path, r["line"], f"DNSKEY algorithm {alg} ({_WEAK_DNSSEC_ALGS[alg]})")
        if r["type"] in ("RRSIG",) and len(r["rdata"]) >= 2:
            alg = r["rdata"][1]
            if alg in _WEAK_DNSSEC_ALGS:
                audit.add("ZONE-005", path, r["line"], f"RRSIG algorithm {alg} ({_WEAK_DNSSEC_ALGS[alg]})")
    internal = apex.endswith(_INTERNAL_SUFFIXES) or apex.strip(".") in ("localhost", "local")
    if not internal:
        leaks = [r for r in recs if r["type"] in ("A", "AAAA") and r["rdata"]
                 and is_private_ip(r["rdata"][0])]
        for r in leaks[:5]:
            audit.add("ZONE-006", path, r["line"], f"{r['owner']} {r['type']} {r['rdata'][0]}")
    for r in recs:
        if r["owner"].startswith("*."):
            audit.add("ZONE-007", path, r["line"], f"{r['owner']} {r['type']}")
            break
    dt = z["default_ttl"]
    if dt is not None and dt < 300:
        audit.add("ZONE-008", path, 0, f"$TTL {dt}")
    by_owner: Dict[str, set] = {}
    for r in recs:
        by_owner.setdefault(r["owner"], set()).add(r["type"])
    for owner, types in by_owner.items():
        if "CNAME" in types and (owner == apex or len(types - {"CNAME", "RRSIG", "NSEC", "NSEC3"}) > 0):
            line = next(r["line"] for r in recs if r["owner"] == owner and r["type"] == "CNAME")
            audit.add("ZONE-009", path, line, f"{owner} CNAME + {','.join(sorted(types - {'CNAME'})) or 'apex'}")
    for r in recs:
        if r["type"] == "HINFO":
            audit.add("ZONE-010", path, r["line"], f"{r['owner']} HINFO {' '.join(r['rdata'])}")
        elif r["type"] == "TXT":
            txt = " ".join(r["rdata"])
            if _DISCLOSE_RE.search(txt) and not txt.lower().startswith('"v=spf'):
                audit.add("ZONE-010", path, r["line"], f"{r['owner']} TXT {txt[:80]}")
    return {"origin": apex, "records": len(recs), "signed": has_sig, "ns": len(apex_ns)}
