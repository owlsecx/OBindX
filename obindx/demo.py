from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .ansi import C, color
from .audit import grade_color, run_audit
from .discovery import discover
from .findings import sev_label
from .hardened_templates import TEMPLATES
from .render import EXPORTERS, report_to_sarif
from .rules import RULES
from .ui import err, info, ok, print_header, section

_DEMO_TSIG = "ZGVtby10c2lnLXNlY3JldC1PQmluZFgtbm90LXJlYWwtMTIzNDU2Nzg5MA=="


_DEMO_DBPW = "Sup3rS3cretDbPassw0rd!OBindX"


_DEMO_DBPW2 = "An0therDbPass-OBindX-456"


_DEMO_CTLKEY = "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASC-OBindX-demo"


_WEAK: Dict[str, Tuple[str, int]] = {}


_WEAK["bind1/named.conf"] = ("""\
// deliberately weak BIND configuration (OBindX demo)
options {
    directory ".";
    recursion yes;
    allow-query { any; };
    allow-recursion { any; };
    allow-query-cache { any; };
    allow-transfer { any; };
    also-notify { 198.51.100.7; };
    allow-notify { any; };
    allow-update-forwarding { any; };
    listen-on { any; };
    listen-on-v6 { any; };
    dnssec-validation no;
    dnssec-enable no;
    forwarders { 8.8.8.8; 1.1.1.1; };
    forward only;
    version "BIND 9.11.4-P2-RedHat";
    hostname "ns1.corp.example";
    query-source address * port 53;
    tkey-gssapi-keytab "dns.keytab";
    auth-nxdomain yes;
    minimal-responses no;
    empty-zones-enable no;
    response-policy { };
    /* no rate-limit, no logging */
};

managed-keys {
    . initial-key 257 3 8 "AwEAAagAIKlVZrpC6Ia7gEzahOR+9W29euxhJhVVLOyQbSEW0O8gcCjF";
};

controls {
    inet * port 953 allow { any; };
};

statistics-channels {
    inet 0.0.0.0 port 8053 allow { any; };
};

key "xfer" {
    algorithm hmac-md5;
    secret "%TSIG%";
};

include "named.conf.local";
include "/etc/bind/missing-include.conf";
include "broken.conf";

zone "example.com" {
    type master;
    file "db.example.com";
    allow-update { any; };
    dnssec-policy default;
};
""", 0o644)


_WEAK["bind1/named.conf.local"] = ("""\
zone "lame.example" { type master; file "db.does-not-exist"; };
zone "empty.example" { };
zone "sec.example" { type slave; file "sec.example.db"; };
zone "dyn.example" {
    type master;
    file "db.legacy";
    update-policy { grant * wildcard * ANY; };
};
""", 0o666)


_WEAK["bind1/broken.conf"] = ('zone "oops" { type master; file "unterminated ; };\n', 0o644)


_WEAK["bind1/dns.keytab"] = ("KRB5-KEYTAB-PLACEHOLDER\n", 0o644)


_WEAK["bind1/db.example.com"] = ("""\
$TTL 60
@   IN SOA ns1.example.com. hostmaster.example.com. ( 1 300 600 3600 172800 )
    IN NS  ns1.example.com.
ns1 IN A   192.168.1.10
web IN A   203.0.113.10
www IN CNAME web.example.com.
www IN A   203.0.113.11
*   IN A   203.0.113.5
srv IN HINFO "Dell-R710" "Windows-2008"
info IN TXT "internal admin server room B"
""", 0o644)


_WEAK["bind1/db.legacy"] = ("""\
$TTL 3600
@ IN SOA ns1.dyn.example. hostmaster.dyn.example. ( 5 7200 1800 1209600 3600 )
  IN NS ns1.dyn.example.
  IN NS ns2.dyn.example.
  IN DNSKEY 257 3 5 AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh
  IN RRSIG SOA 5 2 3600 20261201000000 20261101000000 12345 dyn.example. AbCd
ns1 IN A 203.0.113.53
ns2 IN A 203.0.113.54
""", 0o644)


_WEAK["bind2/named.conf"] = ("""\
options {
    directory ".";
    dnssec-validation yes;
    rate-limit { responses-per-second 5; };
};
logging { channel s { syslog daemon; }; category security { s; }; };
zone "two.example" { type primary; file "db.two"; };
zone "nosoa.example" { type primary; file "db.nosoa"; };
""", 0o640)


_WEAK["bind2/db.two"] = ("""\
$TTL 3600
@ IN SOA ns1.two.example. hostmaster.two.example. ( 1 7200 1800 1209600 3600 )
  IN NS ns1.two.example.
  IN NS ns2.two.example.
ns1 IN A 203.0.113.61
ns2 IN A 198.51.100.61
""", 0o644)


_WEAK["bind2/db.nosoa"] = ("ns1 IN A 203.0.113.70\n", 0o644)


_WEAK["pdns/pdns.conf"] = ("""\
# weak PowerDNS authoritative (OBindX demo)
launch=
api=yes
api-key=
webserver=yes
webserver-address=0.0.0.0
webserver-allow-from=0.0.0.0/0,::/0
disable-axfr=no
allow-axfr-ips=0.0.0.0/0
gmysql-password=%DBPW%
version-string=full
dnsupdate=yes
allow-dnsupdate-from=0.0.0.0/0
slave=yes
default-ksk-algorithm=rsasha1
""", 0o644)


_WEAK["pdns2/pdns.conf"] = ("""\
launch=gpgsql
gpgsql-password=%DBPW2%
setuid=pdns
setgid=pdns
version-string=anonymous
api=yes
api-key=changeme
webserver-allow-from=127.0.0.1
disable-axfr=no
""", 0o600)


_WEAK["recursor/recursor.conf"] = ("""\
allow-from=0.0.0.0/0, ::/0
local-address=0.0.0.0
webserver=yes
api-key=
webserver-allow-from=0.0.0.0/0
dnssec=off
qname-minimization=no
""", 0o644)


_WEAK["recursor2/recursor.conf"] = ("""\
webserver=yes
api-key=weakkey1
version-string=anonymous
""", 0o600)


_WEAK["unbound/unbound.conf"] = ("""\
# weak unbound (OBindX demo)
server:
    interface: 0.0.0.0
    interface: ::0
    access-control: 0.0.0.0/0 allow
    access-control: ::/0 allow
    username: ""
    hide-identity: no
    harden-glue: no
    harden-dnssec-stripped: no
    qname-minimisation: no
    aggressive-nsec: no
    val-permissive-mode: yes
    module-config: "iterator"

remote-control:
    control-enable: yes
    control-interface: 0.0.0.0
    control-use-cert: no
    control-key-file: "unbound_control.key"
""", 0o644)


_WEAK["unbound/unbound_control.key"] = ("%CTLKEY%\n", 0o644)


_WEAK["knot/kresd.conf"] = ("""\
-- weak Knot Resolver (OBindX demo)
net.listen('0.0.0.0', 53, { kind = 'dns' })
net.listen(net.eth0, 8453, { kind = 'webmgmt' })
modules.load('view')
view:addr('0.0.0.0/0', policy.all(policy.PASS))
trust_anchors.remove('.')
policy.add(policy.all(policy.FORWARD({'8.8.8.8', '1.1.1.1'})))
""", 0o644)


_DEMO_EXPECTED: List[str] = sorted(
    r for r in RULES if r not in ("BIND-003", "BIND-004", "BIND-009", "GEN-003")
) + ["BIND-003", "BIND-004", "BIND-009", "GEN-003"]


_DEMO_SECRETS = [_DEMO_TSIG, _DEMO_DBPW, _DEMO_DBPW2, _DEMO_CTLKEY]


def _subst(body: str) -> str:
    return (body.replace("%TSIG%", _DEMO_TSIG).replace("%DBPW%", _DEMO_DBPW)
                .replace("%DBPW2%", _DEMO_DBPW2).replace("%CTLKEY%", _DEMO_CTLKEY))


def _write_fixture(base: Path, rel: str, body: str, mode: int) -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(_subst(body), encoding="utf-8")
    os.chmod(p, mode)
    return p


def build_weak_set(base: Path) -> List[Tuple[str, Path]]:
    for rel, (body, mode) in _WEAK.items():
        _write_fixture(base, rel, body, mode)
    return [("bind", base / "bind1"), ("bind", base / "bind2" / "named.conf"),
            ("pdns", base / "pdns" / "pdns.conf"), ("pdns", base / "pdns2" / "pdns.conf"),
            ("recursor", base / "recursor" / "recursor.conf"),
            ("recursor", base / "recursor2" / "recursor.conf"),
            ("unbound", base / "unbound" / "unbound.conf"),
            ("knot", base / "knot" / "kresd.conf")]


def build_hardened_set(base: Path) -> List[Tuple[str, Path]]:
    targets: List[Tuple[str, Path]] = []
    for prod, files in TEMPLATES.items():
        for name, body in files.items():
            mode = 0o640 if name in ("keys.conf", "pdns.conf") else 0o644
            if prod == "bind" and name == "keys.conf":
                body = body.replace("REPLACE-WITH-rndc-confgen-OUTPUT", _DEMO_TSIG)
            _write_fixture(base / prod, name, body, mode)
        main = next(iter(files))
        targets.append((prod, base / prod / main))
    signed = base / "bind" / "db.example.com.signed"
    signed.write_text("; inline-signed copy (demo)\n@ IN DNSKEY 257 3 13 mdsswUyr3DPW\n", encoding="utf-8")
    os.chmod(signed, 0o644)
    return targets


def _leaks(report: Dict[str, Any]) -> List[str]:
    blobs = [fn(report) for fn, _ in EXPORTERS.values()]
    blob = "\n".join(blobs)
    leaked = []
    for s in _DEMO_SECRETS:
        for frag in (s, s[4:20]):
            if frag in blob:
                leaked.append(s[:4] + "…")
                break
    return leaked


def run_demo(quiet: bool = False) -> int:
    """Build weak + hardened fixture sets, audit both, verify detections; returns exit code."""
    tmp = Path(tempfile.mkdtemp(prefix="obindx-demo-"))
    rc = 0
    try:
        weak = build_weak_set(tmp / "weak")
        hard = build_hardened_set(tmp / "hardened")
        empty = tmp / "empty"
        empty.mkdir()
        wr = run_audit(weak, None)
        er = run_audit(discover(str(empty)), str(empty))
        hr = run_audit(hard, None)
        got = {f["rule"] for f in wr["findings"]} | {f["rule"] for f in er["findings"]}
        missed = [r for r in _DEMO_EXPECTED if r not in got and r not in ("BIND-003", "BIND-004", "BIND-009")]
        b2 = {f["rule"] for f in wr["findings"] if "bind2" in f["file"]}
        missed += [r for r in ("BIND-003", "BIND-004", "BIND-009") if r not in b2]
        bad_hard = [f for f in hr["findings"] if f["severity"] in ("critical", "high", "medium")]
        leaks = _leaks(wr) + _leaks(hr)
        disc = discover(str(tmp / "weak"))
        if not quiet:
            print_header("OBindX Self-Test (--demo)")
            info(f"Temporary fixtures: {tmp}")
            section("Weak configuration set")
            sc = wr["score"]
            print(f"  │ {len(wr['files'])} files, {len(wr['findings'])} findings, "
                  f"score {sc['score']} grade {color(sc['grade'], grade_color(sc['grade']))}")
            print(f"  │ distinct rules fired: {len(got)} / expected {len(_DEMO_EXPECTED)}")
            section("Hardened configuration set (templates)")
            hs = hr["score"]
            print(f"  │ {len(hr['files'])} files, {len(hr['findings'])} findings, "
                  f"score {hs['score']} grade {color(hs['grade'], grade_color(hs['grade']))}")
            for f in hr["findings"]:
                print(f"  │   {sev_label(f['severity'])} {f['rule']} {f['title']}")
            section("Discovery")
            print(f"  │ auto-discovered {len(disc)} config file(s) in weak tree; "
                  f"empty tree → {'GEN-003' if er['findings'] else 'nothing'}")
            section("Checks")
        checks = [
            ("all expected detections fired", not missed, ", ".join(missed)),
            ("hardened set has no medium+ findings", not bad_hard,
             ", ".join(f["rule"] for f in bad_hard)),
            ("hardened score ≥ 90", hr["score"]["score"] >= 90, str(hr["score"]["score"])),
            ("weak set graded F", wr["score"]["grade"] == "F", wr["score"]["grade"]),
            ("no secrets leaked in any export format", not leaks, ", ".join(leaks)),
            ("discovery found all products", len({p for p, _ in disc}) >= 4,
             ",".join(sorted({p for p, _ in disc}))),
            ("SARIF export is valid JSON", bool(json.loads(report_to_sarif(wr))["runs"]), ""),
        ]
        for name, passed, extra in checks:
            if not quiet:
                (ok if passed else err)(name + (f"  [{extra}]" if extra and not passed else ""))
            if not passed:
                rc = 3
        if not quiet:
            print()
            if rc == 0:
                ok(color("Self-test PASSED", C.GREEN + C.BOLD))
            else:
                err("Self-test FAILED")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if not quiet:
            info("Temporary fixtures removed.")
    return rc
