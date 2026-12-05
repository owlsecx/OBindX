from __future__ import annotations

from typing import Dict

TEMPLATES: Dict[str, Dict[str, str]] = {}


TEMPLATES["bind"] = {"named.conf": """\
// OBindX hardened authoritative BIND 9 template — owlsec.org
// Recursion is OFF: run recursive service on a separate instance.
include "/etc/bind/keys.conf";      // keys file: chmod 0640 root:bind

acl "secondaries" { 192.0.2.54; 198.51.100.54; };

options {
    directory "/var/cache/bind";
    version "none";
    hostname none;
    server-id none;

    listen-on { 127.0.0.1; 192.0.2.53; };
    listen-on-v6 { ::1; };

    recursion no;
    allow-recursion { none; };
    allow-query-cache { none; };
    allow-query { any; };
    allow-transfer { none; };
    allow-update { none; };
    notify explicit;

    dnssec-validation auto;
    minimal-responses yes;
    auth-nxdomain no;

    rate-limit {
        responses-per-second 10;
        window 5;
        slip 2;
    };
};

controls {
    inet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { "rndc-key"; };
};

logging {
    channel security_log {
        file "/var/log/named/security.log" versions 5 size 10m;
        severity info;
        print-time yes;
    };
    category default { security_log; };
    category security { security_log; };
    category xfer-out { security_log; };
    category update { security_log; };
};

zone "example.com" {
    type primary;
    file "db.example.com";
    dnssec-policy default;
    inline-signing yes;
    allow-transfer { key "xfer-key"; };
    also-notify { 192.0.2.54; };
};
""", "keys.conf": """\
// generate with: tsig-keygen -a hmac-sha256 xfer-key ; rndc-confgen -a
key "rndc-key" {
    algorithm hmac-sha256;
    secret "REPLACE-WITH-rndc-confgen-OUTPUT";
};
key "xfer-key" {
    algorithm hmac-sha256;
    secret "REPLACE-WITH-tsig-keygen-OUTPUT";
};
""", "db.example.com": """\
$TTL 3600
@   IN SOA ns1.example.com. hostmaster.example.com. (
        2026101501 ; serial
        7200       ; refresh
        1800       ; retry
        1209600    ; expire
        3600 )     ; negative TTL
    IN NS  ns1.example.com.
    IN NS  ns2.example.net.
    IN MX  10 mail.example.com.
    IN CAA 0 issue "letsencrypt.org"
ns1 IN A   192.0.2.53
www IN A   192.0.2.80
mail IN A  192.0.2.25
"""}


TEMPLATES["pdns"] = {"pdns.conf": """\
# OBindX hardened PowerDNS Authoritative template — chmod 0640 root:pdns
launch=gsqlite3
gsqlite3-database=/var/lib/powerdns/pdns.sqlite3
setuid=pdns
setgid=pdns
local-address=192.0.2.53
version-string=anonymous
disable-axfr=yes
dnsupdate=no
default-ksk-algorithm=ecdsa256
default-zsk-algorithm=ecdsa256
api=yes
# pdnsutil hash-password  → paste the $scrypt$ hash
api-key=$scrypt$ln=10,p=1,r=8$REPLACE$REPLACE
webserver=yes
webserver-address=127.0.0.1
webserver-port=8081
webserver-allow-from=127.0.0.1,::1
webserver-password=$scrypt$ln=10,p=1,r=8$REPLACE$REPLACE
"""}


TEMPLATES["recursor"] = {"recursor.conf": """\
# OBindX hardened PowerDNS Recursor template
local-address=127.0.0.1,192.0.2.10
allow-from=127.0.0.0/8,10.0.0.0/8,192.168.0.0/16,::1/128
dnssec=validate
qname-minimization=yes
version-string=anonymous
webserver=no
setuid=pdns-recursor
setgid=pdns-recursor
"""}


TEMPLATES["unbound"] = {"unbound.conf": """\
# OBindX hardened Unbound template
server:
    interface: 127.0.0.1
    interface: ::1
    port: 53
    access-control: 0.0.0.0/0 refuse
    access-control: ::/0 refuse
    access-control: 127.0.0.0/8 allow
    access-control: 10.0.0.0/8 allow
    access-control: ::1/128 allow
    username: "unbound"
    hide-identity: yes
    hide-version: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    harden-referral-path: yes
    harden-algo-downgrade: yes
    harden-large-queries: yes
    qname-minimisation: yes
    aggressive-nsec: yes
    val-permissive-mode: no
    deny-any: yes
    use-caps-for-id: yes
    module-config: "validator iterator"
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
    private-address: fd00::/8
    private-address: fe80::/10
    ip-ratelimit: 100
    ratelimit: 1000
    unwanted-reply-threshold: 10000000

remote-control:
    control-enable: yes
    control-interface: /run/unbound.ctl
"""}


TEMPLATES["knot"] = {"kresd.conf": """\
-- OBindX hardened Knot Resolver (kresd) template
net.listen('127.0.0.1', 53, { kind = 'dns' })
net.listen('192.0.2.10', 53, { kind = 'dns' })
net.listen('127.0.0.1', 8453, { kind = 'webmgmt' })

modules.load('view')
view:addr('127.0.0.0/8', policy.all(policy.PASS))
view:addr('192.0.2.0/24', policy.all(policy.PASS))
view:addr('0.0.0.0/0', policy.all(policy.DENY))
view:addr('::/0', policy.all(policy.DENY))

-- DNSSEC: default root trust anchor managed by RFC 5011
trust_anchors.add_file('/var/lib/knot-resolver/root.keys')

policy.add(policy.all(policy.TLS_FORWARD({
    {'9.9.9.9', hostname = 'dns.quad9.net'},
})))
cache.size = 100 * MB
"""}


def render_template(product: str) -> str:
    t = TEMPLATES.get(product, {})
    out = []
    for name, body in t.items():
        out.append(f"### ===== {name} =====")
        out.append(body)
    return "\n".join(out)
