from __future__ import annotations

from typing import Dict

class Rule:
    """Static description of one check: severity, mapping and remediation."""

    __slots__ = ("rid", "product", "severity", "title", "cwe", "mitre",
                 "description", "remediation", "refs")

    def __init__(self, rid: str, product: str, severity: str, title: str,
                 cwe: str, mitre: str, description: str, remediation: str,
                 refs: str = "") -> None:
        self.rid = rid
        self.product = product
        self.severity = severity
        self.title = title
        self.cwe = cwe
        self.mitre = mitre
        self.description = description
        self.remediation = remediation
        self.refs = refs

    def to_dict(self) -> Dict[str, str]:
        return {k: getattr(self, k) for k in self.__slots__}


RULES: Dict[str, Rule] = {}


def _r(rid: str, product: str, severity: str, title: str, cwe: str, mitre: str,
       description: str, remediation: str, refs: str = "") -> None:
    RULES[rid] = Rule(rid, product, severity, title, cwe, mitre,
                      description, remediation, refs)


_AMP = "T1498.002"   # Network DoS: Reflection Amplification


_TRANSFER = "T1590.002"  # Gather Victim Network Info: DNS


_EXPOSE = "T1133"    # External Remote Services


_DISC = "T1592.002"  # Gather Victim Host Info: Software


_POISON = "T1557"    # Adversary-in-the-Middle


_CRED = "T1552.001"  # Unsecured Credentials: Credentials in Files


_HIJACK = "T1584.002"  # Compromise Infrastructure: DNS Server


_IMPAIR = "T1562.001"  # Impair Defenses


_r("BIND-001", "bind", "critical", "Open recursive resolver (recursion for any client)",
   "CWE-406", _AMP,
   "Recursion is enabled and the recursion/query ACL matches 'any'. Anyone on the "
   "Internet can use this server for DNS reflection/amplification attacks and cache snooping.",
   "Set 'allow-recursion { localhost; localnets; };' (or your client prefixes) and "
   "'allow-query-cache' to the same ACL, or 'recursion no;' on authoritative servers.",
   "https://kb.isc.org/docs/aa-00269")


_r("BIND-002", "bind", "high", "Zone transfers (AXFR/IXFR) allowed to any host",
   "CWE-200", _TRANSFER,
   "allow-transfer matches 'any'. Attackers can dump entire zones, enumerating every "
   "host name and internal naming convention.",
   "Restrict with 'allow-transfer { key xfer-key; };' or a secondary-server ACL; "
   "use 'allow-transfer { none; };' globally and open it per zone.")


_r("BIND-003", "bind", "medium", "allow-transfer not restricted globally on an authoritative server",
   "CWE-1188", _TRANSFER,
   "The server hosts primary zones but no global allow-transfer is set. BIND's "
   "default for allow-transfer is 'any' in older releases and per-zone mistakes are easy to make.",
   "Add 'allow-transfer { none; };' in options and grant transfers per zone with TSIG.")


_r("BIND-004", "bind", "low", "BIND version string not hidden", "CWE-200", _DISC,
   "No 'version' statement hides the software version. 'dig CH TXT version.bind' "
   "reveals the exact BIND release, helping attackers pick exploits.",
   "Add 'version \"none\";' (and optionally 'hostname none; server-id none;') to options.")


_r("BIND-005", "bind", "medium", "Real version string disclosed in 'version' statement",
   "CWE-200", _DISC,
   "The version statement contains something that looks like a real BIND release.",
   "Use 'version \"none\";' or an uninformative string.")


_r("BIND-006", "bind", "low", "hostname / server-id disclosed", "CWE-200", _DISC,
   "hostname or server-id is set to the real host name, disclosed via CH TXT "
   "hostname.bind / id.server queries.", "Set 'hostname none;' and 'server-id none;'.")


_r("BIND-007", "bind", "low", "Listening on all interfaces", "CWE-1327", _EXPOSE,
   "listen-on / listen-on-v6 matches 'any'. Combined with permissive ACLs this exposes "
   "the service on every interface, including management networks.",
   "Bind only to the required addresses: 'listen-on { 127.0.0.1; 192.0.2.53; };'.")


_r("BIND-008", "bind", "high", "DNSSEC validation disabled", "CWE-345", _POISON,
   "dnssec-validation is 'no' on a recursive server. Responses are not validated, so "
   "cache poisoning and spoofed answers go undetected.",
   "Set 'dnssec-validation auto;' (uses the built-in root trust anchor).")


_r("BIND-009", "bind", "medium", "dnssec-validation yes without trust anchors", "CWE-345", _POISON,
   "dnssec-validation 'yes' requires explicitly configured trust anchors; none were "
   "found, so validation will fail or be ineffective.",
   "Use 'dnssec-validation auto;' or configure 'trust-anchors { . initial-key ...; };'.")


_r("BIND-010", "bind", "low", "Deprecated static trusted-keys / managed-keys", "CWE-1104", _POISON,
   "trusted-keys (static) or managed-keys are deprecated; static root keys break on "
   "KSK rollover and silently disable validation.",
   "Replace with 'trust-anchors { ... initial-key ... };' or 'dnssec-validation auto;'.")


_r("BIND-011", "bind", "medium", "Response Rate Limiting (rate-limit) not configured",
   "CWE-770", _AMP,
   "No rate-limit block is configured. Authoritative servers without RRL are prime "
   "reflection/amplification sources.",
   "Add 'rate-limit { responses-per-second 10; window 5; };' in options.")


_r("BIND-012", "bind", "low", "response-policy (RPZ) declared but empty", "CWE-1164", _IMPAIR,
   "A response-policy statement exists but lists no zones; DNS firewalling is "
   "assumed but not enforced.",
   "List RPZ zones: 'response-policy { zone \"rpz.local\"; };' or remove the statement.")


_r("BIND-013", "bind", "high", "query-source uses a fixed source port", "CWE-330", _POISON,
   "query-source / query-source-v6 pins a fixed UDP port. Source port randomisation is "
   "the main defence against Kaminsky-style cache poisoning.",
   "Remove the 'port N' clause from query-source so BIND randomises ports.")


_r("BIND-014", "bind", "low", "tkey-gssapi configured — verify keytab protection", "CWE-522", _CRED,
   "GSS-TSIG (tkey-gssapi-keytab / credential) is enabled. The Kerberos keytab grants "
   "dynamic-update rights and must be root/named-only.",
   "Ensure the keytab is mode 0600/0640 owned by root:named and update-policy is tight.")


_r("BIND-015", "bind", "critical", "rndc controls reachable from any address", "CWE-284", _EXPOSE,
   "A 'controls { inet * allow { any; } ... }' channel exposes rndc (reload, stop, "
   "dumpdb, freeze) to the network.",
   "Use 'controls { inet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { rndc-key; }; };'.")


_r("BIND-016", "bind", "high", "rndc controls channel without keys", "CWE-306", _EXPOSE,
   "The controls inet channel has no 'keys' clause (falls back to rndc.key defaults "
   "or none), weakening authentication of rndc commands.",
   "Generate a key with 'rndc-confgen -a' and add 'keys { rndc-key; };'.")


_r("BIND-017", "bind", "high", "TSIG key material in world-readable file", "CWE-732", _CRED,
   "A file containing a TSIG/rndc 'secret' is readable by all local users. Anyone can "
   "forge zone transfers, dynamic updates or rndc commands.",
   "chown root:bind and chmod 0640 (or 0600) every key file and named.conf with secrets.")


_r("BIND-018", "bind", "critical", "Dynamic update allowed from any host", "CWE-284", _HIJACK,
   "A primary zone has 'allow-update { any; }'. Anyone can add, change or delete "
   "records — full DNS hijack.",
   "Use 'update-policy { grant key-name zonesub ANY; };' with TSIG keys, or remove.")


_r("BIND-019", "bind", "low", "Zone statement is empty or incomplete", "CWE-1164", "",
   "A zone block declares no 'type' or a primary zone has no 'file'; BIND will refuse "
   "to load it or behave unexpectedly.", "Complete or remove the zone statement.")


_r("BIND-020", "bind", "medium", "Zone file referenced but missing (lame zone)",
   "CWE-1164", _HIJACK,
   "A primary zone points to a file that does not exist. The server will be lame for "
   "the zone; dangling delegations are a subdomain-takeover precursor.",
   "Create the zone file or remove the zone and its delegation.")


_r("BIND-021", "bind", "high", "allow-query-cache open to any", "CWE-200", _AMP,
   "allow-query-cache matches 'any': cached answers (and cache snooping) are available "
   "to everyone and amplification is possible.",
   "Set 'allow-query-cache { localhost; localnets; };'.")


_r("BIND-022", "bind", "high", "allow-update-forwarding open to any", "CWE-284", _HIJACK,
   "Secondary forwards dynamic updates from any client to the primary.",
   "Remove allow-update-forwarding or restrict it to TSIG keys.")


_r("BIND-023", "bind", "high", "update-policy grants wildcard rights", "CWE-269", _HIJACK,
   "update-policy contains a 'grant *' or a rule matching every name/type, allowing "
   "broad record modification.",
   "Grant only specific keys, name types (self, subdomain, zonesub) and RR types.")


_r("BIND-024", "bind", "medium", "Weak TSIG algorithm (hmac-md5 / hmac-sha1)", "CWE-327", _CRED,
   "A key uses hmac-md5 or hmac-sha1. Use SHA-256 or better.",
   "Regenerate with 'tsig-keygen -a hmac-sha256 name'.")


_r("BIND-025", "bind", "low", "auth-nxdomain yes", "CWE-1188", "",
   "auth-nxdomain yes makes a recursive server assert authority for NXDOMAIN "
   "answers it did not originate.", "Set 'auth-nxdomain no;' (default).")


_r("BIND-026", "bind", "medium", "statistics-channels exposed to any", "CWE-200", _DISC,
   "statistics-channels listen on a non-loopback address with allow any; the XML/JSON "
   "statistics disclose zones, memory and query data.",
   "Bind statistics to 127.0.0.1 and 'allow { 127.0.0.1; }'.")


_r("BIND-027", "bind", "medium", "Secondary zone without primaries/masters", "CWE-1164", "",
   "A zone of type secondary/slave lists no primaries; it will never transfer and goes "
   "lame after expiry.", "Add 'primaries { 192.0.2.1 key xfer; };'.")


_r("BIND-028", "bind", "low", "Query / security logging not configured", "CWE-778", _IMPAIR,
   "No logging block (or no security/xfer categories). Abuse such as AXFR attempts or "
   "update denials will not be recorded.",
   "Add a logging block with channels for security, xfer-in/out, update and rpz.")


_r("BIND-029", "bind", "low", "minimal-responses disabled", "CWE-406", _AMP,
   "minimal-responses no adds authority/additional data to every answer, increasing "
   "the amplification factor.", "Set 'minimal-responses yes;' (or no-auth-recursive).")


_r("BIND-030", "bind", "low", "DNSSEC disabled via dnssec-enable no", "CWE-345", _POISON,
   "dnssec-enable no (obsolete since 9.16) disables DNSSEC processing on older builds.",
   "Remove dnssec-enable and use dnssec-validation auto.")


_r("BIND-031", "bind", "low", "empty-zones-enable no", "CWE-200", "T1590",
   "Disabling built-in empty zones leaks RFC1918 / reverse lookups to the Internet "
   "root and AS112 servers.", "Remove 'empty-zones-enable no;'.")


_r("BIND-032", "bind", "info", "Forwarding without DNSSEC validation", "CWE-345", _POISON,
   "forwarders are configured with 'forward only' while validation is disabled; you "
   "fully trust the upstream resolver.",
   "Enable dnssec-validation auto or forward over an authenticated channel.")


_r("BIND-033", "bind", "medium", "allow-notify open to any", "CWE-284", _HIJACK,
   "allow-notify matches 'any': any host can trigger refresh storms on secondary zones.",
   "Restrict allow-notify to your primaries or remove it (primaries are allowed by default).")


_r("BIND-034", "bind", "info", "also-notify configured globally", "CWE-200", _TRANSFER,
   "also-notify in options sends NOTIFY for every zone to the listed hosts; make sure "
   "all of them are trusted secondaries.", "Move also-notify into the specific zones that need it.")


_r("BIND-035", "bind", "info", "include target could not be resolved", "CWE-1164", "",
   "An include statement references a file that was not found under the audit root.",
   "Verify the path; audit with --root pointing at the server filesystem image.")


_r("BIND-036", "bind", "medium", "Inline TSIG secret in named.conf", "CWE-798", _CRED,
   "A key block with its 'secret' is embedded directly in a main config file that "
   "is commonly world-readable and shipped to backups / VCS.",
   "Move keys to a separate 0640 file and 'include' it.")


_r("BIND-037", "bind", "high", "Recursion on a server that also hosts primary zones",
   "CWE-1188", _POISON,
   "Mixing authoritative primary zones with open-ish recursion enables cache poisoning "
   "of authoritative data and amplification. ISC recommends separating roles.",
   "Run authoritative and recursive service on separate instances, 'recursion no;' here.")


_r("ZONE-001", "zone", "medium", "Zone file has no SOA record", "CWE-1164", "",
   "No SOA record was found; the zone will not load.", "Add an SOA at the apex with sane timers.")


_r("ZONE-002", "zone", "low", "Weak SOA timers", "CWE-1188", "",
   "SOA refresh/retry/expire/minimum are outside RFC 1912 guidance (e.g. expire < 1 "
   "week, refresh < 20 min, negative TTL > 1 day).",
   "Typical: refresh 3600-86400, retry 600-7200, expire 1209600-2419200, minimum 300-86400.")


_r("ZONE-003", "zone", "medium", "Fewer than two NS records", "CWE-1188", "T1498",
   "RFC 1034/2182 requires at least two name servers on separate networks; a single NS "
   "is a single point of failure.", "Add a second (geographically separate) NS.")


_r("ZONE-004", "zone", "high", "Zone unsigned although DNSSEC policy requires signing",
   "CWE-345", _POISON,
   "The zone has dnssec-policy / inline-signing / auto-dnssec configured, but neither "
   "the zone file nor a .signed companion contains DNSKEY/RRSIG records.",
   "Check key directory permissions and 'rndc signing -list zone'; re-sign the zone.")


_r("ZONE-005", "zone", "medium", "Weak DNSKEY algorithm", "CWE-327", _POISON,
   "DNSKEY uses RSAMD5 (1), DSA (3/6) or RSASHA1 (5/7), which are deprecated (RFC 8624).",
   "Roll to ECDSAP256SHA256 (13) or ED25519 (15).")


_r("ZONE-006", "zone", "medium", "Private (RFC1918) addresses in zone data", "CWE-200", "T1590.005",
   "A/AAAA records point to RFC1918/ULA addresses, leaking internal topology when the "
   "zone is public.", "Serve internal records only from an internal view / split-horizon zone.")


_r("ZONE-007", "zone", "low", "Wildcard record present", "CWE-1188", "T1584.001",
   "Wildcards answer for every name, masking typos and enabling phishing subdomains.",
   "Remove wildcards unless strictly required.")


_r("ZONE-008", "zone", "info", "Very low default TTL", "CWE-400", "",
   "$TTL below 300 s increases query load and amplification surface.",
   "Use $TTL of at least 300 s (3600 is typical).")


_r("ZONE-009", "zone", "medium", "CNAME at zone apex or alongside other data", "CWE-1164", "",
   "CNAME records may not coexist with other records (RFC 1034); at the apex this breaks SOA/NS.",
   "Replace with A/AAAA or an ALIAS/ANAME feature.")


_r("ZONE-010", "zone", "low", "Informational records disclose host details", "CWE-200", _DISC,
   "HINFO / TXT records reveal OS, hardware or internal notes.",
   "Remove HINFO and descriptive TXT records from public zones.")


_r("PDNS-001", "pdns", "critical", "REST API enabled without api-key", "CWE-306", _HIJACK,
   "api=yes but api-key is empty: the HTTP API (zone CRUD) is unauthenticated.",
   "Set a long random 'api-key=' (hashed in 4.6+) and restrict webserver-allow-from.")


_r("PDNS-002", "pdns", "high", "Weak or default api-key", "CWE-521", _CRED,
   "api-key is short or a well-known default (changeme, secret, pdns...).",
   "Generate with 'pdnsutil hash-password' or 'openssl rand -hex 32'.")


_r("PDNS-003", "pdns", "high", "Webserver reachable from any network", "CWE-284", _EXPOSE,
   "webserver-allow-from contains 0.0.0.0/0 or ::/0.",
   "webserver-allow-from=127.0.0.1,::1 (plus a management subnet).")


_r("PDNS-004", "pdns", "medium", "Webserver bound to all interfaces", "CWE-1327", _EXPOSE,
   "webserver-address is 0.0.0.0/:: — the API/stats port is exposed on every interface.",
   "webserver-address=127.0.0.1")


_r("PDNS-005", "pdns", "high", "AXFR allowed from any address", "CWE-200", _TRANSFER,
   "allow-axfr-ips includes 0.0.0.0/0 or ::/0 while AXFR is enabled.",
   "Limit allow-axfr-ips to secondaries, or disable-axfr=yes; use TSIG.")


_r("PDNS-006", "pdns", "info", "AXFR explicitly enabled", "CWE-200", _TRANSFER,
   "disable-axfr=no is set explicitly; confirm allow-axfr-ips is restrictive.",
   "Prefer disable-axfr=yes on servers without secondaries.")


_r("PDNS-007", "pdns", "high", "Backend database password in world-readable config",
   "CWE-732", _CRED,
   "g*sql-password is stored in a file readable by all users.",
   "chmod 0640 root:pdns; consider include-dir with a restricted file.")


_r("PDNS-008", "pdns", "info", "Backend password stored in configuration (masked)",
   "CWE-260", _CRED,
   "A backend password is stored in plain text; permissions look restrictive.",
   "Keep the file at 0640 and exclude it from backups/VCS.")


_r("PDNS-009", "pdns", "medium", "No backend configured (launch empty)", "CWE-1164", "",
   "launch= is missing or empty; the server will serve nothing (or fall back unexpectedly).",
   "Set 'launch=gsqlite3' / 'gmysql' / 'bind' as appropriate.")


_r("PDNS-010", "pdns", "medium", "Webserver enabled without password", "CWE-306", _EXPOSE,
   "webserver=yes without webserver-password exposes statistics and config dumps.",
   "Set webserver-password (hashed) or disable the webserver.")


_r("PDNS-011", "pdns", "low", "Full version string disclosed", "CWE-200", _DISC,
   "version-string is not 'anonymous' (default 'full').", "version-string=anonymous")


_r("PDNS-012", "pdns", "medium", "Runs without dropping privileges", "CWE-250", "T1068",
   "setuid/setgid are not configured; pdns_server may run as root.",
   "setuid=pdns and setgid=pdns (or rely on systemd DynamicUser).")


_r("PDNS-013", "pdns", "critical", "RFC2136 dynamic updates from any host", "CWE-284", _HIJACK,
   "dnsupdate=yes and allow-dnsupdate-from covers 0.0.0.0/0 or ::/0.",
   "Restrict allow-dnsupdate-from and require TSIG (TSIG-ALLOW-DNSUPDATE metadata).")


_r("PDNS-014", "pdns", "low", "NOTIFY accepted from any address", "CWE-284", _HIJACK,
   "secondary/slave=yes with allow-notify-from covering everyone.",
   "allow-notify-from=<primary addresses>")


_r("PDNS-015", "pdns", "medium", "Weak default DNSSEC algorithm", "CWE-327", _POISON,
   "default-ksk-algorithm / default-zsk-algorithm is RSASHA1 or similar.",
   "Use ecdsa256 or ed25519.")


_r("REC-001", "recursor", "critical", "Open recursor (allow-from any)", "CWE-406", _AMP,
   "allow-from includes 0.0.0.0/0 or ::/0: an open resolver usable for amplification.",
   "allow-from=127.0.0.0/8,10.0.0.0/8,192.168.0.0/16,::1/128")


_r("REC-002", "recursor", "high", "Recursor API/webserver without api-key", "CWE-306", _EXPOSE,
   "webserver/api is enabled while api-key is empty.",
   "Set a strong api-key and restrict webserver-allow-from.")


_r("REC-003", "recursor", "high", "Recursor webserver reachable from any network",
   "CWE-284", _EXPOSE,
   "webserver-allow-from includes 0.0.0.0/0 or ::/0.", "webserver-allow-from=127.0.0.1,::1")


_r("REC-004", "recursor", "high", "DNSSEC validation disabled", "CWE-345", _POISON,
   "dnssec=off or process-no-validate: answers are not validated.", "dnssec=validate")


_r("REC-005", "recursor", "low", "QNAME minimisation disabled", "CWE-359", "T1040",
   "qname-minimization=no sends full query names to every authoritative server.",
   "qname-minimization=yes")


_r("REC-006", "recursor", "low", "Recursor version string disclosed", "CWE-200", _DISC,
   "version-string is not neutral.", "version-string=anonymous (or a blank neutral string)")


_r("REC-007", "recursor", "low", "Listening on all interfaces", "CWE-1327", _EXPOSE,
   "local-address=0.0.0.0 or ::; ensure allow-from and firewalls are correct.",
   "local-address=127.0.0.1,<client-facing IP>")


_r("REC-008", "recursor", "medium", "Weak or default recursor api-key", "CWE-521", _CRED,
   "api-key is short or a well-known default.", "Use a 32+ byte random api-key (hashed).")


_r("UNB-001", "unbound", "low", "Unbound listens on all interfaces", "CWE-1327", _EXPOSE,
   "interface: 0.0.0.0 / ::0 binds every address.",
   "List explicit interfaces (interface: 127.0.0.1, interface: 192.0.2.53).")


_r("UNB-002", "unbound", "critical", "Open resolver (access-control 0.0.0.0/0 allow)",
   "CWE-406", _AMP,
   "access-control allows the whole IPv4/IPv6 Internet to recurse.",
   "access-control: 0.0.0.0/0 refuse and allow only client networks.")


_r("UNB-003", "unbound", "medium", "harden-* protection disabled", "CWE-345", _POISON,
   "One or more harden-* options (glue, dnssec-stripped, below-nxdomain, referral-path, "
   "algo-downgrade, large-queries, short-bufsize) is set to 'no'.",
   "Set the harden-* options to yes (defaults for glue/dnssec-stripped/below-nxdomain).")


_r("UNB-004", "unbound", "low", "QNAME minimisation disabled", "CWE-359", "T1040",
   "qname-minimisation: no leaks full query names to upstream servers.", "qname-minimisation: yes")


_r("UNB-005", "unbound", "low", "Aggressive NSEC disabled", "CWE-400", _AMP,
   "aggressive-nsec: no — validated NSEC proofs are not reused (RFC 8198), raising load "
   "under random-subdomain attacks.", "aggressive-nsec: yes")


_r("UNB-006", "unbound", "high", "val-permissive-mode yes", "CWE-345", _POISON,
   "Validation failures are logged but bogus answers are still returned.",
   "val-permissive-mode: no")


_r("UNB-007", "unbound", "high", "remote-control enabled without TLS certificates",
   "CWE-306", _EXPOSE,
   "control-enable: yes with control-use-cert: no (or a non-local interface without "
   "certs) allows unauthenticated unbound-control.",
   "Keep control-interface on 127.0.0.1 or a unix socket; control-use-cert: yes.")


_r("UNB-008", "unbound", "critical", "remote-control exposed on a non-local interface",
   "CWE-284", _EXPOSE,
   "control-interface is 0.0.0.0/:: or a public address.",
   "control-interface: 127.0.0.1 (or /run/unbound.ctl)")


_r("UNB-009", "unbound", "low", "Identity / version not hidden", "CWE-200", _DISC,
   "hide-identity / hide-version is 'no'.", "hide-identity: yes and hide-version: yes")


_r("UNB-010", "unbound", "medium", "No DNSSEC trust anchor configured", "CWE-345", _POISON,
   "Neither auto-trust-anchor-file nor trust-anchor(-file) is set, or module-config "
   "lacks the validator; DNSSEC is not validated.",
   "auto-trust-anchor-file: \"/var/lib/unbound/root.key\" and module-config: \"validator iterator\".")


_r("UNB-011", "unbound", "low", "ANY queries not refused", "CWE-406", _AMP,
   "deny-any is not enabled; ANY answers are a classic amplification vector.", "deny-any: yes")


_r("UNB-012", "unbound", "low", "Privilege drop / chroot disabled", "CWE-250", "T1068",
   "username: \"\" or chroot: \"\" — unbound keeps root privileges or no jail.",
   "username: \"unbound\" and keep the default chroot.")


_r("UNB-013", "unbound", "low", "DNS-rebinding protection absent", "CWE-350", "T1557",
   "No private-address lines: public names may resolve to internal addresses (DNS rebinding).",
   "Add private-address: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fd00::/8, fe80::/10.")


_r("UNB-014", "unbound", "low", "No rate limiting", "CWE-770", _AMP,
   "Neither ratelimit nor ip-ratelimit is configured.", "ip-ratelimit: 100 / ratelimit: 1000")


_r("UNB-015", "unbound", "medium", "remote-control key/cert files world-readable", "CWE-732", _CRED,
   "unbound_control.key / unbound_server.key is readable by all users.",
   "chmod 0640 root:unbound the control key files.")


_r("KRES-001", "knot", "medium", "kresd listens on all interfaces", "CWE-1327", _EXPOSE,
   "net.listen on 0.0.0.0, :: or a whole interface list.",
   "net.listen('127.0.0.1') plus explicit client-facing addresses.")


_r("KRES-002", "knot", "critical", "Open resolver (no view ACL with public listener)",
   "CWE-406", _AMP,
   "kresd listens publicly and there is no view: ACL denying non-clients, or a view "
   "explicitly passes 0.0.0.0/0.",
   "modules.load('view'); view:addr('0.0.0.0/0', policy.all(policy.DENY)); allow client nets.")


_r("KRES-003", "knot", "high", "DNSSEC trust anchors disabled", "CWE-345", _POISON,
   "trust_anchors.remove('.') / trust_anchors.off / modules.unload('validate') or "
   "policy.TT / FLAGS('DNSSEC_CD') disables validation.",
   "Keep default trust anchors (trust_anchors.add_file with RFC 5011).")


_r("KRES-004", "knot", "medium", "HTTP/management endpoint on a public address", "CWE-284", _EXPOSE,
   "net.listen(..., {kind = 'webmgmt'}) or http module on 0.0.0.0/::.",
   "Bind webmgmt to 127.0.0.1 and protect with TLS.")


_r("KRES-005", "knot", "low", "Plain-text forwarding", "CWE-319", "T1040",
   "policy.FORWARD / STUB sends queries unencrypted to upstream resolvers.",
   "Use policy.TLS_FORWARD with hostname authentication.")


_r("KRES-006", "knot", "low", "No rate limiting", "CWE-770", _AMP,
   "No rate limiting (rate-limiting / 'rrl' module) configured on a public listener.",
   "Enable rate limiting on externally reachable listeners.")


_r("GEN-001", "generic", "high", "Configuration file is world-writable", "CWE-732", "T1574",
   "Any local user can modify the DNS server configuration.",
   "chmod o-w <file>; owner root, group of the daemon.")


_r("GEN-002", "generic", "info", "File could not be read or parsed", "CWE-20", "",
   "The file was skipped due to a read error or a syntax problem (details in evidence).",
   "Run named-checkconf / pdns_server --config / unbound-checkconf / kresd -c.")


_r("GEN-003", "generic", "info", "No DNS server configuration found", "", "",
   "Auto-discovery found nothing to audit under the given root.",
   "Pass explicit files with --bind/--pdns/--unbound/--knot.")
