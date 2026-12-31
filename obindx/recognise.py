from __future__ import annotations

import re
from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*(?:options|zone|view|acl|key|controls|logging|include|server|statistics-channels|trusted-keys|managed-keys|trust-anchors|masters|primaries|tls|http|dnssec-policy|remote-servers|directory|recursion|listen-on(?:-v6)?|allow-\w[\w-]*|forwarders|dnssec-validation|rate-limit|channel|category)\b[^=\n:]*[{;] | ^\s*(?:launch|setuid|setgid|local-\w[\w-]*|api|api-key|webserver[\w-]*|allow-[\w-]+|disable-axfr|include-dir|config-dir|dnssec|version-string|security-poll-suffix|forward-zones[\w-]*|dont-query|daemon|guardian|(?:gmysql|gpgsql|gsqlite3|bind|lmdb)-[\w-]+|lua-[\w-]+|hint-file|master|slave|primary|secondary|default-\w[\w-]*|socket-dir|max-[\w-]+|quiet|loglevel|chroot|threads|also-notify|dnsupdate|trace|etc-hosts-file|serve-rfc1918|export-etc-hosts|public-suffix-list-file|query-local-address)\+?\s*\+?= | ^\s*(?:server|remote-control|forward-zone|stub-zone|auth-zone|local-zone|view|python|dynlib|cachedb|rpz|include|include-toplevel|interface|access-control|harden-\w[\w-]*|hide-\w+|root-hints|auto-trust-anchor-file|trust-anchor[\w-]*|do-\w[\w-]*|control-enable|verbosity|local-data|private-address|dnscrypt|qname-minimisation\w*|prefetch|num-threads)\s*: | \b(?:net\.\w+|modules(?:\.\w+)?|trust_anchors\.\w+|policy\.\w+|cache\.\w+|user|view:\w+|hints\.\w+|http\.\w+|log_level|verbose|option)\s*(?:\(|=\s*\{) | ^[^;\n]*\s(?:SOA|NS|AAAA?|MX|CNAME|TXT|PTR|SRV|DNSKEY|RRSIG|NSEC3?|CAA|DS)\s+\S""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    path = Path(path)
    try:
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "not found"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no DNS server setting in it"
