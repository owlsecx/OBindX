# OBindX — offline DNS server configuration auditor (read-only).
#
# Audits BIND 9 (named.conf + zone files), PowerDNS Authoritative & Recursor,
# Unbound and Knot Resolver configs for open-resolver / amplification, AXFR
# exposure, control exposure, version disclosure, DNSSEC gaps, weak TSIG and
# credential leaks. Strictly read-only and offline — never queries DNS.
#
# Author  : khaled.s.haddad
# Website : owlsec.org
# License : GPL-3.0

from .identity import __author__, __license__, __version__, __website__
