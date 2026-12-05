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

__version__ = "1.0.1"
__author__ = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
