<h1 align="center">🦉 OBindX</h1>

<p align="center"><b>Offline DNS Server Configuration Auditor</b><br/>
BIND 9 · PowerDNS Auth/Recursor · Unbound · Knot Resolver · zone files · DNSSEC</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBindX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only DNS servers you administer. OBindX parses configuration offline and changes nothing. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBindX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBindX audits the configuration of the major DNS servers — BIND 9 (with its zone
files), PowerDNS Authoritative and Recursor, Unbound and Knot Resolver — for the
mistakes that turn a name server into an amplifier, a zone-transfer leak or a
poisoning target. It maps each finding to CWE + MITRE ATT&CK, scores the config
0–100 with an A+…F grade, and can print a hardened template for each server.

---

## 💭 Why I built this

DNS server configs are their own little languages — BIND's braced `named.conf`,
PowerDNS's `key=value`, Unbound's indented YAML-ish, Knot's Lua — and each hides
the same handful of dangerous defaults in a different place: recursion open to
the world, AXFR to any, control channels exposed, DNSSEC validation off, secrets
sitting in a world-readable file. I was tired of remembering where each server
buries those, so I wrote one auditor that parses all of them, checks the same
security questions, and shows the fixed config. It never sends a query. That is
OBindX.

---

## ✨ Features

- **BIND 9** — recursive brace/statement parser with include resolution; checks
  open resolver, AXFR-to-any, rndc exposure, version/hostname disclosure, DNSSEC,
  RRL, dynamic update, weak TSIG, key-file permissions
- **Zone file analyzer** — SOA timers, NS redundancy, unsigned-where-required,
  weak DNSKEY algorithms, RFC1918 leaks, wildcards
- **PowerDNS** Authoritative + Recursor, **Unbound**, **Knot Resolver** auditors
- Auto-discovery under a root (`--root` / `--scan`)
- CWE + MITRE ATT&CK mapping, 0–100 score, A+…F grade
- Hardened configuration templates for every server
- Exports HTML / TXT / MD / JSON / CSV / SARIF; `--demo` self-test; `--fail-on` CI gate
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any DNS server setting is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBindX` from the
[v2.0.0 release](https://github.com/owlsecx/OBindX/releases/tag/v2.0.0):

```bash
chmod +x OBindX
./OBindX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBindX.git
cd OBindX
python3 -m obindx --help
```

---

## 🚀 Usage

```bash
OBindX                                   # interactive menu
OBindX --demo                            # self-test with fixtures
OBindX --bind /etc/bind/named.conf
OBindX --zone db.example.com --origin example.com --signed
OBindX --root /mnt/image --scan --format sarif -o dns.sarif --fail-on high
OBindX --template bind                   # print a hardened named.conf
OBindX --list-rules
OBindX --root ./image -o report.html            # the file name decides the format
OBindX --root ./image --accept accepted.json    # known exceptions, see below
OBindX --root ./image --baseline old.json       # new and resolved findings
OBindX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a DNS server configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "BIND-004", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

Run `python3 -m obindx` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
obindx/
obindx/__init__.py
obindx/__main__.py
obindx/ansi.py
obindx/audit.py
obindx/bind9.py
obindx/cli.py
obindx/configuration.py
obindx/context.py
obindx/demo.py
obindx/discovery.py
obindx/entry.py
obindx/findings.py
obindx/hardened_templates.py
obindx/knot.py
obindx/menu.py
obindx/modules.py
obindx/named_conf.py
obindx/powerdns.py
obindx/render.py
obindx/rules.py
obindx/save.py
obindx/ui.py
obindx/unbound.py
obindx/accepted.py
obindx/compare.py
obindx/html_report.py
obindx/htmlkit.py
obindx/identity.py
obindx/interrupt.py
obindx/recognise.py
obindx/view.py
obindx/zonefile.py
```

---

## 🔍 Transparency

OBindX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBindX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
