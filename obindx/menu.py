from __future__ import annotations

from .modules import module_compare
import sys
import time

from . import ansi as ui
from .identity import __website__
from .ansi import C, clear, color, pause, terminal_width
from .modules import module_about, module_bind, module_demo, module_discover, module_explain, module_knot, module_pdns, module_rules, module_settings, module_templates, module_unbound, module_zone
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "BIND named.conf",     "options, ACLs, rndc, TSIG, zones"),
    ("2",  C.GREEN,   "PowerDNS",            "pdns.conf / recursor.conf"),
    ("3",  C.GREEN,   "Unbound",             "unbound.conf access/harden/DNSSEC"),
    ("4",  C.GREEN,   "Knot Resolver",       "kresd.conf listeners, views, TA"),
    ("5",  C.CYAN,    "Zone File",           "SOA, NS, DNSSEC, leaks"),
    ("6",  C.CYAN,    "Auto-Discover",       "find & audit all configs under a root"),
    ("7",  C.MAGENTA, "Rule Catalogue",      "list rules with CWE / MITRE"),
    ("8",  C.MAGENTA, "Explain Rule",        "details & remediation"),
    ("9",  C.MAGENTA, "Hardened Templates",  "secure baseline configs"),
    ("D",  C.BLUE,    "Self-Test Demo",      "weak vs hardened fixtures"),
    ("C",  C.BLUE,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "severity, limits, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]


_DISPATCH = {
    "1":  module_bind,
    "2":  module_pdns,
    "3":  module_unbound,
    "4":  module_knot,
    "5":  module_zone,
    "6":  module_discover,
    "7":  module_rules,
    "8":  module_explain,
    "9":  module_templates,
    "D":  module_demo,
    "C":  module_compare,
    "S":  module_settings,
    "A":  module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
