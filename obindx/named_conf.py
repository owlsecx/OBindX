from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .context import Audit, is_any_net, read_text
from .configuration import CONFIG

class ParseError(Exception):
    pass


class Token:
    __slots__ = ("text", "line", "quoted")

    def __init__(self, text: str, line: int, quoted: bool = False) -> None:
        self.text = text
        self.line = line
        self.quoted = quoted


def tokenize_named(text: str) -> List[Token]:
    """Split named.conf text into tokens, dropping //, # and /* */ comments."""
    toks: List[Token] = []
    i, n, line = 0, len(text), 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1; i += 1; continue
        if ch in " \t\r\f\v":
            i += 1; continue
        if ch == "#" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            if j < 0:
                raise ParseError(f"unterminated /* comment starting line {line}")
            line += text.count("\n", i, j)
            i = j + 2
            continue
        if ch in "{};":
            toks.append(Token(ch, line)); i += 1; continue
        if ch == '"':
            j = i + 1
            buf = []
            start_line = line
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1]); j += 2; continue
                if text[j] == "\n":
                    line += 1
                buf.append(text[j]); j += 1
            if j >= n:
                raise ParseError(f"unterminated string starting line {start_line}")
            toks.append(Token("".join(buf), start_line, True))
            i = j + 1
            continue
        if ch == "!":
            toks.append(Token("!", line)); i += 1; continue
        j = i
        while j < n and text[j] not in " \t\r\n\f\v{};\"#":
            if text[j] == "/" and j + 1 < n and text[j + 1] in "/*":
                break
            j += 1
        toks.append(Token(text[i:j], line))
        i = j
    return toks


class Stmt:
    """One named.conf statement: words, optional nested blocks, location."""

    __slots__ = ("name", "parts", "line", "file")

    def __init__(self, name: str, line: int, file: str) -> None:
        self.name = name.lower()
        self.parts: List[Any] = []      # str or List[Stmt]
        self.line = line
        self.file = file

    @property
    def args(self) -> List[str]:
        return [p for p in self.parts if isinstance(p, str)]

    @property
    def arg0(self) -> str:
        a = self.args
        return a[0] if a else ""

    @property
    def blocks(self) -> List[List["Stmt"]]:
        return [p for p in self.parts if isinstance(p, list)]

    @property
    def block(self) -> Optional[List["Stmt"]]:
        b = self.blocks
        return b[0] if b else None

    def kw_block(self, kw: str) -> Optional[List["Stmt"]]:
        """Block that immediately follows keyword kw (e.g. 'allow', 'keys')."""
        for idx, p in enumerate(self.parts):
            if isinstance(p, str) and p.lower() == kw and idx + 1 < len(self.parts):
                nxt = self.parts[idx + 1]
                if isinstance(nxt, list):
                    return nxt
        return None

    def kw_value(self, kw: str) -> Optional[str]:
        a = self.args
        for idx, w in enumerate(a):
            if w.lower() == kw and idx + 1 < len(a):
                return a[idx + 1]
        return None

    def text(self) -> str:
        out: List[str] = [self.name]
        for p in self.parts:
            if isinstance(p, str):
                out.append(p)
            else:
                inner = " ".join(s.text() + ";" for s in p[:6])
                if len(p) > 6:
                    inner += " …"
                out.append("{ " + inner + " }")
        return " ".join(out)


def parse_named_tokens(toks: List[Token], file: str) -> Tuple[List[Stmt], List[str]]:
    """Recursive-descent parse of a token list into nested statements."""
    problems: List[str] = []
    pos = [0]
    n = len(toks)

    def parse_block(depth: int) -> List[Stmt]:
        if depth > 64:
            raise ParseError("nesting too deep")
        stmts: List[Stmt] = []
        while pos[0] < n:
            t = toks[pos[0]]
            if t.text == "}" and not t.quoted:
                if depth == 0:
                    problems.append(f"line {t.line}: unexpected '}}'")
                    pos[0] += 1
                    continue
                pos[0] += 1
                return stmts
            if t.text == ";" and not t.quoted:
                pos[0] += 1
                continue
            if t.text == "{" and not t.quoted:
                pos[0] += 1
                anon = Stmt("{}", t.line, file)
                anon.parts.append(parse_block(depth + 1))
                stmts.append(anon)
                continue
            stmts.append(parse_stmt(depth))
        if depth > 0:
            problems.append(f"end of file: {depth} unclosed '{{'")
        return stmts

    def parse_stmt(depth: int) -> Stmt:
        t = toks[pos[0]]
        name = t.text
        pos[0] += 1
        if name == "!" and pos[0] < n and not toks[pos[0]].text in "{};":
            name = "!" + toks[pos[0]].text
            pos[0] += 1
        st = Stmt(name, t.line, file)
        neg = False
        while pos[0] < n:
            u = toks[pos[0]]
            if not u.quoted and u.text == ";":
                pos[0] += 1
                return st
            if not u.quoted and u.text == "{":
                pos[0] += 1
                st.parts.append(parse_block(depth + 1))
                continue
            if not u.quoted and u.text == "}":
                problems.append(f"line {u.line}: missing ';' after '{st.name}'")
                return st
            if not u.quoted and u.text == "!":
                neg = True
                pos[0] += 1
                continue
            st.parts.append(("!" + u.text) if neg else u.text)
            neg = False
            pos[0] += 1
        problems.append(f"end of file: statement '{st.name}' not terminated")
        return st

    return parse_block(0), problems


def walk(stmts: List[Stmt]) -> Iterable[Stmt]:
    for s in stmts:
        yield s
        for b in s.blocks:
            yield from walk(b)


def find_all(stmts: Optional[List[Stmt]], name: str) -> List[Stmt]:
    if not stmts:
        return []
    return [s for s in stmts if s.name == name]


def find(stmts: Optional[List[Stmt]], name: str) -> Optional[Stmt]:
    r = find_all(stmts, name)
    return r[0] if r else None


class NamedConf:
    """A parsed named.conf tree with includes expanded in place."""

    def __init__(self, audit: Audit, main: Path) -> None:
        self.audit = audit
        self.main = main
        self.files: List[Path] = []
        self.secret_files: Dict[str, int] = {}
        self.problems: List[str] = []
        self.unresolved: List[Tuple[str, int, str]] = []
        self.directory: Optional[Path] = None
        self.stmts: List[Stmt] = self._load(main, 0)
        opts = self.options
        if opts is not None:
            d = find(opts, "directory")
            if d and d.arg0:
                self.directory = audit.resolve(d.arg0, main.parent)
        self.acls: Dict[str, List[Stmt]] = {}
        for a in find_all(self.stmts, "acl"):
            if a.arg0 and a.block is not None:
                self.acls[a.arg0.lower()] = a.block

    def _load(self, path: Path, depth: int) -> List[Stmt]:
        if depth > int(CONFIG.get("max_depth", 8)):
            self.problems.append(f"{path}: include depth limit reached")
            return []
        text = read_text(path)
        if text is None:
            self.audit.add("GEN-002", path, 0, "unreadable or too large")
            return []
        self.audit.track(path, "bind")
        self.files.append(path)
        try:
            toks = tokenize_named(text)
            stmts, probs = parse_named_tokens(toks, str(path))
        except ParseError as e:
            self.audit.add("GEN-002", path, 0, f"parse error: {e}")
            return []
        for p in probs:
            self.audit.add("GEN-002", path, 0, f"syntax: {p}")
        for s in walk(stmts):
            if s.name == "secret":
                self.secret_files.setdefault(str(path), s.line)
        return self._expand(stmts, path, depth)

    def _expand(self, stmts: List[Stmt], path: Path, depth: int) -> List[Stmt]:
        out: List[Stmt] = []
        for s in stmts:
            if s.name == "include" and s.arg0:
                if not CONFIG.get("follow_includes", True):
                    continue
                extra = [self.directory] if self.directory else []
                target = self.audit.resolve(s.arg0, path.parent, extra)
                if target is None:
                    self.unresolved.append((str(path), s.line, s.arg0))
                    continue
                if target in self.files:
                    continue
                out.extend(self._load(target, depth + 1))
                continue
            for idx, p in enumerate(s.parts):
                if isinstance(p, list):
                    s.parts[idx] = self._expand(p, path, depth)
            out.append(s)
        return out

    @property
    def options(self) -> Optional[List[Stmt]]:
        o = find(self.stmts, "options")
        return o.block if o else None

    def views(self) -> List[Stmt]:
        return find_all(self.stmts, "view")

    def zones(self) -> List[Tuple[Optional[str], Stmt]]:
        z: List[Tuple[Optional[str], Stmt]] = [(None, s) for s in find_all(self.stmts, "zone")]
        for v in self.views():
            for s in find_all(v.block, "zone"):
                z.append((v.arg0, s))
        return z

    def keys(self) -> List[Stmt]:
        out = list(find_all(self.stmts, "key"))
        for v in self.views():
            out.extend(find_all(v.block, "key"))
        return out

    def matches_any(self, block: Optional[List[Stmt]], depth: int = 0) -> bool:
        """True when an address-match list effectively permits everyone."""
        if not block or depth > 10:
            return False
        for el in block:
            nm = el.name
            if nm.startswith("!"):
                inner = nm[1:]
                if inner in ("any",) or is_any_net(inner):
                    return False
                continue
            if nm == "any" or is_any_net(nm):
                return True
            if nm == "key":
                continue
            if el.block is not None and not el.args:
                if self.matches_any(el.block, depth + 1):
                    return True
            if nm in self.acls and nm not in ("none", "localhost", "localnets"):
                if self.matches_any(self.acls[nm], depth + 1):
                    return True
        return False

    @staticmethod
    def list_items(block: Optional[List[Stmt]]) -> List[str]:
        if not block:
            return []
        return [(" ".join([s.name] + s.args)).strip() for s in block]
