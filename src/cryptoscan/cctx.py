"""Context pass for Java, JavaScript, TypeScript, Go, C, C++, C#, Rust and Kotlin: which lines only declare?

The same idea as pyctx, without a parser (there is none in the standard
library). A small tokenizer separates code from comments and strings, then a few
statement shapes are recognised as declarations:

* lines that hold only comment text, including the inside of a block comment;
* imports and re-exports, including multi-line ones and ``require`` lines;
* members of ``enum`` declarations whose value is a literal;
* constants with literal values: Go ``const`` outside functions, Java
  ``static final`` fields in UPPER_CASE, and top-level ``const`` or
  ``static readonly`` names in UPPER_CASE in JavaScript and TypeScript;
* TypeScript ``interface`` blocks and string-union ``type`` aliases;
* C and C++ ``#include`` lines, ``#define`` of a literal, ``enum`` members and
  file-level ``const`` UPPER_CASE names; C# ``using`` lines, ``const`` fields and
  enum members; Rust ``use`` lines, attributes, ``const`` and ``static`` items
  with literal values and enum variants; Kotlin ``import`` lines, ``const val``
  and enum entries.

A second function, ``alias_lines``, follows renamed imports the way pyctx does
for Python: ``import { createHash as ch }``, ``const h = require("md5")``, Go
``import m "crypto/md5"``, Rust ``use sha1::Sha1 as H``, Kotlin
``import x.MessageDigest as MD`` and C# ``using H = System.Security...MD5``.
Java has no import renaming, so there is nothing to follow there.

A line counts only when every piece of code on it belongs to such a shape, so a
call sharing the line with an import keeps normal confidence. Comment lines are
not reported for cgo files or files with JSX markup, where what looks like a
comment may be compiled or shown. When the text cannot be tokenized with
confidence, nothing is reported.
"""
from __future__ import annotations

import re

JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")
TS = (".ts", ".tsx")
CFAM = (".c", ".h", ".cc", ".cpp", ".hpp")          # C and C++ (a .h file may be either)
NESTED = (".rs", ".kt")                              # block comments that nest
EXTS = JS + (".java", ".go", ".cs", ".rs", ".kt") + CFAM

_UPPER = re.compile(r"^_*[A-Z][A-Z0-9_]*$")
_TOKEN = re.compile(r"""
    (?P<ws>[^\S\n]+|\n)
  | (?P<line>//[^\n]*)
  | (?P<block>/\*.*?\*/)
  | (?P<open>/\*)
  | (?P<text>\"\"\"(?:\\.|[^\\])*?\"\"\")
  | (?P<str>"(?:\\(?:.|\n)|[^"\\\n])*"|'(?:\\(?:.|\n)|[^'\\\n])*')
  | (?P<num>\d[\w.]*)
  | (?P<name>[^\W\d][\w$]*|\$[\w$]*)
  | (?P<op>===|!==|\.\.\.|==|!=|=>|<=|>=|:=|\+=|-=|\+\+|--|&&|\|\||::|->|\?\.|\?\?|<<|.)
""", re.S | re.X)
# After one of these, a "/" in JavaScript starts a regular expression, not a division.
_BEFORE_REGEX = {None, "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", ";", "+", "-", "*", "%", "<", ">", "~", "^",
                 "=>", "==", "===", "!=", "!==", "&&", "||", "??", "<=", ">=", "+=", "-=",
                 "return", "typeof", "case", "throw", "delete", "void", "in", "of", "new", "yield", "await", "else", "do"}
_REGEX = re.compile(r"/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/[a-z]*")
_CONTINUES = {".", "?.", "(", "[", "+", "-", "*", "/", "%", "?", ":", ",", "=", "&&", "||", "??", "|", "&", "<", ">", "==", "===", "!=", "!=="}


class _Unsure(Exception):
    pass


class _Tok:
    __slots__ = ("kind", "text", "line", "end", "start")

    def __init__(self, kind, text, line):
        self.kind, self.text, self.line = kind, text, line
        self.end = line + text.count("\n")
        self.start = 0


def _skip_template(src, i):
    """Index just past the template literal starting at src[i] == '`'."""
    i += 1
    while i < len(src):
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == "`":
            return i + 1
        if src.startswith("${", i):
            depth, i = 1, i + 2
            while i < len(src) and depth:
                if src[i] == "`":
                    i = _skip_template(src, i)
                    continue
                m = _TOKEN.match(src, i)
                if m.lastgroup == "open":
                    raise _Unsure
                depth += {"{": 1, "}": -1}.get(m.group(), 0)
                i = m.end()
            if depth:
                raise _Unsure
            continue
        i += 1
    raise _Unsure


_RUST_RAW = re.compile(r'b?r(#*)"')
_RUST_CHAR = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'")
_LIFETIME = re.compile(r"'[A-Za-z_]\w*")
_CPP_RAW = re.compile(r'(?:u8|u|U|L)?R"([^()\\\s"]{0,16})\(')
_CFAM_NUM = re.compile(r"\d(?:[\w.]|'(?=[0-9a-fA-F]))*")
_CHAR = re.compile(r"'(?:\\.|[^'\\\n])*'")
_BACKTICK_NAME = re.compile(r"`[^`\n]+`")
_PP_NOTE = re.compile(r"#[ \t]*(?:error|warning)\b")


def _nested_comment_end(src, i):
    """Index just past a block comment that may contain block comments (Rust, Kotlin)."""
    depth, j = 0, i
    while j < len(src):
        if src.startswith("/*", j):
            depth, j = depth + 1, j + 2
        elif src.startswith("*/", j):
            depth, j = depth - 1, j + 2
            if not depth:
                return j
        else:
            j += 1
    raise _Unsure


def _skip_hole(src, j, string_end):
    """Index just past the "}" that closes an interpolation hole opened just before src[j]."""
    depth = 1
    while j < len(src):
        c = src[j]
        if c == '"':
            j = string_end(src, j)[0]
        elif c == "'":
            m = _CHAR.match(src, j)
            j = m.end() if m else j + 1
        else:
            depth += {"{": 1, "}": -1}.get(c, 0)
            j += 1
            if not depth:
                return j
    raise _Unsure


def _kotlin_string_end(src, i):
    """(end, has_template) for the Kotlin string starting at src[i] == '"'."""
    if src.startswith('"""', i):
        end = src.find('"""', i + 3)
        if end < 0:
            raise _Unsure
        while src.startswith('"', end + 3):
            end += 1
        return end + 3, "${" in src[i:end]
    j, hole = i + 1, False
    while j < len(src):
        c = src[j]
        if c == "\\":
            j += 2
        elif c == '"':
            return j + 1, hole
        elif c == "\n":
            raise _Unsure
        elif src.startswith("${", j):
            hole, j = True, _skip_hole(src, j + 2, _kotlin_string_end)
        else:
            j += 1
    raise _Unsure


def _csharp_string_end(src, i, verbatim=False, interpolated=False):
    """(end, has_hole) for the C# string whose opening quote is src[i]."""
    if src.startswith('"""', i):
        end = src.find('"""', i + 3)
        if end < 0:
            raise _Unsure
        while src.startswith('"', end + 3):
            end += 1
        return end + 3, False
    j, hole = i + 1, False
    while j < len(src):
        c = src[j]
        if c == "\\" and not verbatim:
            j += 2
        elif c == '"':
            if verbatim and src.startswith('""', j):
                j += 2
                continue
            return j + 1, hole
        elif c == "\n" and not verbatim:
            raise _Unsure
        elif interpolated and c == "{":
            if src.startswith("{{", j):
                j += 2
            else:
                hole, j = True, _skip_hole(src, j + 1, _csharp_string_end)
        elif interpolated and src.startswith("}}", j):
            j += 2
        else:
            j += 1
    raise _Unsure


def _special_token(src, i, ext, line, tokens, previous):
    """Tokens that the general pattern gets wrong in one language, or None."""
    c = src[i]
    if ext in NESTED and src.startswith("/*", i):
        return _Tok("block", src[i:_nested_comment_end(src, i)], line)
    if ext == ".rs":
        if c in "rb":
            m = _RUST_RAW.match(src, i)
            if m:
                end = src.find('"' + m.group(1), m.end())
                if end < 0:
                    raise _Unsure
                return _Tok("str", src[i:end + 1 + len(m.group(1))], line)
        elif c == "'":
            m = _RUST_CHAR.match(src, i) or _LIFETIME.match(src, i)
            if not m:
                raise _Unsure
            return _Tok("str" if m.group()[-1] == "'" and len(m.group()) > 1 else "name", m.group(), line)
    elif ext == ".kt":
        if c == '"':
            end, hole = _kotlin_string_end(src, i)
            return _Tok("template" if hole else "str", src[i:end], line)
        if c == "`":
            m = _BACKTICK_NAME.match(src, i)
            if not m:
                raise _Unsure
            return _Tok("name", m.group(), line)
    elif ext == ".cs":
        rest = src[i:i + 3]
        if c == "$" and rest.startswith('$"""'):
            raise _Unsure
        if c in "@$" and (rest[:2] in ('@"', '$"') or rest in ('@$"', '$@"')):
            skip = 2 if rest[:2] in ('@$', '$@') else 1
            verbatim, interpolated = "@" in rest[:skip], "$" in rest[:skip]
            end, hole = _csharp_string_end(src, i + skip, verbatim, interpolated)
            return _Tok("template" if hole else "str", src[i:end], line)
        if c == '"' and not src.startswith('"""', i):
            end, _ = _csharp_string_end(src, i)
            return _Tok("str", src[i:end], line)
    elif ext in CFAM:
        if c in "RuUL":
            m = _CPP_RAW.match(src, i)
            if m:
                end = src.find(")" + m.group(1) + '"', m.end())
                if end < 0:
                    raise _Unsure
                return _Tok("str", src[i:end + 2 + len(m.group(1))], line)
        elif c.isdigit():
            return _Tok("num", _CFAM_NUM.match(src, i).group(), line)
        elif c == "#" and (not tokens or tokens[-1].end < line) and _PP_NOTE.match(src, i):
            j = i
            while True:                                       # up to the end of the line, following "\\" continuations
                j = src.find("\n", j)
                if j < 0:
                    j = len(src)
                    break
                if src[j - 1] != "\\":
                    break
                j += 1
            return _Tok("pp", src[i:j], line)
    return None


def _tokenize(src, ext):
    tokens, comment_lines = [], set()
    i, line, previous = 0, 1, None
    while i < len(src):
        c = src[i]
        tok = _special_token(src, i, ext, line, tokens, previous) if ext not in JS + (".java", ".go") else None
        if tok is not None:
            pass
        elif c == "`" and (ext in JS or ext == ".go"):
            if ext == ".go":                                  # raw string: no escapes
                end = src.find("`", i + 1) + 1
                if not end:
                    raise _Unsure
                kind = "str"
            else:
                end = _skip_template(src, i)
                kind = "template" if "${" in src[i:end] else "str"
            tok = _Tok(kind, src[i:end], line)
        elif c == "/" and ext in JS and (previous in _BEFORE_REGEX or previous == "}" and tokens[-1].end < line) \
                and _REGEX.match(src, i):
            tok = _Tok("regex", _REGEX.match(src, i).group(), line)
        else:
            m = _TOKEN.match(src, i)
            kind = m.lastgroup
            if kind == "open":                                # a comment that never ends
                raise _Unsure
            if kind == "op" and m.group() in "\"'":           # a quote that never closes on its line
                raise _Unsure
            tok = _Tok("str" if kind == "text" else kind, m.group(), line)
        tok.start = i
        if tok.kind in ("line", "block"):
            comment_lines.update(range(tok.line, tok.end + 1))
        elif tok.kind != "ws":
            tokens.append(tok)
            previous = tok.text
        line += tok.text.count("\n")
        i += len(tok.text)
    return tokens, comment_lines


class _File:
    def __init__(self, tokens, ext):
        self.t, self.ext, self.marks = tokens, ext, {}
        self.depth, d = [], 0                                 # brace depth before each token
        for tok in tokens:
            self.depth.append(d)
            d += {"{": 1, "}": -1}.get(tok.text, 0)
        if d:
            raise _Unsure
        self.match, stack = {}, []
        pairs = {")": "(", "]": "[", "}": "{"}
        for i, tok in enumerate(tokens):
            if tok.kind == "op" and tok.text in "([{":
                stack.append(i)
            elif tok.kind == "op" and tok.text in pairs:
                if not stack or tokens[stack[-1]].text != pairs[tok.text]:
                    raise _Unsure
                self.match[stack.pop()] = i
        if stack:
            raise _Unsure

    def text(self, i):
        return self.t[i].text if 0 <= i < len(self.t) else None

    def starts_statement(self, i):
        prev = self.text(i - 1)
        return prev is None or prev in (";", "{", "}") or (self.t[i - 1].end < self.t[i].line and prev not in _CONTINUES)

    def end_of_statement(self, last):
        """Index of the statement's last token (taking a ";"), or None if it carries on."""
        nxt = self.text(last + 1)
        if nxt == ";":
            return last + 1
        if nxt is None or nxt == "}" or (self.t[last + 1].line > self.t[last].end and nxt not in _CONTINUES):
            return last
        return None

    def mark(self, first, last, reason):
        for i in range(first, last + 1):
            self.marks.setdefault(i, reason)

    def literal(self, first, last, containers=True, named=False):
        """True when tokens first..last are a value made only of literals and names."""
        if first > last:
            return False
        for i in range(first, last + 1):
            tok = self.t[i]
            if tok.kind in ("str", "num"):
                continue
            if tok.kind == "name":
                if tok.text in ("function", "new", "await", "yield", "func", "class"):
                    return False
                continue
            if tok.kind == "op" and tok.text in (",", ".", ":", "-", "+", "|", "<<", "...", "::"):
                continue
            if named and tok.text == "=":                     # Kotlin named arguments
                continue
            if containers and tok.kind == "op" and tok.text in "[]{}":
                continue
            return False
        return True

    # ---- shapes ---------------------------------------------------------

    def imports(self, i):
        word = self.text(i)
        if self.ext == ".go":
            if word != "import" or not self.starts_statement(i):
                return
            if self.text(i + 1) == "(":
                self.mark(i, self.match[i + 1], "import")
            else:
                for j in range(i + 1, min(i + 4, len(self.t))):
                    if self.t[j].kind == "str":
                        self.mark(i, j, "import")
                        return
        elif self.ext == ".java":
            if word == "import" and self.starts_statement(i):
                for j in range(i + 1, len(self.t)):
                    if self.text(j) == ";":
                        self.mark(i, j, "import")
                        return
        elif self.ext in CFAM:
            if self.text(i - 1) == "#" and self.first_on_line(i - 1):
                last = self.last_on_line(i)
                if self.text(last) == "\\":
                    return
                if word in ("include", "import"):
                    self.mark(i - 1, last, "import")
                elif word in ("if", "ifdef", "ifndef", "elif", "else", "endif", "undef", "pragma", "line"):
                    self.mark(i - 1, last, "preprocessor")
        elif self.ext == ".cs":
            if word == "using" and self.starts_statement(i - (self.text(i - 1) == "global")):
                j = i + 1
                if self.text(j) == "static":
                    j += 1
                if j >= len(self.t) or self.t[j].kind != "name" or self.text(j) == "var":
                    return
                while j < len(self.t) and self.text(j) != ";":
                    if self.t[j].kind != "name" and self.text(j) not in (".", "::", "=", "<", ">", ",", "?", "[", "]"):
                        return
                    j += 1
                if j < len(self.t):
                    self.mark(i - (self.text(i - 1) == "global"), j, "import")
        elif self.ext == ".rs":
            first = self.visibility_start(i)
            if word == "use" and self.starts_statement(first):
                for j in range(i + 1, len(self.t)):
                    if self.text(j) == ";":
                        self.mark(first, j, "import")
                        return
                    if self.t[j].kind not in ("name", "str") and self.text(j) not in ("::", ",", "*", "{", "}", "as"):
                        return
            elif word == "crate" and self.text(i - 1) == "extern" and self.starts_statement(i - 1):
                for j in range(i + 1, len(self.t)):
                    if self.text(j) == ";":
                        self.mark(i - 1, j, "import")
                        return
                    if self.t[j].kind != "name":
                        return
        elif self.ext == ".kt":
            if word == "import" and self.starts_statement(i):
                last = self.last_on_line(i)
                if all(self.t[j].kind == "name" or self.text(j) in (".", "*") for j in range(i + 1, last + 1)):
                    self.mark(i, last + (self.text(last + 1) == ";"), "import")
        elif word in ("import", "export") and self.starts_statement(i):
            if word == "import" and self.text(i + 1) in ("(", "."):
                return
            if word == "export" and self.text(i + 1) not in ("{", "*", "type"):
                return
            j = i + 1
            while j < len(self.t):
                if self.text(j) == "{":
                    j = self.match[j] + 1
                    continue
                if self.t[j].kind == "str":
                    if j == i + 1 or self.text(j - 1) == "from":
                        end = self.end_of_statement(j)
                        if end is not None:
                            self.mark(i, end, "import")
                    return
                if self.t[j].kind != "name" and self.text(j) not in ("*", ","):
                    return
                j += 1
        elif word in ("const", "let", "var") and self.starts_statement(i):
            j = i + 1
            if self.text(j) in ("{", "["):
                j = self.match[j] + 1
            else:
                j += 1
            if self.text(j) == "=" and self.text(j + 1) == "require" and self.text(j + 2) == "(" \
                    and j + 3 < len(self.t) and self.t[j + 3].kind == "str" and self.text(j + 4) == ")":
                end = self.end_of_statement(j + 4)
                if end is not None:
                    self.mark(i, end, "import")

    def first_on_line(self, i):
        return i == 0 or self.t[i - 1].end < self.t[i].line

    def last_on_line(self, i):
        j = i
        while j + 1 < len(self.t) and self.t[j + 1].line <= self.t[j].end:
            j += 1
        return j

    def adjacent(self, i):
        """True when token i+1 follows token i with no space between them."""
        return i + 1 < len(self.t) and self.t[i + 1].start == self.t[i].start + len(self.t[i].text)

    def visibility_start(self, i):
        """First token of an item, taking in a Rust ``pub`` or ``pub(crate)`` before token i."""
        if self.text(i - 1) == ")":
            for k, close in self.match.items():
                if close == i - 1 and self.text(k - 1) == "pub":
                    return k - 1
        return i - 1 if self.text(i - 1) == "pub" else i

    def attributes(self, i):
        """Rust ``#[...]`` and ``#![...]``: configuration, not code that runs."""
        if self.ext != ".rs" or self.text(i) != "#" or not self.starts_statement(i):
            return
        j = i + 1 + (self.text(i + 1) == "!")
        if self.text(j) == "[":
            self.mark(i, self.match[j], "attribute")

    def defines(self, i):
        """C and C++ ``#define NAME`` with no value or a literal one."""
        if self.ext not in CFAM or self.text(i) != "define" or self.text(i - 1) != "#" or not self.first_on_line(i - 1):
            return
        last = self.last_on_line(i)
        if last < i + 1 or self.t[i + 1].kind != "name" or self.text(last) == "\\":
            return
        if last > i + 1 and self.text(i + 2) == "(" and self.adjacent(i + 1):
            return                                            # a function-like macro is code
        body = range(i + 2, last + 1)
        if all(self.t[k].kind in ("str", "num") or (self.t[k].kind == "name" and _UPPER.match(self.t[k].text)
                                                    and self.text(k + 1) != "(")
               or self.text(k) in ("-", "+", "|", "<<", ">>", "(", ")", "~", "*", "/") for k in body):
            self.mark(i - 1, last, "constant definition")

    def other_constants(self, i):
        """const and static items in C, C++, C#, Rust and Kotlin whose value is a literal."""
        word = self.text(i)
        if self.ext == ".kt":
            if word != "const" or self.text(i + 1) != "val":
                return
            first = i
        elif self.ext == ".rs":
            if word not in ("const", "static") or self.text(i + 1) in ("fn", "unsafe", "async", "extern", "impl"):
                return
            first = self.visibility_start(i)
        elif self.ext == ".cs":
            if not (word == "const" or (word == "readonly" and self.text(i - 1) == "static")):
                return
            first = i - (word == "readonly")
        else:                                                 # C and C++
            if word not in ("const", "constexpr") or self.depth[i]:
                return
            first = i
        while first and self.text(first - 1) in ("public", "private", "protected", "internal", "static", "extern", "inline", "new",
                                                  "volatile", "unsafe", "const", "constexpr", "readonly", "pub", "override"):
            first -= 1
        if self.ext == ".rs":
            first = self.visibility_start(first) if self.text(first - 1) in ("pub", ")") else first
        if not self.starts_statement(first):
            return
        j = i + 1
        while j < len(self.t) and self.text(j) != "=":
            if self.text(j) in (";", "(", ")", "{", "}"):
                return
            if self.text(j) == "[":
                j = self.match[j]
            elif self.text(j) == "<" and self.ext in (".rs", ".kt"):
                depth = 0
                while j < len(self.t) and not (depth == 1 and self.text(j) == ">"):
                    depth += {"<": 1, ">": -1}.get(self.text(j), 0)
                    j += 1
            j += 1
        if j >= len(self.t):
            return
        if self.ext in CFAM:                                  # C has no naming rule for constants, so require the usual one
            k = j - 1
            if self.text(k) == "]":
                while k and self.text(k) != "[":
                    k -= 1
                k -= 1
            if not _UPPER.match(self.text(k) or ""):
                return
        value = j + 1
        while self.ext == ".rs" and self.text(value) == "&":
            value += 1
        if self.ext == ".cs" and self.text(value) == "new":
            while value < len(self.t) and self.text(value) not in ("{", ";", "("):
                value += 1
            if self.text(value) != "{":
                return
        if value >= len(self.t):
            return
        if self.text(value) in ("[", "{"):
            last = self.match[value]
            ok = self.literal(value, last)
        else:
            last = value
            ok = self.t[value].kind in ("str", "num") or self.text(value) in ("true", "false", "null", "nullptr", "NULL")
            while ok and self.text(last + 1) in ("|", "+", "<<", "-") and last + 2 < len(self.t) and self.t[last + 2].kind in ("str", "num"):
                last += 2
        end = self.end_of_statement(last) if ok else None
        if end is not None and self.text(end) == ";":
            self.mark(first, end, "constant definition")
        elif end is not None and self.ext == ".kt":
            self.mark(first, end, "constant definition")

    def enums(self, i):
        if self.ext == ".go" or self.text(i) != "enum" or self.text(i - 1) in (".", "::") or i + 1 >= len(self.t):
            return
        if self.t[i + 1].kind != "name" and not (self.ext in CFAM and self.text(i + 1) == "{"):
            return
        brace = i + 2 if self.text(i + 1) != "{" else i + 1
        while brace < len(self.t) and self.text(brace) != "{":
            if self.ext == ".kt" and self.text(brace) == "(":      # enum class E(val x: String) {
                brace = self.match[brace] + 1
                continue
            if self.text(brace) in (";", "(", "=", "}", ")", ","):
                return
            brace += 1
        if brace >= len(self.t):
            return
        first = i
        while first and self.text(first - 1) in ("public", "private", "protected", "static", "export", "declare", "const", "default",
                                                  "typedef", "internal", "pub", "annotation", "open", "sealed", "partial", "class"):
            first -= 1
        if self.text(first - 1) == ")" and self.ext == ".rs":                 # pub(crate) enum
            for k, close in self.match.items():
                if close == first - 1 and self.text(k - 1) == "pub":
                    first = k - 1
        self.mark(first, brace, "enum member")
        close, start, j = self.match[brace], brace + 1, brace + 1
        while j <= close:
            word = self.text(j)
            if j < close and word in ("(", "[", "{"):
                j = self.match[j] + 1
                continue
            if j == close or word in (",", ";"):
                if self.enum_member(start, j - 1):
                    self.mark(start, j if j < close else j - 1, "enum member")
                if self.ext in (".java", ".kt") and word == ";":
                    break                                     # fields and methods follow
                start = j + 1
            j += 1
        self.mark(close, close, "enum member")
        if self.ext in CFAM + (".cs",) and self.text(close + 1) == ";":
            self.mark(close + 1, close + 1, "enum member")
        if self.ext in CFAM and first and self.text(first - 1) == "typedef" or (self.ext in CFAM and self.text(first) == "typedef"):
            k = close + 1                                     # typedef enum { ... } Name;
            while k < len(self.t) and self.t[k].line == self.t[close].end and (self.t[k].kind == "name" or self.text(k) in (",", ";", "*")):
                k += 1
            self.mark(close + 1, k - 1, "enum member")

    def enum_member(self, first, last):
        while first < last and self.text(first) == "@":
            first += 2
        while first < last and ((self.ext == ".cs" and self.text(first) == "[")
                                or (self.ext == ".rs" and self.text(first) == "#" and self.text(first + 1) == "[")):
            first = self.match[first if self.text(first) == "[" else first + 1] + 1      # [Attribute] before the member
        if first > last or self.t[first].kind not in ("name", "str"):
            return False
        if first == last:
            return True
        if self.ext in (".java", ".kt"):
            return self.text(first + 1) == "(" and self.match[first + 1] == last \
                and (last == first + 2 or self.literal(first + 2, last - 1, named=self.ext == ".kt"))
        if self.ext == ".rs" and self.text(first + 1) in ("(", "{") and self.match[first + 1] == last:
            return all(self.t[k].kind in ("name", "num") or self.text(k) in ("::", ",", "<", ">", "&", "[", "]", ";", ":", "*", "(", ")")
                       for k in range(first + 2, last))                                  # a variant that carries types
        return self.text(first + 1) == "=" and self.literal(first + 2, last, containers=False)

    def constants(self, i):
        word = self.text(i)
        if self.ext in (".rs", ".kt", ".cs") + CFAM:
            return self.other_constants(i)
        if self.ext == ".go":
            if word != "const" or self.depth[i] or not self.starts_statement(i):
                return
            if self.text(i + 1) == "(":
                close, start = self.match[i + 1], i + 2
                self.mark(i, i + 1, "constant definition")
                for j in range(i + 2, close + 1):
                    if j == close or self.text(j) == ";" or (j > start and self.t[j].line > self.t[j - 1].end
                                                              and self.text(j - 1) not in _CONTINUES):
                        end = j - 1 if self.text(j) != ";" else j
                        if self.go_spec(start, j - 1):
                            self.mark(start, end, "constant definition")
                        start = j + 1 if self.text(j) == ";" else j
                self.mark(close, close, "constant definition")
            else:
                last = i
                while last + 1 < len(self.t) and (self.t[last + 1].line == self.t[i].line or self.text(last) in _CONTINUES):
                    last += 1
                if self.go_spec(i + 1, last - (self.text(last) == ";")):
                    self.mark(i, last, "constant definition")
            return
        if self.ext == ".java":
            if {word, self.text(i + 1)} != {"static", "final"}:
                return
        elif not ((word == "const" and not self.depth[i]) or (word == "static" and self.text(i + 1) == "readonly")):
            return
        first = i
        while first and self.text(first - 1) in ("public", "private", "protected", "static", "final", "export", "declare", "default"):
            first -= 1
        if not self.starts_statement(first):
            return
        j, name = i + 1, None
        while j < len(self.t) and self.text(j) != "=":
            if self.text(j) in (";", "(", ")", "=>"):
                return
            if self.text(j) == ":" and self.ext in TS and name is None:
                name = self.text(j - 1)
            if self.text(j) in ("[", "{"):
                j = self.match[j]
            j += 1
        if j >= len(self.t):
            return
        name = name or self.text(j - 1)
        if self.ext == ".java" and name == "]":               # String NAMES[] = ...
            name = self.text(j - 3)
        if not name or not _UPPER.match(name):
            return
        value = j + 1
        if self.ext == ".java" and self.text(value) == "new":
            while value < len(self.t) and self.text(value) not in ("{", ";", "("):
                value += 1
            if self.text(value) != "{":
                return
        if value >= len(self.t):
            return
        if self.text(value) in ("[", "{"):
            last = self.match[value]
            ok = self.literal(value, last)
        else:
            last = value
            while self.text(last + 1) == "." and last + 2 < len(self.t):
                last += 2
            if last == value:
                ok = self.t[value].kind in ("str", "num") or self.text(value) in ("true", "false", "null", "undefined")
            else:                                             # only a re-export of the same name
                ok = self.literal(value, last, containers=False) and self.text(last).upper() == name.upper()
        if self.ext in TS and self.text(last + 1) == "as" and self.text(last + 2) == "const":
            last += 2
        end = self.end_of_statement(last) if ok else None
        if end is not None and (self.ext != ".java" or self.text(end) == ";"):
            self.mark(first, end, "constant definition")

    def go_spec(self, first, last):
        """Name [Type] [= value], with no call or composite value."""
        if first > last or self.t[first].kind != "name":
            return False
        return all(self.t[j].kind in ("str", "num", "name") or self.text(j) in (",", ".", "=", "-", "+", "|", "<<", "*", "&")
                   for j in range(first, last + 1))

    def types(self, i):
        if self.ext not in TS or not self.starts_statement(i - 1 if self.text(i - 1) in ("export", "declare") else i):
            return
        first = i - 1 if self.text(i - 1) in ("export", "declare") else i
        word = self.text(i)
        if word == "interface" and i + 1 < len(self.t) and self.t[i + 1].kind == "name":
            j = i + 2
            while j < len(self.t) and self.text(j) != "{":
                if self.text(j) in (";", "=", "(", "}"):
                    return
                j += 1
            if j < len(self.t):
                self.mark(first, self.match[j], "type declaration")
        elif word == "type" and i + 2 < len(self.t) and self.t[i + 1].kind == "name" and self.text(i + 2) == "=":
            j = i + 3 + (self.text(i + 3) == "|")
            while j < len(self.t) and self.t[j].kind == "str" and self.text(j + 1) == "|":
                j += 2
            if j < len(self.t) and self.t[j].kind == "str":
                end = self.end_of_statement(j)
                if end is not None:
                    self.mark(first, end, "type declaration")


def _comments_may_be_code(tokens, ext):
    """In a cgo file the comment above ``import "C"`` is compiled as C, and JSX
    text can contain "//" or "/*" that are not comments."""
    if ext == ".go":
        return any(t.text == '"C"' for t in tokens)
    if ext not in JS:
        return False
    if ext in (".jsx", ".tsx"):
        return True
    return any(a.text + b.text in ("</", "/>") and a.line == b.line for a, b in zip(tokens, tokens[1:]))


def definition_lines(text, name):
    """Return {line_number: reason} for lines that only declare. {} when unsure."""
    ext = name[name.rfind("."):].lower()
    if ext not in EXTS:
        return {}
    try:
        tokens, comment_lines = _tokenize(text.replace("\r\n", "\n").replace("\r", "\n"), ext)
        f = _File(tokens, ext)
        for i, tok in enumerate(tokens):
            if tok.kind == "name":
                f.imports(i)
                f.enums(i)
                f.constants(i)
                f.types(i)
                f.defines(i)
            elif tok.text == "#":
                f.attributes(i)
    except (_Unsure, RecursionError, IndexError):
        return {}
    out, used = {}, set()
    for i, tok in enumerate(tokens):
        span = range(tok.line, tok.end + 1)
        if i in f.marks:
            for ln in span:
                out.setdefault(ln, f.marks[i])
        else:
            used.update(span)
    for ln in used:
        out.pop(ln, None)
    for ln in () if _comments_may_be_code(tokens, ext) else comment_lines:
        if ln not in used:
            out.setdefault(ln, "comment")
    return out


# ---- renamed imports -------------------------------------------------------

ALIAS_EXTS = JS + (".go", ".rs", ".kt", ".cs")
_BINDS = {"const", "let", "var", "function", "func", "class", "type", "fn", "val", "interface", "struct", "enum", "trait",
          "mod", "static", "mut", "ref", "def", "object", "typealias", "namespace", "using"}
_USES_AFTER = {"return", "in", "of", "typeof", "new", "await", "yield", "throw", "else", "case", "do", "void", "delete", "instanceof",
               "go", "defer", "when", "if", "while", "for", "match", "as", "is", "not", "and", "or", "unsafe", "move", "break"}
_CONTROL = {"if", "while", "for", "switch", "with", "return", "match", "when", "in", "of", "and", "or", "not", "await", "typeof"}


def _base_of(module):
    """The name an import gets by default: the last path segment without version or extension."""
    parts = [p for p in re.split(r"[/\\]", module.strip("\"'`")) if p and p != "."]
    while parts and re.fullmatch(r"v\d+", parts[-1]) and len(parts) > 1:
        parts.pop()
    return re.sub(r"\.(m?js|cjs|ts)$", "", parts[-1]) if parts else module


def _unquote(text):
    return text[1:-1] if len(text) > 1 and text[0] in "\"'`" and text[-1] == text[0] else text


def _use_tree(f, j, end, prefix, out):
    """Rust: read one use tree starting at token j, add (bound, path, renamed) to out, return the next index."""
    path = list(prefix)
    while j < end:
        word = f.text(j)
        if word == "{":
            close, k = f.match[j], j + 1
            while k < close:
                k = _use_tree(f, k, close, path, out)
                if f.text(k) == ",":
                    k += 1
            return close + 1
        if word == "::":
            j += 1
        elif word == "*":
            return j + 1
        elif f.t[j].kind == "name":
            path.append(word)
            j += 1
            if f.text(j) == "as":
                out.append((f.text(j + 1), "::".join(path), True))
                return j + 2
            if f.text(j) != "::":
                out.append((word, "::".join(path), False))
                return j
        else:
            return j + 1
    return j


def _bindings(f):
    """[(bound name, target, renamed)] for every import in the file."""
    t, out = f.t, []
    for i, tok in enumerate(t):
        if tok.kind != "name":
            continue
        start = f.visibility_start(i) if f.ext == ".rs" else i - (f.text(i - 1) == "global" and f.ext == ".cs")
        if not f.starts_statement(start):
            continue
        word = tok.text
        if f.ext == ".go" and word == "import":
            if f.text(i + 1) == "(":
                specs = range(i + 2, f.match[i + 1])
            else:
                specs = range(i + 1, min(i + 4, len(t)))
            for j in specs:
                if t[j].kind == "str" and j > i + 1 and t[j - 1].kind == "name" and t[j - 1].line == t[j].line and t[j - 1].text != "import":
                    module = _unquote(t[j].text)
                    out.append((t[j - 1].text, module, t[j - 1].text != _base_of(module)))
        elif f.ext in JS and word == "import":
            j = i + 1 + (f.text(i + 1) == "type")
            names, module = [], None
            if f.text(j) == "(" or f.text(j) == ".":
                continue
            if t[j].kind == "name" and f.text(j + 1) == "=" and f.text(j + 2) == "require" and f.text(j + 3) == "(" and t[j + 4].kind == "str":
                out.append((t[j].text, _unquote(t[j + 4].text), t[j].text != _base_of(_unquote(t[j + 4].text))))   # import x = require("m")
                continue
            while j < len(t):
                if f.text(j) == "from" and j + 1 < len(t) and t[j + 1].kind == "str":
                    module = _unquote(t[j + 1].text)
                    break
                if f.text(j) == "{":
                    close, k = f.match[j], j + 1
                    while k < close:
                        k += f.text(k) == "type" and t[k + 1].kind == "name" and f.text(k + 1) != "as"
                        if t[k].kind in ("name", "str"):
                            if f.text(k + 1) == "as" and k + 2 < close + 1 and t[k + 2].kind == "name":
                                names.append((t[k + 2].text, "." + _unquote(t[k].text), True)); k += 3
                            else:
                                names.append((t[k].text, "." + _unquote(t[k].text), False)); k += 1
                        else:
                            k += 1
                    j = close + 1
                elif f.text(j) == "*" and f.text(j + 1) == "as" and j + 2 < len(t):
                    names.append((t[j + 2].text, "", True)); j += 3
                elif t[j].kind == "name":
                    names.append((t[j].text, "", True)); j += 1
                elif f.text(j) == ",":
                    j += 1
                else:
                    break
            if module is not None:
                for bound, sub, renamed in names:
                    if sub == "" and bound == _base_of(module):
                        renamed = False
                    out.append((bound, module + sub, renamed))
        elif f.ext in JS and word in ("const", "let", "var"):
            j = i + 1
            if f.text(j) == "{":
                close = f.match[j]
                k, entries = j + 1, []
                while k < close:
                    if t[k].kind == "name" and f.text(k + 1) == ":" and k + 2 < close + 1 and t[k + 2].kind == "name":
                        entries.append((t[k + 2].text, t[k].text)); k += 3
                    else:
                        k += 1
                j = close + 1
            elif t[j].kind == "name":
                entries, j = [(t[j].text, "")], j + 1
            else:
                continue
            if f.text(j) == "=" and f.text(j + 1) == "require" and f.text(j + 2) == "(" and t[j + 3].kind == "str" and f.text(j + 4) == ")":
                module = _unquote(t[j + 3].text)
                for bound, sub in entries:
                    out.append((bound, module + ("." + sub if sub else ""), True if sub else bound != _base_of(module)))
        elif f.ext == ".rs" and word == "use":
            end = i
            while end < len(t) and f.text(end) != ";":
                end += 1
            _use_tree(f, i + 1, end, [], out)
        elif f.ext == ".kt" and word == "import":
            last = f.last_on_line(i)
            if f.text(last - 1) == "as" and t[last].kind == "name":
                out.append((t[last].text, "".join(x.text for x in t[i + 1:last - 1]), True))
        elif f.ext == ".cs" and word == "using":
            if t[i + 1].kind == "name" and f.text(i + 2) == "=" and f.text(i + 1) != "var":
                end = i + 3
                while end < len(t) and f.text(end) != ";":
                    end += 1
                out.append((t[i + 1].text, "".join(x.text for x in t[i + 3:end]), True))
    return out


def _rebound(f, name_indexes):
    """Names that are also declared, assigned or used as parameters somewhere in the file.

    Anything doubtful counts as rebound: a missed alias costs a hit, a wrong one names the wrong thing.
    """
    t, bad = f.t, set()
    parent, stack = {}, []
    for k, tok in enumerate(t):
        if tok.kind == "op" and tok.text in ")]}" and stack:
            stack.pop()
        parent[k] = stack[-1] if stack else None
        if tok.kind == "op" and tok.text in "([{":
            stack.append(k)
    params = set()
    for k, close in f.match.items():
        if f.text(k) == "(" and f.text(k - 1) not in _CONTROL \
                and (f.text(close + 1) in ("=>", "{", "->", ":", "where") or f.text(k - 1) in ("func", "catch")):
            params.update(range(k + 1, close))
    for i in name_indexes:
        prev, nxt = f.text(i - 1), f.text(i + 1)
        in_parens = parent[i] is not None and f.text(parent[i]) == "("
        if prev in _BINDS or nxt in (":=", "=>") or (nxt == "=" and f.text(i + 2) != "="):
            bad.add(t[i].text)
        elif nxt == ":" and (in_parens or prev in ("?", "let", "val")):
            bad.add(t[i].text)
        elif i in params:
            bad.add(t[i].text)
        elif i and t[i - 1].kind == "name" and prev not in _USES_AFTER and nxt not in (".", "(", "::"):
            bad.add(t[i].text)                                # "Type name" declares a name
    return bad


def alias_lines(text, name):
    """{line_number: (line with aliases written out, [targets])} for renamed imports. {} when unsure."""
    ext = name[name.rfind("."):].lower()
    if ext not in ALIAS_EXTS or not re.search(r"\b(as|import|require|use|using)\b|=", text):
        return {}
    src = text.replace("\r\n", "\n").replace("\r", "\n")
    try:
        tokens, _ = _tokenize(src, ext)
        f = _File(tokens, ext)
        for i, tok in enumerate(tokens):
            if tok.kind == "name":
                f.imports(i)
        found = _bindings(f)
    except (_Unsure, RecursionError, IndexError):
        return {}
    by_name = {}
    for bound, target, renamed in found:
        if bound not in ("_", ".", "self", "super", "crate"):
            by_name.setdefault(bound, set()).add((target, renamed))
    alias = {b: next(iter(v))[0] for b, v in by_name.items() if len(v) == 1 and next(iter(v))[1]}
    if not alias:
        return {}
    import_tokens = set(f.marks)
    named = [i for i, tok in enumerate(tokens) if tok.kind == "name" and tok.text in alias and i not in import_tokens]
    skip = _rebound(f, [i for i in named if not _in_binding_statement(f, i)])
    uses = {}
    for i in named:
        word = tokens[i].text
        if word in skip or _in_binding_statement(f, i):
            continue
        if f.text(i - 1) in (".", "?.", "::") or f.text(i + 1) not in (".", "(", "::", "?.", "!"):
            continue
        if f.text(i - 1) in _BINDS:
            continue
        uses.setdefault(tokens[i].line, []).append(i)
    lines = src.split("\n")
    out = {}
    for ln, idxs in uses.items():
        if ln > len(lines):
            continue
        row = lines[ln - 1]
        offset = src.rfind("\n", 0, tokens[idxs[0]].start) + 1
        for i in sorted(idxs, reverse=True):
            col = tokens[i].start - offset
            row = row[:col] + alias[tokens[i].text] + row[col + len(tokens[i].text):]
        out[ln] = (row, sorted({alias[tokens[i].text] for i in idxs}))
    return out


def _in_binding_statement(f, i):
    """True when token i belongs to an import or require statement that names it, not a use of it."""
    j = i
    while j and not f.starts_statement(j):
        j -= 1
    return f.text(j) in ("import", "use", "using", "global") or (f.text(j) in ("const", "let", "var") and "require" in
                                                                  [f.text(k) for k in range(j, min(i + 6, len(f.t)))])
