"""Walk a directory tree and find cryptographic usage. Files are only read."""
from __future__ import annotations

import fnmatch
import os
import re

from . import cctx, pyctx
from . import rules as R

EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp",
        ".cs", ".rb", ".php", ".swift", ".m", ".scala", ".sh", ".conf", ".cfg", ".ini", ".yml", ".yaml", ".toml", ".json",
        ".properties", ".xml", ".pem", ".crt", ".cer", ".key", ".tf", ".gradle", ".env", ".asc"}
# Names that carry settings or keys but no useful extension.
NAMES = {".env", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
# C-style comments only: a leading "#" in these languages is code.
SLASH_EXTS = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rs", ".swift", ".scala", ".gradle")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox", ".mypy_cache", "target"}
MAX_BYTES = 1_000_000
WEAK_SIZE = {"RSA": 2048, "Diffie-Hellman / DSA (finite field)": 2048}


def _ignored(rel, patterns):
    rel = rel.replace(os.sep, "/")
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p.rstrip("/") + "/*") for p in patterns)


def _wanted(full, name):
    """True for files to scan: known types, key and environment file names, and
    any other file that starts with a private key or certificate header."""
    low = name.lower()
    if os.path.splitext(low)[1] in EXTS or low in NAMES or low.startswith(".env."):
        return True
    try:
        if not os.path.isfile(full):                  # never open a pipe or device
            return False
        with open(full, "rb") as fh:
            return bool(R.KEY_HEADER.search(fh.read(4096)))
    except OSError:
        return False


def _code_part(line):
    """The line with a leading import statement removed; "" if nothing else is on it."""
    if not R.IMPORT_LINE.match(line):
        return line
    rest = line.partition(";")[2].strip()
    return "" if rest.startswith(("//", "#", "/*")) else rest


def iter_files(root, ignore):
    if os.path.isfile(root):
        yield root, os.path.basename(root)
        return
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
        for f in sorted(files):
            full = os.path.join(dirpath, f)
            rel = os.path.relpath(full, root)
            if os.path.islink(full) or _ignored(rel, ignore):
                continue
            if _wanted(full, f):
                yield full, rel


def usage_of(line):
    c = bool(R.CONFIDENTIALITY.search(line))
    a = bool(R.AUTHENTICITY.search(line))
    return "confidentiality" if c and not a else "authenticity" if a and not c else "unknown"


def split_lines(text):
    """Split where compilers and editors do, so line numbers agree with the context passes."""
    lines = re.split(r"\r\n|\r|\n", text)
    return lines[:-1] if lines[-1] == "" else lines


def scan_text(text, rel):
    lines = split_lines(text)
    # Context passes: Python through ast; the other languages in cctx.EXTS through a
    # tokenizer. Other languages keep "normal" confidence.
    python = rel.lower().endswith(".py")
    if python:
        aliases = pyctx.alias_lines(text)
    elif rel.lower().endswith(cctx.ALIAS_EXTS):
        aliases = cctx.alias_lines(text, rel)
    else:
        aliases = {}
    hits = []
    comment = R.C_COMMENT_START if rel.lower().endswith(R.C_EXTS + SLASH_EXTS) else R.COMMENT_START
    for i, line in enumerate(lines):
        code = _code_part(line)
        if not code:
            continue
        written_out, targets = aliases.get(i + 1, (None, []))
        for rid, name, prim, status, quantum, rx, note in R.RULES + [R.RNG]:
            seen = code if rx.search(code) else written_out if written_out and rx.search(written_out) else None
            if seen is not None and not comment.match(line):
                if rid == "CS-RNG-WEAK" and not R.RNG_CONTEXT.search(seen):
                    continue
                via_alias = seen is not code
                size, st = None, status
                if name in WEAK_SIZE or rid == "CS-KEX-DH":
                    window = " ".join(lines[i:i + 4])
                    m = R.COMMAND_SIZE_RE.search(line) or R.SIZE_RE.search(window)
                    if m:
                        size = int(next(g for g in m.groups() if g))
                        key = "RSA" if name == "RSA" else "Diffie-Hellman / DSA (finite field)"
                        if size < WEAK_SIZE[key] and size >= 256:
                            st = "weak"
                hits.append({"rule": rid, "algorithm": name, "primitive": prim, "status": st, "quantum": quantum,
                             "file": rel.replace(os.sep, "/"), "line": i + 1, "key_size": size, "usage": usage_of(line), "note": note,
                             "confidence": "normal",
                             "context": "alias of " + ", ".join(targets) if via_alias else None})
        for rid, rx, label in R.KEY_MATERIAL:
            if rx.search(line):
                if rid == "CS-KEY-PRIVATE" and R.header_only(lines, i, rel):
                    hits.append({"rule": "CS-KEY-MARKER", "algorithm": "Private key header text (no key data found)", "primitive": "marker",
                                 "status": "ok", "quantum": "n/a", "file": rel.replace(os.sep, "/"), "line": i + 1, "key_size": None,
                                 "usage": "unknown", "confidence": "low", "context": "marker",
                                 "note": "A quoted BEGIN line with no key data below it, as in code that reads keys. Check it if the key is assembled from pieces elsewhere."})
                    continue
                hits.append({"rule": rid, "algorithm": label, "primitive": "key" if rid == "CS-KEY-PRIVATE" else "certificate",
                             "status": "broken" if rid == "CS-KEY-PRIVATE" else "ok", "quantum": "n/a", "file": rel.replace(os.sep, "/"),
                             "line": i + 1, "key_size": None, "usage": "unknown", "confidence": "normal", "context": "unknown",
                             "note": "Never printed. Rotate it and remove it from history." if rid == "CS-KEY-PRIVATE" else "Check expiry and algorithm with your certificate tooling."})
    pending = [h for h in hits if h["context"] is None]
    if pending:                                        # parse the file only when there is something to place
        defs = pyctx.definition_lines(text) if python else cctx.definition_lines(text, rel)
        for h in pending:
            h["context"] = defs.get(h["line"], "unknown")
            h["confidence"] = "low" if h["line"] in defs else "normal"
    return hits


def scan_tree(root, ignore=()):
    hits, skipped = [], []
    n = 0
    for full, rel in iter_files(root, ignore):
        try:
            if os.path.getsize(full) > MAX_BYTES:
                skipped.append((rel, "larger than 1 MB"))
                continue
            with open(full, "rb") as fh:
                raw = fh.read()
        except OSError as e:
            skipped.append((rel, e.strerror))
            continue
        if b"\0" in raw[:4096]:
            skipped.append((rel, "binary"))
            continue
        n += 1
        hits += scan_text(raw.decode("utf-8", errors="replace"), rel)
    return hits, n, skipped
