"""Static facts about plugin sources, extracted from the AST without executing anything."""

import ast
import math
import os
import re
from collections import Counter

META_KEYS = {"__id__", "__name__", "__description__", "__author__", "__version__", "__icon__", "__min_version__",
             "__requirements__", "__app_version__", "__sdk_version__", "__category__"}


def entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


class FileFacts:
    def __init__(self, name, source):
        self.name = name
        self.source = source
        self.lines = source.splitlines()
        self.aliases = {}
        self.imports = []
        self.calls = []
        self.attrs = []
        self.strings = []
        self.metadata = {}
        self.parse_error = None
        self.functions = 0
        self.classes = 0
        self.blobs = []
        try:
            tree = ast.parse(source, filename=name)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
            self.parse_error = f"{type(e).__name__}: {e}"
            return
        self._collect(tree)

    def excerpt(self, line):
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1].strip()[:220]
        return ""

    def evidence(self, line, extra=None):
        item = {"file": self.name, "line": line, "excerpt": self.excerpt(line)}
        if extra:
            item["match"] = extra
        return item

    def resolve(self, node):
        """Dotted name of an expression, with import aliases expanded."""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
        elif isinstance(node, ast.Call):
            inner = self.resolve(node.func)
            parts.append(f"{inner}()" if inner else "?()")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            parts.append("str")
        else:
            return None
        return ".".join(reversed(parts))

    def _collect(self, tree):
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                key = node.targets[0].id
                if key in META_KEYS:
                    try:
                        value = ast.literal_eval(node.value)
                        self.metadata[key.strip("_")] = value if not isinstance(value, (list, tuple)) else ",".join(map(str, value))
                    except Exception:
                        self.metadata[key.strip("_")] = "<dynamic>"
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.imports.append((alias.name, node.lineno))
                    self.aliases[(alias.asname or alias.name).split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom):
                module = ("." * node.level) + (node.module or "")
                self.imports.append((module, node.lineno))
                for alias in node.names:
                    self.aliases[alias.asname or alias.name] = f"{module}.{alias.name}" if module else alias.name
            elif isinstance(node, ast.FunctionDef) or isinstance(node, ast.AsyncFunctionDef):
                self.functions += 1
            elif isinstance(node, ast.ClassDef):
                self.classes += 1
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = self.resolve(node.func)
                if name:
                    literal = all(isinstance(a, ast.Constant) for a in node.args)
                    first = node.args[0] if node.args else None
                    first_text = first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else None
                    self.calls.append((name, node.lineno, literal, first_text))
            elif isinstance(node, ast.Attribute):
                name = self.resolve(node)
                if name:
                    self.attrs.append((name, node.lineno))
            elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                value = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
                self.strings.append((value, getattr(node, "lineno", 0)))
        self._classify_blobs()

    def _classify_blobs(self):
        """Decodes long base64/hex literals (joined per line) and labels them by magic bytes."""
        by_line = {}
        for value, line in self.strings:
            if len(value) >= 64 and B64_CHARS.fullmatch(value.strip()):
                by_line.setdefault(line, []).append(value.strip())
        merged, current, last = [], [], None
        for line in sorted(by_line):
            if last is not None and line - last > 2 and current:
                merged.append((current[0][0], "".join(v for _, v in current)))
                current = []
            current.extend((line, v) for v in by_line[line])
            last = line
        if current:
            merged.append((current[0][0], "".join(v for _, v in current)))
        for line, text in merged:
            data = decode_blob(text)
            if data is not None and len(data) >= 48:
                self.blobs.append((blob_kind(data), line, len(data), data))


B64_CHARS = re.compile(r"[A-Za-z0-9+/=_\-\s]+")


def decode_blob(text):
    import base64
    import binascii
    compact = re.sub(r"\s+", "", text)
    if re.fullmatch(r"[0-9a-fA-F]+", compact) and len(compact) % 2 == 0:
        try:
            return bytes.fromhex(compact)
        except ValueError:
            return None
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return decoder(compact + "=" * (-len(compact) % 4))
        except (binascii.Error, ValueError):
            continue
    return None


def blob_kind(data):
    if data[:4] == b"dex\n":
        return "dex"
    if data[:2] == b"PK":
        return "zip"
    if data[:8] == b"\x89PNG\r\n\x1a\n" or data[:3] == b"\xff\xd8\xff" or data[:4] in (b"GIF8", b"RIFF"):
        return "image"
    if data[:1] == b"\x78" and data[1:2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
        return "zlib"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] in (b"\xa7\r\r\n", b"\xcb\r\r\n") or data[2:4] == b"\r\n":
        return "pyc"
    if data.lstrip()[:1] in (b"{", b"[", b"<"):
        return "text"
    try:
        data.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


class StaticFacts:
    def __init__(self, files):
        self.files = [FileFacts(name, source) for name, source in files]

    def metadata(self):
        for f in self.files:
            if f.metadata:
                return f.metadata
        return {}

    def summary(self):
        imports = sorted({m for f in self.files for m, _ in f.imports})
        return {
            "files": [{"name": f.name, "lines": len(f.lines), "bytes": len(f.source.encode("utf-8", "replace")),
                       "parse_error": f.parse_error, "functions": f.functions, "classes": f.classes} for f in self.files],
            "imports": imports[:200],
            "blobs": [{"file": f.name, "kind": kind, "line": line, "size": size} for f in self.files
                      for kind, line, size, _data in f.blobs][:50],
            "max_line_length": max((len(line) for f in self.files for line in f.lines), default=0),
        }

    @staticmethod
    def _name_matches(name, patterns):
        """Bare patterns match exactly (`exec` is not `re.compile`); dotted ones also match as a suffix."""
        for pattern in patterns:
            if "*" in pattern:
                if re.fullmatch(pattern.replace(".", r"\.").replace("*", ".*"), name):
                    return pattern
            elif name == pattern or ("." in pattern and name.endswith("." + pattern)):
                return pattern
        return None

    def blobs(self):
        return [b for f in self.files for b in f.blobs]

    def match_blob(self, kinds, min_length=200):
        return [f.evidence(line, f"{kind}, {size} bytes") for f in self.files
                for kind, line, size, _data in f.blobs if kind in kinds and size >= min_length]

    def match_call(self, patterns, nonliteral=False, first_arg=None):
        hits = []
        first_re = re.compile(first_arg, re.I) if first_arg else None
        for f in self.files:
            for name, line, literal, first in f.calls:
                if self._name_matches(name, patterns) is None:
                    continue
                if nonliteral and literal:
                    continue
                if first_re is not None and not (first and first_re.search(first)):
                    continue
                hits.append(f.evidence(line, name))
        return hits

    def match_import(self, patterns):
        hits = []
        for f in self.files:
            for module, line in f.imports:
                bare = module.lstrip(".")
                if any(bare == p or bare.startswith(p + ".") for p in patterns):
                    hits.append(f.evidence(line, module))
        return hits

    def match_attr(self, patterns):
        hits = []
        for f in self.files:
            seen = set()
            for name, line in f.attrs:
                matched = self._name_matches(name, patterns)
                if matched is None:
                    last = name.rsplit(".", 1)[-1]
                    matched = next((p for p in patterns if "." not in p and last == p), None)
                if matched is not None and (line, matched) not in seen:
                    seen.add((line, matched))
                    hits.append(f.evidence(line, name))
        return hits

    def match_string(self, pattern):
        regex = re.compile(pattern, re.I)
        hits = []
        for f in self.files:
            for value, line in f.strings:
                m = regex.search(value)
                if m:
                    hits.append(f.evidence(line, m.group(0)[:160]))
        return hits

    def match_source(self, pattern):
        regex = re.compile(pattern, re.I | re.M)
        hits = []
        for f in self.files:
            for m in regex.finditer(f.source):
                line = f.source.count("\n", 0, m.start()) + 1
                hits.append(f.evidence(line, m.group(0)[:160]))
                if len(hits) > 50:
                    return hits
        return hits

    def match_entropy(self, min_length, min_entropy):
        hits = []
        for f in self.files:
            for value, line in f.strings:
                # Prose (docstrings, messages) has spaces; packed or encoded data almost never does.
                if len(value) >= min_length and value.count(" ") * 50 < len(value):
                    e = entropy(value)
                    if e >= min_entropy:
                        hits.append(f.evidence(line, f"{len(value)} chars, entropy {e:.2f}"))
        return hits

    def match_meta(self, conditions):
        meta = self.metadata()
        hits = []
        for key, pattern in conditions.items():
            value = meta.get(key)
            if value is None:
                if pattern == "<missing>":
                    hits.append({"file": "metadata", "line": 0, "excerpt": f"__{key}__ is missing"})
                continue
            if pattern != "<missing>" and re.search(pattern, str(value), re.I):
                hits.append({"file": "metadata", "line": 0, "excerpt": f"__{key}__ = {str(value)[:160]}"})
        return hits

    def match_parse_error(self):
        return [{"file": f.name, "line": 0, "excerpt": f.parse_error} for f in self.files if f.parse_error]


def load_sources(path):
    """Returns [(relative name, source)] for a single .py file or every .py file under a directory."""
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return [(os.path.basename(path), f.read())]
    files = []
    for root, _dirs, names in os.walk(path):
        for name in sorted(names):
            if name.endswith(".py"):
                full = os.path.join(root, name)
                with open(full, "r", encoding="utf-8", errors="replace") as f:
                    files.append((os.path.relpath(full, path), f.read()))
    return files[:200]
