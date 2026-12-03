"""Detection of Python and Java (DEX) obfuscators.

Python: signatures of known obfuscators plus technique heuristics over the AST and tokens: layered
exec/decode chains, marshal payloads, junk identifier dictionaries, strings assembled from character
codes, builtins hidden behind __import__/getattr lookups, bidirectional control characters that make
code read differently than it runs (Trojan Source), and modules shipped only as bytecode or Cython.

DEX: identifier dictionaries (IlIl, O0O0, Java keywords and non-ASCII names, which source code cannot
produce) as opposed to plain R8/ProGuard minification, string encryption, control flow flattening,
API calls hidden behind reflection with decrypted names, and markers of known obfuscators.
"""

import ast
import io
import keyword
import math
import re
import tokenize
from collections import Counter

PY_FAMILIES = (
    ("PyArmor", re.compile(r"__pyarmor__|pyarmor_runtime|from\s+pytransform\s+import|_pytransform|PyArmor")),
    ("Hyperion", re.compile(r"(?i)hyperion|from\s+builtins\s+import\s+\*.*\n.*__import__\(['\"]builtins['\"]\)")),
    ("BlankOBF", re.compile(r"(?i)blankobf|blank\s*obfuscator")),
    ("Kramer", re.compile(r"\bKramer\s*\(|class\s+Kramer\b")),
    ("Specter", re.compile(r"(?i)specter[-_ ]?obf")),
    ("Intensio", re.compile(r"(?i)intensio")),
    ("Pyobfuscate", re.compile(r"(?i)pyobfuscate\.com|freecodingtools|development-tools\.net|pyob\.oxyry\.com")),
    ("Carbon", re.compile(r"(?i)carbon[-_ ]?obfuscat")),
    ("Berserker/Vare", re.compile(r"(?i)berserker|\bvare[-_ ]?obf")),
    ("Onelinerizer", re.compile(r"(?i)onelinerizer")),
    ("Nuitka", re.compile(r"(?i)__compiled__|nuitka")),
)
BANNER = re.compile(r"(?i)(obfuscat(ed|ion|or)\s+(by|with|using)|protected\s+by|encrypted\s+by)\s+[\w.\- ]{2,40}")
DECODERS = {"b64decode", "b85decode", "a85decode", "b32decode", "b16decode", "urlsafe_b64decode", "decompress", "loads",
            "unhexlify", "fromhex", "decode", "frombytes"}
EXECUTORS = {"exec", "eval", "compile"}
BIDI = re.compile("[‪-‮⁦-⁩]")
ZERO_WIDTH = re.compile("[​-‏⁠﻿]")
JUNK_NAME = re.compile(r"^(_{3,}\d*|[Il1]{5,}|[O0]{5,}|_0x[0-9a-fA-F]{3,}|[_Il1O0]{8,})$")


def _entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def _name_of(func):
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _decode_depth(node, depth=0):
    """Nesting depth of decoder calls (base64, zlib, marshal, reversed slices) inside an expression."""
    best = depth
    if isinstance(node, ast.Call) and _name_of(node.func) in DECODERS:
        depth += 1
        best = depth
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice) and isinstance(node.slice.step, ast.UnaryOp):
        depth += 1
        best = depth
    for child in ast.iter_child_nodes(node):
        best = max(best, _decode_depth(child, depth))
    return best


def _xor_step(node):
    return any(isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitXor) for n in ast.walk(node))


def _embedded(node, literal_names):
    """Whether the expression carries a payload written into the file itself (a long literal), directly or by name."""
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)) and len(n.value) >= 64:
            return True
        if isinstance(n, ast.Name) and n.id in literal_names:
            return True
    return False


def _steps(node, env, literal_names=frozenset()):
    """Decoding steps behind an expression, following names assigned earlier (raw = b64decode(...); dec = xor(raw))."""
    names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
    return _decode_depth(node) + max((env.get(n, 0) for n in names), default=0) + (1 if _xor_step(node) else 0)


SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _scope_nodes(scope):
    """Nodes of one scope, without descending into nested functions or classes."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, SCOPES):
            stack.extend(ast.iter_child_nodes(node))


def _assignment_steps(scope):
    """Decoding steps per variable, and the variables that hold or derive from an embedded literal payload."""
    env, literal = {}, set()
    assigns = sorted((n for n in _scope_nodes(scope) if isinstance(n, ast.Assign)), key=lambda n: n.lineno)
    for node in assigns:
        steps = _steps(node.value, env)
        embedded = _embedded(node.value, literal)
        for target in node.targets:
            if isinstance(target, ast.Name):
                if steps:
                    env[target.id] = min(steps, 8)
                if embedded:
                    literal.add(target.id)
    return env, literal


def python(files):
    """files: [(name, source)]. Returns [{technique, family, detail, file, line}]."""
    out = []

    def add(technique, name, line=0, detail="", family=None):
        out.append({"technique": technique, "family": family, "detail": detail[:200], "file": name, "line": line})

    for name, source in files:
        if name.endswith(".pyc"):
            add("compiled_bytecode", name, detail="module shipped only as bytecode")
            continue
        for family, pattern in PY_FAMILIES:
            m = pattern.search(source)
            if m:
                add("known_obfuscator", name, source.count("\n", 0, m.start()) + 1, m.group(0), family)
        m = BANNER.search(source)
        if m:
            add("known_obfuscator", name, source.count("\n", 0, m.start()) + 1, m.group(0), m.group(0).split()[-1])
        m = BIDI.search(source)
        if m:
            add("trojan_source", name, source.count("\n", 0, m.start()) + 1, "bidirectional control U+%04X" % ord(m.group(0)))
        try:
            for tok in tokenize.generate_tokens(io.StringIO(source).readline):
                if tok.type in (tokenize.NAME, tokenize.OP, tokenize.COMMENT) and ZERO_WIDTH.search(tok.string):
                    add("invisible_identifier", name, tok.start[0], "zero-width character outside a string literal")
                    break
        except (tokenize.TokenError, IndentationError, SyntaxError):
            pass
        lines = source.splitlines() or [""]
        longest = max(lines, key=len)
        if len(longest) > 4000 and _entropy(longest) > 4.5 and re.search(r"\b(exec|eval|lambda|__import__)\b", longest):
            add("one_liner", name, lines.index(longest) + 1, f"{len(longest)} characters of code on one line")
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        scopes = [n for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef))]
        for scope in scopes:
            env, literal = _assignment_steps(scope)
            for node in _scope_nodes(scope):
                if isinstance(node, ast.Call) and _name_of(node.func) in EXECUTORS and node.args:
                    depth = _steps(node.args[0], env)
                    # Only payloads carried in the file count: decoding downloaded or user data is not obfuscation.
                    if depth >= 2 and _embedded(node.args[0], literal):
                        add("layered_exec", name, node.lineno, f"{_name_of(node.func)}() of {depth} nested decoding steps")
        defined, junk = 0, []
        chr_calls = int_lists = dunder = builtins_lookup = lambdas = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fname = _name_of(node.func)
                if fname == "loads" and isinstance(node.func, ast.Attribute) and _name_of(node.func.value) == "marshal":
                    add("marshal_payload", name, node.lineno, "marshal.loads")
                if fname == "chr":
                    chr_calls += 1
                if fname == "__import__":
                    dunder += 1
                if fname == "getattr" and node.args and _name_of(node.args[0]) in ("__builtins__", "builtins"):
                    builtins_lookup += 1
            elif isinstance(node, ast.Subscript) and isinstance(node.value, ast.Call) and _name_of(node.value.func) in ("globals", "vars", "locals"):
                builtins_lookup += 1
            elif isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) > 64 and all(isinstance(e, ast.Constant) and isinstance(e.value, int) for e in node.elts[:64]):
                int_lists += 1
            elif isinstance(node, ast.Lambda):
                lambdas += 1
            ident = None
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                ident = node.name
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                ident = node.id
            elif isinstance(node, ast.arg):
                ident = node.arg
            if ident:
                defined += 1
                if JUNK_NAME.match(ident) or not ident.isascii() or (len(ident) >= 24 and _entropy(ident) > 4.2):
                    junk.append(ident)
        if defined >= 20 and len(junk) / defined >= 0.3:
            add("junk_identifiers", name, 0, f"{len(junk)} of {defined} names, e.g. {', '.join(sorted(set(junk))[:4])}")
        if chr_calls >= 60 or int_lists >= 3:
            add("string_assembly", name, 0, f"{chr_calls} chr() calls, {int_lists} large integer lists")
        if dunder >= 8 or builtins_lookup >= 4:
            add("api_hiding", name, 0, f"{dunder} __import__ calls, {builtins_lookup} builtins lookups")
        if lambdas >= 150 and len(lines) < 40:
            add("lambda_chain", name, 0, f"{lambdas} lambdas in {len(lines)} lines")
    seen, unique = set(), []
    for item in out:
        key = (item["technique"], item["family"], item["file"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique[:60]


JAVA_KEYWORDS = set(keyword.kwlist) | {"abstract", "boolean", "byte", "case", "catch", "char", "const", "default", "do", "double",
                                       "enum", "extends", "final", "float", "goto", "implements", "instanceof", "int", "interface",
                                       "long", "native", "new", "package", "private", "protected", "public", "short", "static",
                                       "super", "switch", "synchronized", "this", "throw", "throws", "transient", "void", "volatile"}
JAVA_FAMILIES = (
    ("Allatori", re.compile(r"ALLATORI|allatori", re.I)),
    ("StringFog", re.compile(r"megatronking/stringfog|StringFog")),
    ("Paranoid", re.compile(r"michaelrocks/paranoid")),
    ("Obfuscapk", re.compile(r"[Oo]bfuscapk")),
    ("DexGuard", re.compile(r"dexguard|DexGuard")),
    ("DexProtector", re.compile(r"dexprotector|DexProtector")),
    ("BlackObfuscator", re.compile(r"BlackObfuscator|black_obfuscator")),
)


def _dex_junk(name):
    if not name or name in ("<init>", "<clinit>"):
        return False
    return (bool(re.fullmatch(r"[Il1]{4,}|[O0o]{4,}|[_$]{3,}", name)) or name in JAVA_KEYWORDS or not name.isascii()
            or any(c in name for c in " \t ") or (len(name) >= 30 and _entropy(name) > 4.3))


def dex(dex_file, method_info, decrypted, per_method, framework_prefixes=()):
    """Obfuscation techniques in one DEX. Returns [{technique, family, detail, value}]."""
    out = []
    names, junk, short = 0, [], 0
    native_methods = flattened = 0
    strings_blob = []
    for cls in dex_file.get_classes():
        cname = cls.get_name()
        if cname.startswith(framework_prefixes):
            continue
        simple = cname.strip("L;").rsplit("/", 1)[-1].split("$")[-1]
        members = [simple] + [m.get_name() for m in cls.get_methods()] + [f.get_name() for f in cls.get_fields()]
        for n in members:
            names += 1
            if _dex_junk(n):
                junk.append(n)
            elif len(n) <= 2:
                short += 1
        for m in cls.get_methods():
            if m.get_access_flags() & 0x100:
                native_methods += 1
            if m.get_code() is None:
                continue
            addr, switch_at, back_jump = 0, None, False
            for ins in m.get_instructions():
                op = ins.get_name()
                if op in ("packed-switch-payload", "sparse-switch-payload") and len(getattr(ins, "targets", [])) >= 8:
                    switch_at = switch_at if switch_at is not None else addr
                if op.startswith("goto"):
                    off = next((o[1] for o in ins.get_operands() if o[0] == 3), 0)
                    if off < 0:
                        back_jump = True
                addr += ins.get_length()
            if switch_at is not None and back_jump:
                flattened += 1
    for s in dex_file.get_strings()[:200000]:
        strings_blob.append(str(s))
    text = "\n".join(strings_blob)
    for family, pattern in JAVA_FAMILIES:
        if pattern.search(text):
            out.append({"technique": "known_obfuscator", "family": family, "detail": family, "value": 1})
    if names >= 30 and len(junk) / names >= 0.15:
        out.append({"technique": "identifier_dictionary", "family": None, "value": len(junk),
                    "detail": f"{len(junk)} of {names} names, e.g. {', '.join(sorted(set(junk))[:4])}"})
    elif names >= 30 and short / names >= 0.5:
        out.append({"technique": "minified", "family": None, "value": short, "detail": f"{short} of {names} names are 1-2 characters (R8/ProGuard)"})
    if len(decrypted) >= 3 or len({d["decryptor"] for d in decrypted}) >= 2:
        out.append({"technique": "string_encryption", "family": None, "value": len(decrypted),
                    "detail": f"{len(decrypted)} strings decrypted by {len({d['decryptor'] for d in decrypted})} decryptor methods"})
    if flattened >= 3:
        out.append({"technique": "control_flow_flattening", "family": None, "value": flattened,
                    "detail": f"{flattened} methods dispatch through a switch inside a loop"})
    hidden_calls = 0
    for key, values in per_method.items():
        callees = method_info.get(key, {}).get("callees", [])
        if any(c.startswith(("Ljava/lang/Class;->forName", "Ljava/lang/Class;->getMethod", "Ljava/lang/Class;->getDeclaredMethod"))
               for c in callees) and any("." in v for v in values):
            hidden_calls += 1
    if hidden_calls >= 2:
        out.append({"technique": "reflection_hiding", "family": None, "value": hidden_calls,
                    "detail": f"{hidden_calls} methods call reflection with decrypted class or method names"})
    if native_methods >= 3:
        out.append({"technique": "native_bridge", "family": None, "value": native_methods,
                    "detail": f"{native_methods} methods implemented in native code"})
    return out
