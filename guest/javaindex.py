"""Builds the Java API index the sandbox uses to behave like Chaquopy.

For every known class it stores the superclass, interfaces and the member names with their
types, taken from the public API in android.jar and from the exteraGram Java/Kotlin sources.
The sandbox raises AttributeError for members that do not exist, as the real bridge does,
and gives return values the declared type.
"""

import gzip
import json
import os
import re
import struct
import zipfile

PRIMITIVES = {"V": "void", "Z": "boolean", "B": "byte", "C": "char", "S": "short", "I": "int", "J": "long",
              "F": "float", "D": "double"}


def _descriptor_type(desc):
    dims = 0
    while desc.startswith("["):
        dims += 1
        desc = desc[1:]
    base = PRIMITIVES.get(desc[:1]) if desc[:1] != "L" else desc[1:].split(";")[0].replace("/", ".")
    return base + "[]" * dims if base else "java.lang.Object"


def parse_class(data):
    """Reads names, super class, interfaces and public/protected members from a .class file."""
    if data[:4] != b"\xca\xfe\xba\xbe":
        return None
    count = struct.unpack_from(">H", data, 8)[0]
    pool = [None] * count
    offset = 10
    i = 1
    while i < count:
        tag = data[offset]
        if tag == 1:
            length = struct.unpack_from(">H", data, offset + 1)[0]
            pool[i] = data[offset + 3:offset + 3 + length].decode("utf-8", "replace")
            offset += 3 + length
        elif tag in (3, 4):
            offset += 5
        elif tag in (5, 6):
            offset += 9
            i += 1
        elif tag in (7, 8, 16, 19, 20):
            pool[i] = ("ref", struct.unpack_from(">H", data, offset + 1)[0])
            offset += 3
        elif tag in (9, 10, 11, 12, 17, 18):
            offset += 5
        elif tag == 15:
            offset += 4
        else:
            return None
        i += 1

    def class_name(index):
        entry = pool[index]
        return pool[entry[1]].replace("/", ".") if entry else None

    access, this_index, super_index, interface_count = struct.unpack_from(">HHHH", data, offset)
    offset += 8
    interfaces = [class_name(struct.unpack_from(">H", data, offset + 2 * k)[0]) for k in range(interface_count)]
    offset += 2 * interface_count

    def members(off, is_method):
        result = {}
        (n,) = struct.unpack_from(">H", data, off)
        off += 2
        for _ in range(n):
            flags, name_index, desc_index, attr_count = struct.unpack_from(">HHHH", data, off)
            off += 8
            for _ in range(attr_count):
                length = struct.unpack_from(">I", data, off + 2)[0]
                off += 6 + length
            name = pool[name_index]
            if flags & 0x0005 and name not in ("<init>", "<clinit>") and "$" not in name:
                desc = pool[desc_index]
                result.setdefault(name, _descriptor_type(desc.split(")")[-1] if is_method else desc))
        return result, off

    fields, offset = members(offset, False)
    methods, offset = members(offset, True)
    if not access & 0x0001:
        return None
    return {"name": class_name(this_index), "super": class_name(super_index) if super_index else None,
            "interfaces": interfaces, "fields": fields, "methods": methods}


def index_android_jar(path, out):
    with zipfile.ZipFile(path) as jar:
        for entry in jar.namelist():
            if entry.endswith(".class"):
                info = parse_class(jar.read(entry))
                if info and info["name"]:
                    out[info["name"]] = {"s": info["super"], "i": info["interfaces"], "m": info["methods"], "f": info["fields"]}


COMMENTS = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
STRINGS = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])\'')
CLASS_DECL = re.compile(
    r"\b(?:class|interface|enum|record|@interface)\s+(\w+)(?:\s*<[^{]*?>)?(?:\s*\([^)]*\))?"
    r"(?:\s+extends\s+([\w.]+))?(?:\s+implements\s+([\w.,\s<>]+?))?\s*\{")
METHOD_DECL = re.compile(r"(?:^|\s)([\w.<>\[\]?, ]+?)\s+(\w+)\s*\([^;{]*\)\s*(?:throws\s+[\w.,\s]+)?$")
FIELD_DECL = re.compile(r"(?:^|\s)([\w.<>\[\]?]+)\s+(\w+)\s*(?:=.*)?$", re.S)
MODIFIERS = re.compile(r"\b(public|protected|private|static|final|synchronized|abstract|native|transient|volatile|default|strictfp)\b|@\w+(\([^)]*\))?")
IMPORT = re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+)\s*;", re.M)


def index_java_source(text, package, out):
    imports = {name.rsplit(".", 1)[-1]: name for name in IMPORT.findall(text)}
    clean = STRINGS.sub('""', COMMENTS.sub(" ", text))
    stack = []
    depth = 0
    statement = []
    i = 0
    length = len(clean)
    while i < length:
        ch = clean[i]
        if ch == "{":
            head = "".join(statement)
            match = None
            for match in CLASS_DECL.finditer(head + "{"):
                pass
            if match is not None and match.end() == len(head) + 1:
                outer = stack[-1][0] if stack else None
                name = f"{outer}${match.group(1)}" if outer else f"{package}.{match.group(1)}"
                info = out.setdefault(name, {"s": None, "i": [], "m": {}, "f": {}, "src": True})
                if match.group(2):
                    info["s"] = imports.get(match.group(2), match.group(2))
                if match.group(3):
                    info["i"] = [imports.get(x.strip().split("<")[0], x.strip().split("<")[0])
                                 for x in match.group(3).split(",") if x.strip()]
                stack.append((name, depth + 1))
            elif stack and stack[-1][1] == depth:
                _member(head, stack[-1][0], out, method=True, imports=imports)
            depth += 1
            statement = []
        elif ch == "}":
            depth -= 1
            if stack and stack[-1][1] == depth + 1 and depth + 1 > depth:
                if stack[-1][1] > depth:
                    stack.pop()
            statement = []
        elif ch == ";":
            if stack and stack[-1][1] == depth:
                _member("".join(statement), stack[-1][0], out, method=False, imports=imports)
            statement = []
        else:
            statement.append(ch)
        i += 1


def _member(head, owner, out, method, imports):
    head = MODIFIERS.sub(" ", head).strip()
    if not head or head.startswith(("return", "if", "else", "for", "while", "case", "package", "import")):
        return
    info = out[owner]
    m = METHOD_DECL.search(head)
    if m and m.group(2) not in ("if", "for", "while", "switch", "catch", "synchronized", "return", "new"):
        rtype = m.group(1).strip().split()[-1] if m.group(1).strip() else "void"
        if rtype in ("new", "return", "throw", "else", "case", "assert", "yield"):
            return
        info["m"].setdefault(m.group(2), _resolve_type(rtype, imports))
        return
    if not method:
        for part in head.split(","):
            f = FIELD_DECL.search(part.strip()) if part is head.split(",")[0] else re.match(r"\s*(\w+)", part)
            if f is None:
                continue
            if f.re is FIELD_DECL:
                info["f"].setdefault(f.group(2), _resolve_type(f.group(1), imports))
            else:
                info["f"].setdefault(f.group(1), "java.lang.Object")


def _resolve_type(name, imports):
    name = re.sub(r"<.*>", "", name).strip()
    dims = name.count("[]")
    base = name.replace("[]", "")
    resolved = imports.get(base.split(".")[0], base) if base not in PRIMITIVES.values() else base
    if "." in base and base.split(".")[0] in imports:
        resolved = imports[base.split(".")[0]] + "$" + "$".join(base.split(".")[1:])
    return resolved + "[]" * dims


KT_CLASS = re.compile(r"\b(?:class|object|interface)\s+(\w+)[^{\n]*?(?::\s*([\w.]+))?")
KT_FUN = re.compile(r"\bfun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?(\w+)\s*\(")
KT_PROP = re.compile(r"\b(val|var)\s+(\w+)\s*:\s*([\w.<>?]+)?")
PACKAGE = re.compile(r"^\s*package\s+([\w.]+)", re.M)


def index_kotlin_source(text, package, out):
    """Kotlin files are indexed loosely: every member in the file is attached to its classes."""
    clean = STRINGS.sub('""', COMMENTS.sub(" ", text))
    classes = [f"{package}.{m.group(1)}" for m in KT_CLASS.finditer(clean)]
    if not classes:
        classes = [f"{package}.{os.path.splitext(os.path.basename(package))[0]}Kt"]
    members = {}
    for m in KT_FUN.finditer(clean):
        members[m.group(1)] = "java.lang.Object"
    for kind, name, _type in KT_PROP.findall(clean):
        cap = name[:1].upper() + name[1:]
        members[name] = "java.lang.Object"
        members["get" + cap] = "java.lang.Object"
        members["is" + cap] = "boolean"
        if kind == "var":
            members["set" + cap] = "void"
    for name in classes:
        info = out.setdefault(name, {"s": None, "i": [], "m": {}, "f": {}, "src": True})
        info["m"].update({k: v for k, v in members.items() if k not in info["m"]})
        info["f"].update({k: "java.lang.Object" for k in members if not k.startswith(("get", "set", "is"))})
        info["loose"] = True


def index_sources(root, out):
    for top, _dirs, files in os.walk(root):
        if any(part in top for part in ("/jni", "\\jni", "build")):
            continue
        for name in files:
            if not name.endswith((".java", ".kt")):
                continue
            path = os.path.join(top, name)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            match = PACKAGE.search(text)
            if not match:
                continue
            package = match.group(1)
            if not package.startswith(("org.telegram", "com.exteragram", "de.robv")):
                continue
            if name.endswith(".java"):
                index_java_source(text, package, out)
            else:
                index_kotlin_source(text, package, out)


def _qualify(name, owner, index):
    """Resolves a simple or partly qualified type name used inside `owner` to a known class."""
    if not name or name in PRIMITIVES.values() or name.endswith("[]") or name in index:
        return name
    base = name.replace(".", "$")
    scope = owner
    while scope:
        candidate = f"{scope}${base}"
        if candidate in index:
            return candidate
        scope = scope.rsplit("$", 1)[0] if "$" in scope else None
    package = owner.split("$")[0].rsplit(".", 1)[0]
    for candidate in (f"{package}.{base}", f"java.lang.{base}"):
        if candidate in index:
            return candidate
    return name


def _resolve_all(index):
    for owner, info in index.items():
        if not info.get("src"):
            continue
        info["s"] = _qualify(info["s"], owner, index) if info["s"] else None
        info["i"] = [_qualify(x, owner, index) for x in info["i"]]
        for table in ("m", "f"):
            info[table] = {k: _qualify(v, owner, index) for k, v in info[table].items()}


def build(android_jar, exteragram_root):
    index = {}
    if android_jar and os.path.isfile(android_jar):
        index_android_jar(android_jar, index)
    src = os.path.join(exteragram_root, "TMessagesProj", "src")
    if os.path.isdir(src):
        index_sources(src, index)
    _resolve_all(index)
    for info in index.values():
        info.pop("src", None)
    print(f"java index: {len(index)} classes")
    return gzip.compress(json.dumps(index, separators=(",", ":")).encode(), compresslevel=9, mtime=0)


if __name__ == "__main__":
    import sys
    data = build(sys.argv[1], sys.argv[2])
    index = json.loads(gzip.decompress(data))
    for name in sys.argv[3:]:
        print(name, json.dumps(index.get(name), ensure_ascii=False)[:600])
