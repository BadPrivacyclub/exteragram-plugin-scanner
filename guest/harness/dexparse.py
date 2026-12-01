"""Minimal DEX reader: string table, type names and referenced methods."""

import hashlib
import re
import struct

URL_RE = re.compile(r"(?:https?|wss?)://[^\s\"'<>]{4,200}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b")
FRAMEWORK_PREFIXES = ("Landroid/", "Ljava/", "Ljavax/", "Lkotlin/", "Landroidx/", "Ldalvik/", "Lorg/json/",
                      "Lorg/telegram/", "Lcom/exteragram/", "Lde/robv/", "Lcom/chaquo/", "Lorg/xmlpull/")


def _uleb128(data, offset):
    result, shift = 0, 0
    while True:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result, offset
        shift += 7


def _mutf8(data, offset):
    _length, offset = _uleb128(data, offset)
    end = data.index(b"\0", offset)
    return data[offset:end].decode("utf-8", "replace")


def is_dex(data):
    return len(data) > 0x70 and data[:4] == b"dex\n"


def parse(data, max_strings=200000):
    if not is_dex(data):
        raise ValueError("not a dex file")
    (string_ids_size, string_ids_off, type_ids_size, type_ids_off, _proto_size, _proto_off, _field_size, _field_off,
     method_ids_size, method_ids_off, class_defs_size, _class_defs_off) = struct.unpack_from("<12I", data, 0x38)
    strings = []
    for i in range(min(string_ids_size, max_strings)):
        (off,) = struct.unpack_from("<I", data, string_ids_off + i * 4)
        try:
            strings.append(_mutf8(data, off))
        except (IndexError, ValueError):
            strings.append("")
    types = []
    for i in range(type_ids_size):
        (idx,) = struct.unpack_from("<I", data, type_ids_off + i * 4)
        types.append(strings[idx] if idx < len(strings) else "?")
    methods = []
    for i in range(method_ids_size):
        class_idx, _proto_idx, name_idx = struct.unpack_from("<HHI", data, method_ids_off + i * 8)
        owner = types[class_idx] if class_idx < len(types) else "?"
        name = strings[name_idx] if name_idx < len(strings) else "?"
        methods.append(f"{owner}->{name}")
    return {"strings": strings, "types": types, "methods": methods, "class_defs": class_defs_size}


def summarize(data, label):
    info = {"label": label, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    try:
        parsed = parse(data)
    except Exception as e:
        info["error"] = str(e)[:200]
        return info, []
    own_types = [t for t in parsed["types"] if t.startswith("L") and not t.startswith(FRAMEWORK_PREFIXES)]
    urls = sorted({m.group(0) for s in parsed["strings"] for m in URL_RE.finditer(s)})
    ips = sorted({m.group(0) for s in parsed["strings"] for m in IP_RE.finditer(s) if not s.startswith("L")})
    external = sorted({m for m in parsed["methods"] if m.startswith(FRAMEWORK_PREFIXES)})
    info.update({
        "class_defs": parsed["class_defs"], "own_classes": own_types[:80], "urls": urls[:60], "ips": ips[:30],
        "framework_calls": len(external), "strings": len(parsed["strings"]),
    })
    events = [{"kind": "dex.method", "target": m, "dex": info["sha256"][:12]} for m in external[:4000]]
    events += [{"kind": "dex.string", "target": u, "dex": info["sha256"][:12]} for u in urls + ips]
    return info, events
