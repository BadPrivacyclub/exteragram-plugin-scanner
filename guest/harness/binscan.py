"""Analysis of compiled artifacts a plugin carries, writes or downloads: DEX, ELF libraries, archives.

Each artifact gets Detect It Easy detections (compiler, packer, protector, obfuscator), entropy and a
format-specific breakdown. For ELF: architecture, needed libraries, imported and exported symbols
(JNI entry points), per-section entropy, section names typical for packers, embedded URLs. For DEX:
the string/type/method tables from dexparse plus obfuscation heuristics. The findings become
events (bin.*) so that rules can correlate them with what the Python side did.
"""

import hashlib
import io
import json
import math
import os
import re
import struct
import subprocess
import zipfile
from collections import Counter

import dexparse

DIE_DIR = "/opt/die"
URL_RE = re.compile(rb"(?:https?|wss?)://[\x21-\x7e]{4,200}")
IP_RE = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?(?![\d.])")
MAX_ARTIFACT = 48 * 1024 * 1024
INTERESTING_IMPORTS = {
    "ptrace": "anti_debug", "prctl": "anti_debug", "inotify_add_watch": "anti_debug",
    "fork": "process", "vfork": "process", "execve": "process", "execl": "process", "execvp": "process",
    "system": "process", "popen": "process", "posix_spawn": "process", "kill": "process",
    "socket": "network", "connect": "network", "getaddrinfo": "network", "gethostbyname": "network",
    "send": "network", "sendto": "network", "recv": "network", "SSL_connect": "network", "curl_easy_perform": "network",
    "dlopen": "dynamic_loading", "dlsym": "dynamic_loading", "android_dlopen_ext": "dynamic_loading",
    "mprotect": "memory", "mmap": "memory", "__system_property_get": "device_info",
    "__android_log_print": "logging", "AAssetManager_open": "assets",
}
PACKER_SECTIONS = (".vmp", "vmp0", "vmp1", ".upx", "UPX0", "UPX1", ".jiagu", ".sec", ".enc", ".text_enc", ".bangcle",
                   ".ollvm", ".obf", ".packed", ".themida")


def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def kind_of(data):
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] == b"dex\n":
        return "dex"
    if data[:2] == b"PK":
        return "zip"
    return None


def run_die(path):
    """Detect It Easy detections for a file, as a list of 'type: name version (info)' strings."""
    if not os.path.isfile(f"{DIE_DIR}/diec"):
        return None, "diec is not available"
    if not os.path.isfile("/system/bin/linker64"):
        return None, "bionic runtime was not supplied with the job"
    env = {"LD_LIBRARY_PATH": f"{DIE_DIR}/lib:/system/lib64", "HOME": "/tmp", "TZ": "UTC"}
    try:
        result = subprocess.run([f"{DIE_DIR}/diec", "-j", "-d", "-u", "-D", f"{DIE_DIR}/db", path],
                                capture_output=True, text=True, timeout=90, cwd=DIE_DIR, env=env)
    except subprocess.TimeoutExpired:
        return None, "timeout"
    text = result.stdout
    start = text.find("{")
    if start < 0:
        return None, (result.stderr or "no output").strip()[-300:]
    try:
        data = json.loads(text[start:])
    except ValueError as e:
        return None, f"bad json: {e}"
    detects = []
    for block in data.get("detects", []):
        for value in block.get("values", []):
            if value.get("type") in (None, "", "Unknown"):
                continue
            detects.append({
                "filetype": block.get("filetype"), "type": value.get("type"), "name": value.get("name"),
                "version": value.get("version"), "info": value.get("info"), "string": value.get("string"),
            })
    return detects, None


class Elf:
    """Minimal ELF64/ELF32 little-endian reader: sections, dynamic table and dynamic symbols."""

    def __init__(self, data):
        self.data = data
        self.is64 = data[4] == 2
        self.machine = struct.unpack_from("<H", data, 18)[0]
        if self.is64:
            self.shoff = struct.unpack_from("<Q", data, 0x28)[0]
            self.shentsize, self.shnum, self.shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        else:
            self.shoff = struct.unpack_from("<I", data, 0x20)[0]
            self.shentsize, self.shnum, self.shstrndx = struct.unpack_from("<HHH", data, 0x2E)
        self.sections = []
        if self.shoff and self.shnum and self.shoff + self.shnum * self.shentsize <= len(data):
            for i in range(self.shnum):
                off = self.shoff + i * self.shentsize
                if self.is64:
                    name, stype, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from("<IIQQQQIIQQ", data, off)
                else:
                    name, stype, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from("<IIIIIIIIII", data, off)
                self.sections.append({"name_off": name, "type": stype, "flags": flags, "offset": offset, "size": size,
                                      "link": link, "entsize": entsize})
            names = self.sections[self.shstrndx] if self.shstrndx < len(self.sections) else None
            for s in self.sections:
                s["name"] = self._cstr(names["offset"] + s["name_off"]) if names else ""

    def _cstr(self, offset):
        if offset >= len(self.data):
            return ""
        end = self.data.find(b"\0", offset)
        return self.data[offset:end if end >= 0 else offset + 256].decode("utf-8", "replace")

    @property
    def arch(self):
        return {0xB7: "arm64", 0x28: "arm", 0x3E: "x86_64", 0x03: "x86"}.get(self.machine, f"0x{self.machine:x}")

    def needed(self):
        dynamic = next((s for s in self.sections if s["type"] == 6), None)
        if dynamic is None:
            return []
        strtab = self.sections[dynamic["link"]] if dynamic["link"] < len(self.sections) else None
        size = 16 if self.is64 else 8
        result = []
        for off in range(dynamic["offset"], dynamic["offset"] + dynamic["size"], size):
            tag, value = struct.unpack_from("<qQ" if self.is64 else "<iI", self.data, off)
            if tag == 0:
                break
            if tag == 1 and strtab:
                result.append(self._cstr(strtab["offset"] + value))
        return result

    def dynamic_symbols(self):
        """(imports, exports) of the dynamic symbol table."""
        dynsym = next((s for s in self.sections if s["type"] == 11), None)
        if dynsym is None or dynsym["link"] >= len(self.sections):
            return [], []
        strtab = self.sections[dynsym["link"]]
        entsize = dynsym["entsize"] or (24 if self.is64 else 16)
        imports, exports = [], []
        for off in range(dynsym["offset"] + entsize, dynsym["offset"] + dynsym["size"], entsize):
            if self.is64:
                name, info, _other, shndx, _value, _size = struct.unpack_from("<IBBHQQ", self.data, off)
            else:
                name, _value, _size, info, _other, shndx = struct.unpack_from("<IIIBBH", self.data, off)
            symbol = self._cstr(strtab["offset"] + name)
            if not symbol:
                continue
            (imports if shndx == 0 else exports).append(symbol)
        return imports, exports


def analyse_elf(data):
    elf = Elf(data)
    imports, exports = elf.dynamic_symbols()
    sections = []
    for s in elf.sections:
        if s["size"] and s["type"] != 8 and s["offset"] + s["size"] <= len(data) and s["name"]:
            sections.append({"name": s["name"], "size": s["size"],
                             "entropy": round(entropy(data[s["offset"]:s["offset"] + min(s["size"], 4 * 1024 * 1024)]), 2)})
    text = next((s for s in sections if s["name"] == ".text"), None)
    encrypted = [s["name"] for s in sections if s["size"] >= 4096 and s["entropy"] >= 7.6
                 and not s["name"].startswith((".gnu_debugdata", ".note"))]
    categories = sorted({INTERESTING_IMPORTS[i] for i in imports if i in INTERESTING_IMPORTS})
    return {
        "arch": elf.arch, "needed": elf.needed()[:40], "sections": sections[:40],
        "no_section_headers": not elf.sections,
        "packer_sections": sorted({s["name"] for s in sections if s["name"].lower() in {p.lower() for p in PACKER_SECTIONS}}),
        "text_entropy": text["entropy"] if text else None,
        "encrypted_sections": encrypted,
        "jni_onload": "JNI_OnLoad" in exports,
        "jni_exports": [e for e in exports if e.startswith("Java_")][:60],
        "exports_count": len(exports),
        "imports_interesting": sorted({i for i in imports if i in INTERESTING_IMPORTS}),
        "import_categories": categories,
        "urls": sorted({m.decode("ascii", "replace") for m in URL_RE.findall(data)})[:40],
        "ips": sorted({m.decode() for m in IP_RE.findall(data) if all(int(p) < 256 for p in m.split(b":")[0].split(b"."))})[:20],
    }


def analyse_dex(data):
    info, events = dexparse.summarize(data, "")
    try:
        parsed = dexparse.parse(data)
    except Exception:
        return info, events
    own = [t for t in parsed["types"] if t.startswith("L") and not t.startswith(dexparse.FRAMEWORK_PREFIXES)]
    short = [t for t in own if re.fullmatch(r"L(?:[a-z]{1,2}/)*[a-zA-Z]{1,2};", t) or re.search(r"/[a-zA-Z]{1,2};$", t)]
    strings = parsed["strings"]
    encoded = [s for s in strings if len(s) >= 24 and entropy(s.encode()) > 4.6 and " " not in s]
    reflection = [m for m in parsed["methods"] if m.startswith(("Ljava/lang/reflect/Method;->invoke", "Ljava/lang/Class;->forName",
                                                                "Ljava/lang/Class;->getDeclaredMethod"))]
    info.update({
        "obfuscated_names_ratio": round(len(short) / len(own), 2) if own else 0.0,
        "encoded_strings": len(encoded), "reflection_calls": len(reflection),
        "loads_native": any("Ljava/lang/System;->loadLibrary" in m or "Ljava/lang/System;->load" in m for m in parsed["methods"]),
    })
    return info, events


def archive_members(data, limit=200):
    out = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for member in archive.infolist()[:2000]:
                if member.is_dir() or member.file_size > MAX_ARTIFACT:
                    continue
                with archive.open(member) as f:
                    head = f.read(4)
                if kind_of(head) in ("elf", "dex") or member.filename.endswith((".so", ".dex", ".jar", ".apk")):
                    out.append((member.filename, archive.read(member)))
                if len(out) >= limit:
                    break
    except (zipfile.BadZipFile, OSError, RuntimeError):
        pass
    return out


def analyse_artifacts(candidates, workdir, use_die=True):
    """candidates: [(label, origin, bytes)]. Returns (reports, events)."""
    reports, events, seen = [], [], set()
    queue = list(candidates)
    while queue and len(reports) < 40:
        label, origin, data = queue.pop(0)
        kind = kind_of(data)
        if kind is None or len(data) > MAX_ARTIFACT:
            continue
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        report = {"label": label, "origin": origin, "kind": kind, "sha256": digest, "size": len(data),
                  "entropy": round(entropy(data[:8 * 1024 * 1024]), 2)}
        if kind == "zip":
            members = archive_members(data)
            report["members"] = [m[0] for m in members][:60]
            queue.extend((f"{label}!{name}", origin, content) for name, content in members)
        elif kind == "elf":
            try:
                report["elf"] = analyse_elf(data)
            except (struct.error, IndexError, ValueError) as e:
                report["elf_error"] = str(e)[:200]
        elif kind == "dex":
            dex_info, dex_events = analyse_dex(data)
            report["dex"] = dex_info
            for e in dex_events:
                e["artifact"] = label
            events.extend(dex_events)
        if use_die:
            path = os.path.join(workdir, f"artifact_{digest[:16]}")
            with open(path, "wb") as f:
                f.write(data)
            detects, error = run_die(path)
            os.remove(path)
            report["die"] = detects
            if error:
                report["die_error"] = error
        reports.append(report)
        events.extend(artifact_events(report))
    return reports, events


def artifact_events(report):
    label, kind = report["label"], report["kind"]
    out = [{"kind": "bin.artifact", "target": label, "type": kind, "origin": report["origin"], "entropy": report["entropy"]}]
    for d in report.get("die") or []:
        out.append({"kind": "bin.die", "target": d.get("string") or f"{d.get('type')}: {d.get('name')}",
                    "type": d.get("type"), "name": d.get("name"), "artifact": label, "artifact_kind": kind})
    elf = report.get("elf")
    if elf:
        for symbol in elf["imports_interesting"]:
            out.append({"kind": "bin.import", "target": symbol, "category": INTERESTING_IMPORTS.get(symbol), "artifact": label})
        if elf["jni_onload"] or elf["jni_exports"]:
            out.append({"kind": "bin.jni", "target": label, "exports": len(elf["jni_exports"]), "onload": elf["jni_onload"]})
        for url in elf["urls"] + elf["ips"]:
            out.append({"kind": "bin.string", "target": url, "artifact": label})
        packed = (elf["no_section_headers"] or elf["packer_sections"] or elf["encrypted_sections"]
                  or (elf["text_entropy"] or 0) > 7.4)
        if packed:
            out.append({"kind": "bin.packed", "target": label, "sections": elf["packer_sections"] + elf["encrypted_sections"],
                        "text_entropy": elf["text_entropy"], "no_sections": elf["no_section_headers"]})
    dex = report.get("dex")
    if dex:
        if dex.get("obfuscated_names_ratio", 0) >= 0.5 and dex.get("class_defs", 0) >= 5:
            out.append({"kind": "bin.obfuscated", "target": label, "ratio": dex["obfuscated_names_ratio"]})
        if dex.get("encoded_strings", 0) >= 20:
            out.append({"kind": "bin.encoded_strings", "target": label, "count": dex["encoded_strings"]})
        if dex.get("loads_native"):
            out.append({"kind": "bin.loads_native", "target": label})
    return out
