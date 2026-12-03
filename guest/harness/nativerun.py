"""Runs Android native libraries inside the guest and compares their memory with the file on disk.

The library is loaded by plugscope-native (built with the NDK) through the phone's bionic linker as the
app user, so its network traffic goes to the sinkhole like the plugin's own. Dependencies that are not
part of the bionic runtime or the plugin are replaced by generated stub libraries exporting the symbols
the library imports. After the constructors and after JNI_OnLoad the runner dumps the library's
mappings and new anonymous executable regions; bytes that differ from the file outside relocation
targets were written by the library itself, which is how packers decrypt their code. The patched image
is analysed again as a child artifact.
"""

import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
from collections import Counter

RUNNER = "/opt/plugscope-bin/plugscope-native"
SYSTEM_LIBS = "/system/lib64"
RELOCATED_SECTIONS = (".got", ".got.plt", ".data", ".data.rel.ro", ".init_array", ".fini_array", ".dynamic", ".bss",
                      ".tbss", ".tdata", ".preinit_array", ".relro_padding")
URL_RE = re.compile(rb"(?:https?|wss?)://[\x21-\x7e]{4,200}")
IP_RE = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?(?![\d.])")
INTERESTING_SYSCALLS = ("connect", "openat", "execve", "memfd_create", "mprotect", "ptrace", "prctl", "socket",
                        "inotify_add_watch", "kill", "clone", "clone3", "unlinkat", "renameat")


def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def available():
    return os.path.isfile(RUNNER) and os.path.isfile("/system/bin/linker64")


def make_stub(soname, functions, objects):
    """A minimal aarch64 shared object exporting the given names; functions return 0, objects are zeroed."""
    page = 0x10000
    names = [soname] + functions + objects
    dynstr = b"\0" + b"".join(n.encode() + b"\0" for n in names)
    offsets, pos = {}, 1
    for n in names:
        offsets[n] = pos
        pos += len(n.encode()) + 1
    symbols = functions + objects
    nsyms = len(symbols) + 1
    nbucket = max(1, nsyms // 2)
    ehdr_size, phdr_size, nphdr = 64, 56, 3
    dynsym_off = ehdr_size + phdr_size * nphdr
    dynsym_size = 24 * nsyms
    dynstr_off = dynsym_off + dynsym_size
    hash_off = (dynstr_off + len(dynstr) + 7) & ~7
    hash_size = 4 * (2 + nbucket + nsyms)
    text_off = (hash_off + hash_size + 15) & ~15
    text = struct.pack("<II", 0xD2800000, 0xD65F03C0)  # mov x0, #0; ret
    rx_end = text_off + len(text)
    data_off = page
    dynamic_entries = 7
    dynamic_size = 16 * dynamic_entries
    objects_off = data_off + dynamic_size
    object_size = 256
    rw_end = objects_off + object_size * len(objects)
    shstr = b"\0.dynsym\0.dynstr\0.hash\0.text\0.dynamic\0.data\0.shstrtab\0"
    shstr_off = rw_end
    shdr_off = (shstr_off + len(shstr) + 7) & ~7
    nsh = 8

    out = bytearray(shdr_off + 64 * nsh)
    struct.pack_into("<4sBBBBB7xHHIQQQIHHHHHH", out, 0, b"\x7fELF", 2, 1, 1, 0, 0, 3, 0xB7, 1, 0, ehdr_size,
                     shdr_off, 0, ehdr_size, phdr_size, nphdr, 64, nsh, nsh - 1)
    struct.pack_into("<IIQQQQQQ", out, ehdr_size, 1, 5, 0, 0, 0, rx_end, rx_end, page)
    struct.pack_into("<IIQQQQQQ", out, ehdr_size + phdr_size, 1, 6, data_off, data_off, data_off,
                     rw_end - data_off, rw_end - data_off, page)
    struct.pack_into("<IIQQQQQQ", out, ehdr_size + 2 * phdr_size, 2, 6, data_off, data_off, data_off,
                     dynamic_size, dynamic_size, 8)
    for i, name in enumerate(symbols, start=1):
        if name in objects:
            value, info, size, shndx = objects_off + object_size * objects.index(name), 0x11, object_size, 6
        else:
            value, info, size, shndx = text_off, 0x12, len(text), 4
        struct.pack_into("<IBBHQQ", out, dynsym_off + 24 * i, offsets[name], info, 0, shndx, value, size)
    out[dynstr_off:dynstr_off + len(dynstr)] = dynstr

    def elf_hash(name):
        h = 0
        for c in name.encode():
            h = ((h << 4) + c) & 0xFFFFFFFF
            g = h & 0xF0000000
            if g:
                h ^= g >> 24
            h &= ~g & 0xFFFFFFFF
        return h

    buckets, chains = [0] * nbucket, [0] * nsyms
    for i, name in enumerate(symbols, start=1):
        b = elf_hash(name) % nbucket
        chains[i], buckets[b] = buckets[b], i
    struct.pack_into(f"<II{nbucket}I{nsyms}I", out, hash_off, nbucket, nsyms, *buckets, *chains)
    out[text_off:text_off + len(text)] = text
    dyn = [(4, hash_off), (5, dynstr_off), (6, dynsym_off), (10, len(dynstr)), (11, 24), (14, offsets[soname]), (0, 0)]
    for i, (tag, val) in enumerate(dyn):
        struct.pack_into("<qQ", out, data_off + 16 * i, tag, val)
    out[shstr_off:shstr_off + len(shstr)] = shstr

    def sh(index, name, stype, flags, addr, offset, size, link=0, info=0, align=1, entsize=0):
        struct.pack_into("<IIQQQQIIQQ", out, shdr_off + 64 * index, shstr.index(name.encode() + b"\0"), stype, flags,
                         addr, offset, size, link, info, align, entsize)

    sh(1, ".dynsym", 11, 2, dynsym_off, dynsym_off, dynsym_size, link=2, info=1, align=8, entsize=24)
    sh(2, ".dynstr", 3, 2, dynstr_off, dynstr_off, len(dynstr))
    sh(3, ".hash", 5, 2, hash_off, hash_off, hash_size, link=1, align=8, entsize=4)
    sh(4, ".text", 1, 6, text_off, text_off, len(text), align=16)
    sh(5, ".dynamic", 6, 3, data_off, data_off, dynamic_size, link=2, align=8, entsize=16)
    sh(6, ".data", 1, 3, objects_off, objects_off, object_size * len(objects), align=8)
    sh(7, ".shstrtab", 3, 0, 0, shstr_off, len(shstr))
    return bytes(out)


def undefined_symbols(elf):
    """Undefined dynamic symbols with their type (function or object)."""
    dynsym = next((s for s in elf.sections if s["type"] == 11), None)
    if dynsym is None or dynsym["link"] >= len(elf.sections):
        return {}
    strtab = elf.sections[dynsym["link"]]
    entsize = dynsym["entsize"] or 24
    out = {}
    for off in range(dynsym["offset"] + entsize, dynsym["offset"] + dynsym["size"], entsize):
        name, info, _other, shndx, _value, _size = struct.unpack_from("<IBBHQQ", elf.data, off)
        if shndx == 0 and info >> 4 != 0:
            symbol = elf._cstr(strtab["offset"] + name)
            if symbol:
                out[symbol] = "object" if info & 0xF == 1 else "function"
    return out


class Workspace:
    """A directory with the library, its sibling libraries from the same package and generated stubs."""

    def __init__(self, Elf, root):
        self.Elf = Elf
        self.root = root
        self.system_exports = None

    def exports_of_system(self):
        if self.system_exports is None:
            self.system_exports = set()
            for name in os.listdir(SYSTEM_LIBS) if os.path.isdir(SYSTEM_LIBS) else []:
                try:
                    with open(os.path.join(SYSTEM_LIBS, name), "rb") as f:
                        self.system_exports.update(self.Elf(f.read()).dynamic_symbols()[1])
                except Exception:
                    pass
        return self.system_exports

    def prepare(self, data, name, siblings):
        workdir = tempfile.mkdtemp(prefix="native_", dir=self.root)
        os.chmod(workdir, 0o755)
        libs = {name: data}
        libs.update({k: v for k, v in siblings.items() if k != name})
        provided = set(self.exports_of_system())
        parsed = {}
        for lib_name, lib_data in libs.items():
            with open(os.path.join(workdir, lib_name), "wb") as f:
                f.write(lib_data)
            try:
                parsed[lib_name] = self.Elf(lib_data)
                provided.update(parsed[lib_name].dynamic_symbols()[1])
            except Exception:
                pass
        stubs = []
        system = set(os.listdir(SYSTEM_LIBS)) if os.path.isdir(SYSTEM_LIBS) else set()
        missing = sorted({n for elf in parsed.values() for n in elf.needed() if n not in libs and n not in system})
        if missing:
            needed = {}
            for elf in parsed.values():
                for sym, kind in undefined_symbols(elf).items():
                    if sym not in provided:
                        needed[sym] = kind
            functions = sorted(s for s, k in needed.items() if k == "function")
            objects = sorted(s for s, k in needed.items() if k == "object")
            for i, soname in enumerate(missing):
                # The first stub carries every unresolved symbol, the others only satisfy DT_NEEDED.
                stub = make_stub(soname, functions if i == 0 else [], objects if i == 0 else [])
                with open(os.path.join(workdir, soname), "wb") as f:
                    f.write(stub)
                stubs.append(soname)
        for entry in os.listdir(workdir):
            os.chmod(os.path.join(workdir, entry), 0o755)
        return workdir, stubs


def parse_events(text, limit=6000):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
        if len(out) >= limit:
            break
    return out


def changed_ranges(file_data, mem, file_offset, excluded, block=256):
    """File ranges whose bytes differ in memory, ignoring bytes inside excluded (relocated) ranges."""
    out = []
    current = None
    for i in range(0, len(mem), block):
        a = mem[i:i + block]
        b = file_data[file_offset + i:file_offset + i + len(a)]
        b = b + b"\0" * (len(a) - len(b))
        if a == b:
            continue
        start = file_offset + i
        diff = [start + j for j in range(len(a)) if a[j] != b[j]
                and not any(lo <= start + j < hi for lo, hi in excluded)]
        if not diff:
            continue
        lo, hi = diff[0], diff[-1] + 1
        if current and lo - current[1] <= block:
            current[1] = hi
        else:
            current = [lo, hi]
            out.append(current)
    return [tuple(r) for r in out]


def compare_maps(file_data, elf, maps, stage):
    """Ranges of the library rewritten in memory at the given stage, and the patched image."""
    # Relocated data, NOBITS areas and sections that are not loaded can legitimately differ from the file.
    excluded = [(s["offset"], s["offset"] + s["size"]) for s in elf.sections
                if s["name"] in RELOCATED_SECTIONS or s["type"] == 8 or not s["flags"] & 2]
    alloc_end = max((s["offset"] + s["size"] for s in elf.sections if s["flags"] & 2 and s["type"] != 8), default=0)
    if alloc_end:
        excluded.append((alloc_end, len(file_data) + (1 << 20)))
    patched = bytearray(file_data)
    regions = []
    for m in maps:
        if m.get("stage") != stage or "w" in m["perms"] or not m.get("path") or not os.path.isfile(m["file"]):
            continue
        with open(m["file"], "rb") as f:
            mem = f.read()
        for lo, hi in changed_ranges(file_data, mem, m["offset"], excluded):
            hi = min(hi, len(file_data))
            if hi <= lo:
                continue
            new = mem[lo - m["offset"]:hi - m["offset"]]
            regions.append({"offset": lo, "size": hi - lo, "perms": m["perms"],
                            "entropy_file": round(entropy(file_data[lo:hi]), 2), "entropy_memory": round(entropy(new), 2)})
            patched[lo:hi] = new
    return regions, bytes(patched)


def strace_events(path):
    out = []
    if not os.path.exists(path):
        return out
    seen = set()
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(r"^\d+\s+[\d:.]+\s+(\w+)\((.*)$", line)
            if not m or m.group(1) not in INTERESTING_SYSCALLS:
                continue
            call, rest = m.group(1), m.group(2)[:240]
            if call == "openat" and ("/system/" in rest or "/proc/self/maps" in rest or "/tmp/ps/native_" in rest):
                continue
            if call == "mprotect" and "PROT_EXEC" not in rest:
                continue
            key = (call, rest[:120])
            if key in seen:
                continue
            seen.add(key)
            out.append({"syscall": call, "args": rest})
            if len(out) >= 200:
                break
    return out


def run(data, label, siblings, Elf, workroot, exports, demote, timeout=25):
    """Loads one library; returns (report, events, child_artifacts)."""
    if not available():
        return {"skipped": "native runner or bionic runtime missing"}, [], []
    name = os.path.basename(label.split("!")[-1].split(":")[-1]) or "lib.so"
    if not name.endswith(".so"):
        name += ".so"
    # The runner works as the app user, so its files live outside the supervisor's private directory.
    workroot = "/tmp/psn"
    os.makedirs(workroot, exist_ok=True)
    os.chmod(workroot, 0o755)
    ws = Workspace(Elf, workroot)
    workdir, stubs = ws.prepare(data, name, siblings)
    dumps = os.path.join(workdir, "dumps")
    os.makedirs(dumps, mode=0o777)
    os.chmod(dumps, 0o777)
    env = {"LD_LIBRARY_PATH": f"{workdir}:{SYSTEM_LIBS}", "ANDROID_ROOT": "/system", "ANDROID_DATA": "/data",
           "HOME": "/data/user/0/com.exteragram.messenger/files", "TMPDIR": "/data/user/0/com.exteragram.messenger/cache"}
    cmd = [RUNNER, os.path.join(workdir, name), dumps] + list(exports)[:40]
    report = {"stubs": stubs}
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env, preexec_fn=demote, cwd=workdir)
        output, code = result.stdout.decode("utf-8", "replace"), result.returncode
        report["stderr"] = result.stderr.decode("utf-8", "replace")[-600:]
    except subprocess.TimeoutExpired as e:
        output, code = (e.stdout or b"").decode("utf-8", "replace"), "timeout"
    report["exit"] = code
    runner_events = parse_events(output)
    # A second run under strace records the system calls; the first run stays untraced for anti-debug checks.
    strace_bin = shutil.which("strace")
    if strace_bin:
        log = os.path.join(workdir, "strace.log")
        try:
            subprocess.run([strace_bin, "-f", "-qq", "-tt", "-s", "160", "-o", log] + cmd[:2] + [os.path.join(workdir, "dumps2")],
                           capture_output=True, timeout=timeout, env=env, preexec_fn=demote, cwd=workdir)
        except subprocess.TimeoutExpired:
            pass
        report["syscalls"] = strace_events(log)
    elf = Elf(data)
    maps = [e for e in runner_events if e.get("ev") == "map"]
    load = next((e for e in runner_events if e.get("ev") == "dlopen"), {})
    report["loaded"] = bool(load.get("ok"))
    if load.get("error"):
        report["load_error"] = load["error"][:500]
    jni = [e for e in runner_events if e.get("ev") == "jni"]
    report["jni_calls"] = [{k: e[k] for k in ("stage", "fn", "a", "b", "c") if k in e} for e in jni[:300]]
    report["registered_natives"] = [{k: e.get(k) for k in ("class", "name", "sig", "offset")}
                                    for e in runner_events if e.get("ev") == "register_native"][:80]
    report["crashes"] = [e for e in runner_events if e.get("ev") == "crash"][:5]
    report["calls"] = [e for e in runner_events if e.get("ev") in ("call", "call_done")][:80]
    report["onload"] = next((e.get("result") for e in runner_events if e.get("ev") == "onload"), None)
    strings = sorted({e["c"] for e in jni if e.get("fn") in ("NewStringUTF", "NewString", "ThrowNew", "FatalError") and e.get("c")})
    report["created_strings"] = strings[:200]
    classes = sorted({e["a"] for e in jni if e.get("fn") == "FindClass" and e.get("a")})
    report["classes"] = classes[:120]
    children, events = [], []
    for stage in ("init", "onload"):
        regions, patched = compare_maps(data, elf, maps, stage)
        big = [r for r in regions if r["size"] >= 512]
        if big:
            report.setdefault("decrypted", []).append({"stage": stage, "regions": big[:20], "bytes": sum(r["size"] for r in big)})
            children.append((f"{label}#unpacked-{stage}", "memory_unpacked", patched, label))
            events.append({"kind": "native.decrypted", "target": label, "stage": stage, "bytes": sum(r["size"] for r in big),
                           "entropy_before": max(r["entropy_file"] for r in big), "entropy_after": min(r["entropy_memory"] for r in big)})
            break
    anon = [m for m in maps if not m.get("path") or "memfd" in m.get("path", "") or "[anon" in m.get("path", "")]
    for m in anon[:10]:
        try:
            with open(m["file"], "rb") as f:
                blob = f.read()
        except OSError:
            continue
        info = {"size": len(blob), "perms": m["perms"], "path": m.get("path"), "entropy": round(entropy(blob), 2)}
        report.setdefault("anonymous_code", []).append(info)
        events.append({"kind": "native.anon_exec", "target": label, "size": len(blob), "path": m.get("path")})
        if blob[:4] in (b"\x7fELF", b"dex\n"):
            children.append((f"{label}#memory-{m['start']:x}", "memory_region", blob, label))
        for u in sorted({x.decode("ascii", "replace") for x in URL_RE.findall(blob)})[:20]:
            events.append({"kind": "bin.string", "target": u, "artifact": label})
    for blob in [e for e in runner_events if e.get("ev") == "blob"][:10]:
        try:
            with open(blob["file"], "rb") as f:
                content = f.read()
        except OSError:
            continue
        children.append((f"{label}#{blob['kind']}", "memory_" + blob["kind"], content, label))
        report.setdefault("blobs", []).append({"kind": blob["kind"], "size": len(content), "head": content[:16].hex(),
                                               "entropy": round(entropy(content[:1 << 20]), 2)})
        events.append({"kind": "native.blob", "target": label, "type": blob["kind"], "size": len(content)})
    events.append({"kind": "native.run", "target": label, "loaded": report["loaded"], "stubs": len(stubs),
                   "exit": code, "jni_calls": len(jni)})
    if not report["loaded"]:
        events.append({"kind": "native.load_failed", "target": label, "error": report.get("load_error", "")[:200]})
    for c in classes:
        events.append({"kind": "native.find_class", "target": c, "artifact": label})
    for e in jni:
        if e.get("fn") in ("GetMethodID", "GetStaticMethodID"):
            events.append({"kind": "native.method", "target": f"{e.get('a', '?')}->{e.get('b', '?')}", "artifact": label})
    for s in strings:
        events.append({"kind": "native.string", "target": s[:300], "artifact": label})
        for u in URL_RE.findall(s.encode("utf-8", "replace")) + IP_RE.findall(s.encode("utf-8", "replace")):
            events.append({"kind": "bin.string", "target": u.decode("ascii", "replace"), "artifact": label})
    for n in report["registered_natives"]:
        events.append({"kind": "native.register", "target": f"{n['class']}.{n['name']}{n['sig']}", "artifact": label})
    for c in report["crashes"]:
        events.append({"kind": "native.crash", "target": label, "stage": c.get("stage"), "signal": c.get("signal")})
    for s in report.get("syscalls", []):
        if s["syscall"] in ("ptrace", "inotify_add_watch", "execve", "memfd_create", "connect") or (
                s["syscall"] == "openat" and re.search(r"/proc/self/(status|maps)|/proc/\d+/|TracerPid|frida", s["args"])):
            events.append({"kind": "native.syscall", "target": f"{s['syscall']} {s['args'][:160]}", "artifact": label})
    shutil.rmtree(workdir, ignore_errors=True)
    return report, events, children
