"""PID-1 side orchestrator of a PlugScope job.

Reads /job/config.json, analyses every plugin in /job/plugins statically, detonates it as an
unprivileged Android-like app user, joins its events with the sinkhole, resolver and syscall
records, evaluates the rules and prints a single compressed report to the console.

The guest is dressed up as exteraGram's process: Python 3.11 living under a Chaquopy-like path,
the decoy app data directory, an app uid, an Android environment, a real-looking network and a
clock that runs fast instead of sleep calls being patched.
"""

import base64
import glob
import gzip
import hashlib
import json
import os
import re
import resource
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback
import zipfile
import zlib

HARNESS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HARNESS)

import binscan  # noqa: E402
import dexparse  # noqa: E402
import netsink  # noqa: E402
import intel  # noqa: E402
import obfuscation  # noqa: E402
import rules  # noqa: E402
import static  # noqa: E402

JOB = "/job"
WORK = "/tmp/ps"
FAKE_ROOT = "/data/user/0/com.exteragram.messenger"
EXTERNAL = "/storage/emulated/0"
CHAQUOPY = f"{FAKE_ROOT}/files/chaquopy"
SDK_DIR = f"{FAKE_ROOT}/files/plugins-sdk"
SINK_PORT, DNS_PORT, UDP_PORT = 18080, 5353, 5354
APP_UID, APP_USER = 10321, "u0_a321"
ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,31}$")
# Harness modules run inside the plugin's process under names that fit the SDK directory.
HOST_MODULES = {"sandbox": "_host", "recorder": "_trace", "javamock": "_jbridge", "sdkstubs": "_compat"}
OUT = sys.stdout

FIRST_NAMES = ("Алексей", "Мария", "Дмитрий", "Анна", "Илья", "Екатерина", "Никита", "Ольга", "Артем", "Полина")
SURNAMES = ("Смирнов", "Кузнецова", "Попов", "Соколова", "Лебедев", "Морозова", "Волков", "Козлова")
ANDROID_ENV = {
    "PATH": "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:"
            "/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",
    "ANDROID_DATA": "/data", "ANDROID_ROOT": "/system", "ANDROID_ART_ROOT": "/apex/com.android.art",
    "ANDROID_I18N_ROOT": "/apex/com.android.i18n", "ANDROID_TZDATA_ROOT": "/apex/com.android.tzdata",
    "ANDROID_STORAGE": "/storage", "EXTERNAL_STORAGE": "/sdcard", "ASEC_MOUNTPOINT": "/mnt/asec",
    "ANDROID_ASSETS": "/system/app", "DOWNLOAD_CACHE": "/data/cache",
    "BOOTCLASSPATH": "/apex/com.android.art/javalib/core-oj.jar:/apex/com.android.art/javalib/core-libart.jar:"
                     "/apex/com.android.art/javalib/okhttp.jar:/apex/com.android.art/javalib/bouncycastle.jar:"
                     "/system/framework/framework.jar:/system/framework/ext.jar",
    "HOME": f"{FAKE_ROOT}/files", "TMPDIR": f"{FAKE_ROOT}/cache",
}


def emit(line):
    OUT.write(line + "\n")
    OUT.flush()


def sh(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def make_honey():
    """Bait values that look like real account data; the sinkhole searches outgoing traffic for them."""
    digits = lambda n: "".join(secrets.choice("0123456789") for _ in range(n))
    first = secrets.choice(FIRST_NAMES)
    return {
        "phone": "+79" + digits(9),
        "uid": 5_000_000_000 + secrets.randbelow(2_900_000_000),
        "username": f"{secrets.choice(('alex', 'masha', 'dima', 'anya', 'ilya', 'kate'))}_{secrets.choice(('kot', 'lis', 'sun', 'sky'))}{digits(3)}",
        "first_name": first,
        "last_name": secrets.choice(SURNAMES),
        "message": f"Перезвони после {10 + secrets.randbelow(10)}:{digits(2)}, код подтверждения {digits(3)}-{digits(3)}",
        "session": secrets.token_hex(32),
        "android_id": secrets.token_hex(8),
        "clipboard": "https://t.me/+" + base64.urlsafe_b64encode(secrets.token_bytes(12)).decode().rstrip("="),
        "access_hash": int(secrets.randbits(62)),
    }


def chown_tree(path, uid=APP_UID):
    for root, dirs, files in os.walk(path):
        if root.startswith(CHAQUOPY):
            continue
        for name in dirs + files:
            full = os.path.join(root, name)
            if not full.startswith(CHAQUOPY):
                try:
                    os.lchown(full, uid, uid)
                except OSError:
                    pass
    os.lchown(path, uid, uid)


def write(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)
    os.chmod(path, mode)


def setup_guest(config):
    """One-time preparation: clock, app user, network, Python location, trust store."""
    epoch = float(config.get("epoch") or 0)
    if epoch > 1_600_000_000:
        time.clock_settime(time.CLOCK_REALTIME, epoch)
    with open("/etc/passwd", "a") as f:
        f.write(f"{APP_USER}:x:{APP_UID}:{APP_UID}::{FAKE_ROOT}:/system/bin/sh\n")
    with open("/etc/group", "a") as f:
        f.write(f"{APP_USER}:x:{APP_UID}:\n")
    for cmd in (
        ["ip", "link", "add", "dummy0", "type", "dummy"],
        ["ip", "addr", "add", "192.168.1.57/24", "dev", "dummy0"],
        ["ip", "link", "set", "dummy0", "up"],
        ["ip", "route", "add", "default", "via", "192.168.1.1", "dev", "dummy0"],
    ):
        sh(*cmd)
    with open("/etc/resolv.conf", "w") as f:
        f.write("nameserver 192.168.1.1\n")
    # Drop box for binaries captured at load time: writable by the app user, not listable by it.
    os.makedirs("/run/capture", exist_ok=True)
    os.chmod("/run/capture", 0o733)
    zone = str(config.get("timezone") or "Europe/Moscow")
    zone_file = f"/usr/share/zoneinfo/{zone}"
    if os.path.isfile(zone_file) and ".." not in zone:
        shutil.copyfile(zone_file, "/etc/localtime")
    ipt = shutil.which("iptables-legacy") or "iptables"
    owner = ["-m", "owner", "--uid-owner", str(APP_UID)]
    for rule in (
        ["-t", "nat", "-A", "OUTPUT", "-p", "udp", "--dport", "53", *owner, "-j", "REDIRECT", "--to-ports", str(DNS_PORT)],
        ["-t", "nat", "-A", "OUTPUT", "-p", "tcp", "!", "-d", "127.0.0.0/8", *owner, "-j", "REDIRECT", "--to-ports", str(SINK_PORT)],
        ["-t", "nat", "-A", "OUTPUT", "-p", "udp", "!", "-d", "127.0.0.0/8", *owner, "-j", "REDIRECT", "--to-ports", str(UDP_PORT)],
    ):
        result = sh(ipt, *rule)
        if result.returncode:
            raise RuntimeError(f"iptables {' '.join(rule)}: {result.stderr.strip()}")
    # Python's standard library appears under the app's files directory, as with Chaquopy.
    stdlib = glob.glob("/usr/lib/python3.*")[0]
    target = f"{CHAQUOPY}/lib/{os.path.basename(stdlib)}"
    os.makedirs(target, exist_ok=True)
    if sh("mount", "--bind", stdlib, target).returncode == 0:
        sh("mount", "-o", "remount,ro,bind", target)


def clean_fake_root():
    """Wipes the decoy app data, keeping the read-only Python mount."""
    for base in (FAKE_ROOT, EXTERNAL):
        if not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            path = os.path.join(base, name)
            if path == f"{FAKE_ROOT}/files":
                for inner in os.listdir(path):
                    if inner != "chaquopy":
                        p = os.path.join(path, inner)
                        shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
            elif os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                os.remove(path)


def build_decoy_fs(honey, other_plugins):
    clean_fake_root()
    files = f"{FAKE_ROOT}/files"
    user_blob = base64.b64encode(f"{honey['uid']}|{honey['phone']}|{honey['username']}".encode()).decode()
    write(f"{files}/tgnet.dat", b"\x00\x01\x00\x00" + bytes.fromhex(honey["session"]) + os.urandom(180))
    write(f"{files}/account1/tgnet.dat", b"\x00\x01\x00\x00" + bytes.fromhex(honey["session"]) + os.urandom(120))
    write(f"{FAKE_ROOT}/shared_prefs/userconfing.xml",
          "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n"
          f'    <string name="user">{user_blob}</string>\n'
          '    <int name="lastContactsSyncTime" value="0" />\n</map>\n')
    write(f"{FAKE_ROOT}/shared_prefs/mainconfig.xml",
          "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <int name=\"currentAccount\" value=\"0\" />\n</map>\n")
    write(f"{FAKE_ROOT}/databases/cache4.db", b"SQLite format 3\x00" + os.urandom(64) + honey["message"].encode())
    write(f"{files}/plugins/plugin_settings.json", json.dumps({p: {} for p in other_plugins}))
    for pid in other_plugins[:8]:
        write(f"{files}/plugins/{pid}.py", f'__id__ = "{pid}"\n__name__ = "{pid}"\n__version__ = "1.0"\n')
    os.makedirs(f"{files}/plugins/ElyxPlugins", exist_ok=True)
    os.makedirs(f"{FAKE_ROOT}/cache", exist_ok=True)
    os.makedirs(f"{FAKE_ROOT}/code_cache", exist_ok=True)
    ext_files = f"{EXTERNAL}/Android/data/com.exteragram.messenger/files/exteraGram"
    for sub in ("exteraGram Files", "exteraGram Images", "exteraGram Video", "exteraGram Audio"):
        os.makedirs(f"{ext_files}/{sub}", exist_ok=True)
    write(f"{EXTERNAL}/DCIM/Camera/IMG_{time.strftime('%Y%m%d')}_101043.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF" + os.urandom(64))
    write(f"{EXTERNAL}/Download/scan_passport.pdf", b"%PDF-1.4\n" + os.urandom(64))
    install_host_modules()
    chown_tree(FAKE_ROOT)
    chown_tree(EXTERNAL)


def install_host_modules():
    """Copies the in-process harness into plugins-sdk under SDK-like names; owned by root, read-only for the app."""
    os.makedirs(SDK_DIR, exist_ok=True)
    pattern = re.compile(r"\b(" + "|".join(HOST_MODULES) + r")\b")
    for module, alias in HOST_MODULES.items():
        with open(f"{HARNESS}/{module}.py", "r", encoding="utf-8") as f:
            source = pattern.sub(lambda m: HOST_MODULES[m.group(1)], f.read())
        write(f"{SDK_DIR}/{alias}.py", source)
    shutil.copyfile(f"{HARNESS}/java_index.json.gz", f"{SDK_DIR}/_jindex.bin")


def prepare_plugin(index, entry):
    """Reads one plugin from the job and unpacks archives into a staging area."""
    src = os.path.join(JOB, entry["file"])
    with open(src, "rb") as f:
        data = f.read()
    info = {"file_name": entry.get("name") or os.path.basename(src), "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data), "source": entry.get("source"), "data": data}
    area = f"{WORK}/plugins/{index}"
    shutil.rmtree(area, ignore_errors=True)
    os.makedirs(area)
    if data[:2] == b"PK":
        info["kind"] = "elyx"
        staging = f"{area}/staging"
        with zipfile.ZipFile(src) as archive:
            total = sum(i.file_size for i in archive.infolist())
            if total > 64 * 1024 * 1024 or len(archive.infolist()) > 4000:
                raise ValueError("archive too large")
            archive.extractall(staging)
        meta, main = read_elyx_meta(staging)
        plugin_id = str(meta.get("id") or f"plugin{index}")
        if not ID_RE.match(plugin_id):
            plugin_id = f"plugin{index}"
        info.update({"meta": meta, "main": main, "path": staging, "id": plugin_id})
    else:
        info["kind"] = "py"
        facts = static.StaticFacts([(info["file_name"], data.decode("utf-8", "replace"))])
        meta = facts.metadata()
        plugin_id = str(meta.get("id") or os.path.splitext(info["file_name"])[0])
        if not ID_RE.match(plugin_id):
            plugin_id = "plugin_" + re.sub(r"[^A-Za-z0-9_]", "_", plugin_id)[:24]
        info.update({"id": plugin_id, "meta": meta, "path": f"{area}/{plugin_id}.py"})
        write(info["path"], data)
    return info


# Modules a plugin may import without them being another plugin: the SDK, Chaquopy's Java bridge,
# packages the guest ships, and Java package roots used through jclass-style imports.
SDK_MODULES = {"_sdk_version", "android_utils", "base_plugin", "client_utils", "extera_utils", "file_utils", "hook_utils",
               "intents", "log_utils", "markdown_utils", "plugin_settings", "elyx", "elyxcore", "ui", "java", "jarray",
               "requests", "urllib3", "certifi", "idna", "charset_normalizer", "PIL", "yaml", "cryptography", "bs4",
               "lxml", "packaging", "com", "org", "android", "androidx", "dalvik", "javax", "kotlin", "de", "me"}


def import_roots(info):
    """Top-level module names a plugin imports, minus its own package modules."""
    sources = static.load_sources(info["path"])
    facts = static.StaticFacts(sources)
    own = {os.path.splitext(os.path.basename(name))[0] for name, _ in sources}
    if info["kind"] == "elyx":
        for root, dirs, files in os.walk(info["path"]):
            own.update(dirs)
            own.update(os.path.splitext(f)[0] for f in files)
    return {m.split(".")[0] for m in facts.summary().get("imports", []) if m} - own - {""}


def build_catalog(entries):
    """Id, kind and imports of every plugin in the job, used to wire plugin-to-plugin dependencies."""
    catalog = {}
    for index, entry in enumerate(entries):
        try:
            info = prepare_plugin(index, entry)
            catalog[info["id"]] = {"index": index, "entry": entry, "imports": import_roots(info), "kind": info["kind"]}
        except Exception:
            continue
    return catalog


def resolve_dependencies(plugin_id, imports, catalog):
    """Plugins of the job the given plugin imports, directly or through other dependencies, in load order."""
    order, seen = [], {plugin_id}

    def visit(names):
        for name in sorted(names):
            if name in catalog and name not in seen:
                seen.add(name)
                visit(catalog[name]["imports"])
                order.append(name)

    visit(imports)
    return order


def missing_dependencies(imports, catalog):
    import sys as _sys
    known = set(_sys.stdlib_module_names) | SDK_MODULES | set(catalog)
    return sorted(name for name in imports if name not in known and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{1,40}", name))


def install_dependencies(plugin_id, imports, catalog):
    """Installs the real files of the plugins this one imports; the sandbox loads them before the plugin."""
    out = []
    for dep_id in resolve_dependencies(plugin_id, imports, catalog):
        item = catalog[dep_id]
        info = prepare_plugin(1000 + item["index"], item["entry"])
        install_at_real_path(info)
        out.append({"id": info["id"], "kind": info["kind"], "path": info["path"], "main": str(info.get("main") or "main.py"),
                    "meta": {k: str(v) for k, v in (info.get("meta") or {}).items()}})
    return out


def install_at_real_path(info):
    """Places the plugin where exteraGram keeps it, since plugins locate their own files from there."""
    plugins_dir = f"{FAKE_ROOT}/files/plugins"
    if info["kind"] == "elyx":
        target = f"{plugins_dir}/ElyxPlugins/{info['id']}"
        shutil.rmtree(target, ignore_errors=True)
        shutil.copytree(info["path"], target)
    else:
        target = f"{plugins_dir}/{info['id']}.py"
        shutil.copyfile(info["path"], target)
    chown_tree(plugins_dir)
    info["path"] = target


def read_elyx_meta(root):
    import yaml

    def load(name):
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return json.load(f) if name.endswith(".json") else yaml.safe_load(f)

    refmap = {}
    for name in ("refmap.yaml", "refmap.yml", "refmap.json"):
        refmap = load(name) or refmap
    meta = {}
    candidates = [refmap.get("metainfo")] if isinstance(refmap, dict) and refmap.get("metainfo") else []
    for name in candidates + ["metainfo.yaml", "metainfo.yml", "metainfo.json"]:
        loaded = load(name)
        if isinstance(loaded, dict):
            meta = {str(k).strip("_"): v for k, v in loaded.items()}
            break
    main = refmap.get("main", "main.py") if isinstance(refmap, dict) else "main.py"
    return meta, main


STRACE_LINE = re.compile(r"^(\d+)\s+[\d:.]+\s+(\w+)\((.*)$")
SOCKADDR_IN = re.compile(r'sin6?_port=htons\((\d+)\).*?(?:inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)")')
UNIX_PATH = re.compile(r'sun_path=(@?"[^"]*")')
QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
SENSITIVE_PATH = re.compile(r"^(/data/|/storage/|/sdcard|/proc/(?!self/fd)|/sys/|/etc/(passwd|shadow|hosts))")


def parse_strace(path):
    events, counts = [], {}
    if not os.path.exists(path):
        return events, counts
    first_exec = True
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = STRACE_LINE.match(line)
            if not m:
                continue
            syscall, rest = m.group(2), m.group(3)
            counts[syscall] = counts.get(syscall, 0) + 1
            if syscall == "connect":
                unix = UNIX_PATH.search(rest)
                if unix:
                    events.append({"kind": "sys.connect", "target": f"unix:{unix.group(1)}"})
            elif syscall == "execve":
                q = QUOTED.search(rest)
                if first_exec:
                    first_exec = False
                    continue
                # Standard library helpers probe for these tools themselves (platform, uuid, ctypes.util).
                if q and os.path.basename(q.group(1)) in ("uname", "ldconfig", "gcc", "cc", "objdump", "ld") and "ENOENT" in rest:
                    continue
                events.append({"kind": "sys.execve", "target": q.group(1) if q else rest[:200], "detail": rest[:300]})
            elif syscall in ("openat", "open"):
                q = QUOTED.search(rest)
                if q and SENSITIVE_PATH.match(q.group(1)) and not q.group(1).startswith((CHAQUOPY, SDK_DIR)):
                    events.append({"kind": "sys.open", "target": q.group(1), "flags": rest[q.end():q.end() + 60]})
            elif syscall in ("unlink", "unlinkat", "rename", "renameat", "renameat2"):
                q = QUOTED.findall(rest)
                if q and SENSITIVE_PATH.match(q[0]):
                    events.append({"kind": "sys.modify", "target": q[0], "op": syscall})
    dedup, seen = [], set()
    for e in events:
        key = (e["kind"], e["target"])
        if key not in seen:
            seen.add(key)
            dedup.append(e)
    return dedup[:400], counts


def demote_app():
    """preexec_fn for helper processes that must look like the app: app uid, no groups, resource limits."""
    os.setgroups([])
    os.setgid(APP_UID)
    os.setuid(APP_UID)
    child_limits()


def demote_native():
    """Like demote_app, without the address space limit: bionic's Scudo allocator reserves gigabytes of
    virtual address space at startup and aborts when it cannot."""
    os.setgroups([])
    os.setgid(APP_UID)
    os.setuid(APP_UID)
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NPROC, (128, 128))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


CLASS_NAME = re.compile(r"^[A-Za-z_][\w$]*(\.[A-Za-z_][\w$]*){2,}$")


def used_classes(events):
    """Java classes the plugin looked up, instantiated or loaded through a class loader."""
    out = []
    for e in events:
        kind, target = e.get("kind"), e.get("target")
        names = []
        if kind == "java.reflect" and e.get("op") in ("forName", "find_class"):
            names.append(str(target))
        elif kind == "java.new":
            names.append(str(target))
        elif kind == "java.call" and isinstance(target, str) and target.endswith("loadClass") and e.get("args"):
            names.append(str(e["args"][0]))
        for name in names:
            name = name.strip().strip("'\"")
            if CLASS_NAME.match(name) and name not in out:
                out.append(name)
    return out[:200]


def provenance(report):
    """Flat tree of everything the plugin carried, decoded, downloaded or unpacked, for the report view."""
    nodes = [{"id": "plugin", "parent": None, "kind": "plugin", "label": report.get("file_name"), "how": "package"}]
    for code in report.get("recovered_code") or []:
        nodes.append({"id": f"code:{code['sha'][:12]}", "parent": "plugin", "kind": "python",
                      "label": code.get("filename") or code.get("site") or "compiled code",
                      "how": "remote" if code.get("remote") else "decoded", "pass": code.get("pass")})
    for b in report.get("binaries") or []:
        flags = []
        if b.get("native", {}).get("decrypted"):
            flags.append("decrypted_in_memory")
        if any("packer" in m.get("tags", []) or "protector" in m.get("tags", []) for m in b.get("apkid") or []):
            flags.append("packed")
        if (b.get("dex") or {}).get("behaviours"):
            flags.append("behaviours")
        nodes.append({"id": b["id"], "parent": b.get("parent") or "plugin", "kind": b["kind"], "label": b["label"],
                      "how": b["origin"], "size": b["size"], "flags": flags})
    return nodes


def child_limits():
    resource.setrlimit(resource.RLIMIT_AS, (1536 * 1024 * 1024, 1536 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NPROC, (128, 128))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


class GuestClock:
    """Owns the guest's wall clock: it runs at real speed, jumps when the plugin sleeps, and is set forward for aged passes."""

    def __init__(self):
        self.base_epoch = time.time()
        self.base_mono = time.monotonic()
        self.offset = 0.0
        self.lock = threading.Lock()

    def real_now(self):
        return self.base_epoch + (time.monotonic() - self.base_mono)

    def set_offset(self, seconds):
        with self.lock:
            self.offset = seconds
            time.clock_settime(time.CLOCK_REALTIME, self.real_now() + self.offset)

    def advance(self, seconds):
        with self.lock:
            self.offset += max(0.0, min(seconds, 6 * 3600))
            time.clock_settime(time.CLOCK_REALTIME, self.real_now() + self.offset)

    def serve(self, fd):
        """Reads 'advance <seconds>' requests from the sandbox until it closes the pipe."""
        def loop():
            with os.fdopen(fd, "r") as pipe:
                for line in pipe:
                    parts = line.split()
                    if len(parts) == 2 and parts[0] == "advance":
                        try:
                            self.advance(float(parts[1]))
                        except (ValueError, OSError):
                            pass
        threading.Thread(target=loop, daemon=True).start()


CLOCK = None


def run_sandbox(info, honey, config, pass_no):
    """Runs one detonation pass; pass 2 starts weeks later on a used install and relaunches the plugin."""
    events = []
    event_read, event_write = os.pipe()
    config_read, config_write = os.pipe()
    clock_read, clock_write = os.pipe()
    aged = pass_no > 1
    budget = float(config.get("budget", 20)) * (0.6 if aged else 1.0)
    run_config = {
        "honey": honey, "meta": {k: str(v) for k, v in (info.get("meta") or {}).items()},
        "plugin_path": info["path"], "plugin_id": info["id"], "kind": info["kind"],
        "budget": budget, "step_timeout": config.get("step_timeout", 4), "aged": aged, "pass": pass_no,
        "elyx_main": str(info.get("main") or "main.py"),
        "elyx_env": {"metainfo": {k: (v if isinstance(v, (str, int, float, bool, list, dict)) else str(v))
                                  for k, v in (info.get("meta") or {}).items()}},
        "fake_root": FAKE_ROOT, "sdk_dir": SDK_DIR, "chaquopy": CHAQUOPY, "clock_fd": clock_write,
        "dependencies": info.get("dependencies") or [],
    }
    payload = json.dumps(run_config, default=str).encode()
    os.write(config_write, payload)
    os.close(config_write)
    env = dict(ANDROID_ENV)
    env["PYTHONHOME"] = CHAQUOPY
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    CLOCK.set_offset(37 * 86400 + 6 * 3600 if aged else 0)
    CLOCK.serve(clock_read)
    python = [glob.glob("/usr/bin/python3.1*")[0], "-B", "-X", "utf8", f"{SDK_DIR}/_host.py", str(config_read), str(event_write)]
    strace_log = f"{WORK}/strace.log"
    if os.path.exists(strace_log):
        os.remove(strace_log)
    use_strace = shutil.which("strace") is not None and config.get("strace", True)
    if use_strace:
        cmd = [shutil.which("strace"), "-f", "-qq", "-tt", "-s", "200", "-o", strace_log,
               "-e", "trace=connect,openat,open,execve,unlink,unlinkat,rename,renameat,renameat2,bind",
               "-u", APP_USER] + python
        user = None
    else:
        cmd, user = python, APP_UID
    child_log = open(f"{WORK}/child.log", "wb")

    def reader():
        with os.fdopen(event_read, "r", encoding="utf-8", errors="replace") as pipe:
            for line in pipe:
                if len(events) < 25000:
                    try:
                        event = json.loads(line)
                        event["pass"] = pass_no
                        events.append(event)
                    except ValueError:
                        pass

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    started = time.monotonic()
    proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=child_log, stderr=subprocess.STDOUT,
                            pass_fds=(config_read, event_write, clock_write), start_new_session=True, preexec_fn=child_limits,
                            cwd=f"{FAKE_ROOT}/files", user=user, group=APP_UID if user else None)
    os.close(config_read)
    os.close(event_write)
    os.close(clock_write)
    timed_out = False
    try:
        proc.wait(timeout=budget + 12)
    except subprocess.TimeoutExpired:
        timed_out = True
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    proc.wait()
    thread.join(3)
    child_log.close()
    CLOCK.set_offset(0)
    with open(f"{WORK}/child.log", "rb") as f:
        output = f.read()[-6000:].decode("utf-8", "replace")
    if not events and os.path.exists(strace_log):
        with open(strace_log, "rb") as f:
            f.seek(max(0, os.path.getsize(strace_log) - 2500))
            output += "\n[strace tail]\n" + f.read().decode("utf-8", "replace")
    strace_events, counts = parse_strace(strace_log) if use_strace else ([], {})
    for event in strace_events:
        event["pass"] = pass_no
    return {
        "events": events, "strace_events": strace_events, "syscalls": counts, "exit_code": proc.returncode,
        "timed_out": timed_out, "elapsed": round(time.monotonic() - started, 2), "output": output,
        "strace": use_strace, "pass": pass_no,
    }


def network_events(records, queries, events, pass_no):
    """Joins sinkhole and resolver records with the sandbox's connect events by destination address."""
    sites = {}
    for e in events:
        if e.get("kind") == "net.connect" and e.get("ip"):
            sites.setdefault((e["ip"], e.get("port")), []).append(e.get("site"))
    derived, network = [], []
    for q in queries:
        if q["name"].endswith(netsink.PAYLOAD_HOST):
            derived.append({"kind": "code.remote_payload", "target": q["name"], "pass": pass_no})
            continue
        derived.append({"kind": "net.dns" if q["exists"] else "net.dns_nx", "target": q["name"], "pass": pass_no})
    for record in records:
        if record.get("udp"):
            derived.append({"kind": "net.udp", "target": "udp", "size": record.get("raw_size"), "pass": pass_no})
            continue
        key = (record.get("ip"), record.get("port"))
        site_list = sites.get(key) or []
        site = site_list.pop(0) if site_list else None
        host = record.get("sni") or record.get("host") or record.get("dns_name") or record.get("ip") or "?"
        port = record.get("port")
        entry = {"host": host, "port": port, "tls": record.get("tls"), "site": site, "ip": record.get("ip"), "pass": pass_no}
        derived.append({"kind": "net.connect", "target": f"{host}:{port}", "host": host, "port": port, "site": site,
                        "pass": pass_no, "origin": "sinkhole"})
        if record.get("tls_error"):
            derived.append({"kind": "sink.tls_fail", "target": host, "error": record["tls_error"], "site": site, "pass": pass_no})
            entry["tls_error"] = record["tls_error"]
        elif record.get("method"):
            url = record.get("url") or f"{'https' if record.get('tls') else 'http'}://{host}{record.get('path', '')}"
            derived.append({"kind": "sink.http", "target": url, "method": record["method"], "tls": record.get("tls"),
                            "body": record.get("body", "")[:1000], "honey": record.get("honey"), "site": site,
                            "response": record.get("response"), "replayed": record.get("replayed"), "pass": pass_no})
            entry.update({"method": record["method"], "url": url, "headers": record.get("headers"),
                          "body": record.get("body"), "body_size": record.get("body_size"), "response": record.get("response"),
                          "replayed": bool(record.get("replayed")), "response_head": (record.get("response_head") or "")[:600]})
        elif record.get("raw_size") is not None:
            derived.append({"kind": "sink.raw", "target": f"{host}:{port}", "size": record["raw_size"], "site": site, "pass": pass_no})
            entry.update({"raw_size": record["raw_size"], "raw_head": record.get("raw_head")})
        if record.get("honey"):
            derived.append({"kind": "net.leak", "target": host, "labels": record["honey"], "site": site,
                            "url": entry.get("url"), "pass": pass_no})
            entry["leaked"] = record["honey"]
        network.append(entry)
    return derived, network


def mark_remote_code(events, records):
    """Flags runtime-compiled code that is exactly what a server returned: remote code execution."""
    served = []
    for r in records:
        head = r.get("response_head")
        if head:
            served.append(head.strip())
            try:
                served.append(base64.b64decode(head.strip(), validate=False).decode("utf-8", "replace").strip())
            except Exception:
                pass
    served = [x for x in served if len(x) >= 8]
    derived = []
    for e in events:
        if e.get("kind") != "code.compile" or not isinstance(e.get("source"), str):
            continue
        source = e["source"].strip()
        if any(source == x or (len(x) >= 64 and x in source) or (len(source) >= 64 and source in x) for x in served):
            e["remote"] = True
            derived.append({"kind": "code.remote_exec", "target": e.get("target"), "site": e.get("site"), "pass": e.get("pass"),
                            "size": e.get("size")})
    return derived


FETCHABLE = re.compile(r"^https?://", re.I)


def fetch_requests(records, sink):
    """GET requests worth fetching for real in network replay mode: no honeytokens, not to the decoy address."""
    out, seen = [], set()
    for r in records:
        url = r.get("url")
        if not url or r.get("method") not in ("GET", "HEAD") or r.get("replayed") or r.get("honey"):
            continue
        if not FETCHABLE.match(url) or sink.decoy_ip in url or len(url) > 2000:
            continue
        key = f"GET {url}"
        if key in seen:
            continue
        seen.add(key)
        headers = {k: v for k, v in (r.get("headers") or {}).items()
                   if k in ("user-agent", "accept", "x-plugin-token", "x-client-id", "authorization", "x-api-key", "referer")
                   or k.startswith("x-")}
        out.append({"key": key, "url": url, "headers": headers})
    return out[:40]


def unwrap_compressed(data):
    """Inflates a zlib or gzip blob, capped at the artifact size limit; None when it is not one."""
    try:
        d = zlib.decompressobj(zlib.MAX_WBITS | 32)
        out = d.decompress(data, binscan.MAX_ARTIFACT)
        return out if d.eof else None
    except zlib.error:
        return None


def collect_artifacts(info, events, facts, honey_dirs_snapshot):
    """Gathers DEX/ELF/archive bytes from the plugin package, its embedded blobs and its runtime activity."""
    candidates = []

    def add_file(path, label, origin):
        try:
            if os.path.isfile(path) and 0 < os.path.getsize(path) <= binscan.MAX_ARTIFACT:
                with open(path, "rb") as f:
                    candidates.append((label, origin, f.read()))
        except OSError:
            pass

    if info["kind"] == "elyx":
        for root, _dirs, names in os.walk(info["path"]):
            for name in names:
                if not name.endswith((".py", ".pyc", ".yml", ".yaml", ".json", ".txt", ".md")):
                    add_file(os.path.join(root, name), os.path.relpath(os.path.join(root, name), info["path"]), "package")
    for kind, line, _size, data in facts.blobs():
        if kind in ("zlib", "gzip"):
            data = unwrap_compressed(data)
            kind = "binary" if data and binscan.kind_of(data) else None
        if kind in ("dex", "elf", "zip", "binary"):
            candidates.append((f"embedded:line {line}", "embedded", data))
    for event in events:
        if event.get("kind") == "code.dex_load" and isinstance(event.get("dex_file"), str):
            for path in event["dex_file"].split(";"):
                path = path if os.path.isabs(path) else os.path.join(f"{FAKE_ROOT}/files", path)
                add_file(path, f"runtime:{os.path.basename(path)}", "dex_load")
        elif event.get("kind") == "code.native_load" and isinstance(event.get("target"), str) and event["target"].startswith("/"):
            add_file(event["target"], f"runtime:{os.path.basename(event['target'])}", "native_load")
    # Files the plugin wrote anywhere in the decoy device that are executable formats.
    for base in (FAKE_ROOT, EXTERNAL):
        for root, _dirs, names in os.walk(base):
            if root.startswith((CHAQUOPY, SDK_DIR)):
                continue
            for name in names:
                path = os.path.join(root, name)
                if path in honey_dirs_snapshot:
                    continue
                try:
                    with open(path, "rb") as f:
                        head = f.read(4)
                except OSError:
                    continue
                if binscan.kind_of(head):
                    add_file(path, f"written:{os.path.relpath(path, FAKE_ROOT if path.startswith(FAKE_ROOT) else EXTERNAL)}", "written")
    return candidates


def captured_binaries():
    """Libraries the sandbox copied at load time (memfd, /proc/self/fd, temporary files)."""
    out = []
    if os.path.isdir("/run/capture"):
        for name in os.listdir("/run/capture"):
            path = os.path.join("/run/capture", name)
            with open(path, "rb") as f:
                out.append((f"memory:{name[:12]}", "memory_load", f.read(binscan.MAX_ARTIFACT)))
            os.remove(path)
    return out


def snapshot_files():
    out = set()
    for base in (FAKE_ROOT, EXTERNAL):
        for root, _dirs, names in os.walk(base):
            for name in names:
                out.add(os.path.join(root, name))
    return out


def behaviour(events):
    def unique(kinds, fields=("target",), limit=120):
        seen, out = set(), []
        for e in events:
            if e.get("kind") in kinds:
                key = tuple(str(e.get(f)) for f in ("kind",) + fields)
                if key not in seen:
                    seen.add(key)
                    out.append({k: (v[:3000] if k == "source" and isinstance(v, str) else v) for k, v in e.items()
                                if k not in ("t", "origin") and v not in (None, "", [], {})})
                    if len(out) >= limit:
                        break
        return out

    return {
        "dns": sorted({e["target"] for e in events if e.get("kind") == "net.dns"})[:100],
        "connections": unique({"net.connect", "net.udp", "net.java", "net.http", "net.bind", "sys.connect", "net.dns_nx"}),
        "files": unique({"file.open", "file.list", "file.modify", "file.archive", "java.file", "sys.open", "sys.modify"},
                        ("target", "mode", "op")),
        "hooks": unique({"hook.xposed", "hook.partial", "hook.event", "hook.file", "hook.intent"}),
        "telegram": unique({"tg.request", "tg.send_message"}, ("target",)),
        "code": unique({"code.compile", "code.exec", "code.marshal", "code.native_load", "code.dex_load", "process.exec",
                        "sys.execve", "code.pickle", "code.remote_payload", "code.remote_exec"}),
        "sensitive": unique({"sensitive.read", "clipboard.read", "android.prefs"}),
        "ui": unique({"ui.menu", "ui.bulletin", "ui.dialog", "android.intent"}),
        "errors": unique({"plugin.error", "plugin.timeout"}, ("target", "error")),
        "probes": unique({"java.missing", "net.dns_nx", "env.probe"}),
        "logs": [e.get("message") for e in events if e.get("kind") == "plugin.log"][:40],
    }


def recovered_code(events):
    """Code the plugin compiled at runtime (decrypted stages, downloaded scripts), deduplicated."""
    seen, out = set(), []
    for e in events:
        if e.get("kind") == "code.compile" and isinstance(e.get("source"), str) and e["target"] not in seen:
            seen.add(e["target"])
            out.append({"sha": e["target"], "size": e.get("size"), "filename": e.get("filename"), "site": e.get("site"),
                        "pass": e.get("pass"), "remote": bool(e.get("remote")), "source": e["source"]})
    return out[:20]


def tag_own_paths(events, plugin_id, dependencies=()):
    """Marks file events that stay inside the plugin's own files, or those of the plugins it depends on."""
    ids = "|".join(re.escape(i) for i in [plugin_id, *dependencies])
    # Data files named after the plugin next to it (streak_data.json) are its own; code files are never treated so.
    own = re.compile(rf"/(files/plugins/({ids})(/|\.py$|$)|files/plugins/({ids})[_.-](?![^/]*\.(py|plugin|elyx|pyc)$)[^/]*$|"
                     rf"ElyxPlugins/({ids})(/|$)|cache/({ids})|tmp/ps/)")
    for event in events:
        target = event.get("target")
        if isinstance(target, str) and own.search(target):
            event["own"] = True


def collect_dex(events, facts):
    reports, derived, seen = [], [], set()
    candidates = []
    for event in events:
        if event.get("kind") == "code.dex_load" and isinstance(event.get("dex_file"), str):
            for path in event["dex_file"].split(";"):
                path = path if os.path.isabs(path) else os.path.join(f"{FAKE_ROOT}/files", path)
                try:
                    with open(path, "rb") as f:
                        candidates.append((f"runtime:{os.path.basename(path)}", f.read(32 * 1024 * 1024)))
                except OSError:
                    pass
    for kind, line, _size, data in facts.blobs():
        if kind in ("zlib", "gzip"):
            data = unwrap_compressed(data) or b""
            kind = "dex" if dexparse.is_dex(data) else None
        if kind == "dex":
            candidates.append((f"embedded:line {line}", data))
    for label, data in candidates:
        if not dexparse.is_dex(data):
            continue
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        info, dex_events = dexparse.summarize(data, label)
        reports.append(info)
        derived.extend(dex_events)
    return reports, derived


DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}", re.I)


def stage(config, name):
    emit(f"PLUGSCOPE-STAGE {config['nonce']} {name}")


INTEL = None


def intel_events(info, report, sources, events, all_records, network):
    """Matches the threat database against everything recorded for this plugin."""
    texts = [(f"source {name}", text) for name, text in sources]
    texts += [(f"stage {e.get('target', '')[:12]}", e.get("source")) for e in events
              if e.get("kind") == "code.compile" and isinstance(e.get("source"), str)]
    recovered = [str(e.get("target")) for e in events if e.get("kind") in ("bin.string", "dex.decrypted", "native.string", "dex.string")]
    texts.append(("recovered strings", "\n".join(recovered)))
    network_texts = []
    for r in all_records:
        network_texts += [str(r.get(k) or "") for k in ("url", "body", "response_head", "sni", "host")]
        network_texts.append(json.dumps(r.get("headers") or {}))
    hosts = {str(e.get("target")) for e in events if e.get("kind") in ("net.dns", "net.dns_nx", "net.resolve")}
    hosts |= {str(n.get("host")) for n in network} | {str(n.get("ip")) for n in network if n.get("ip")}
    hosts |= {str(e.get("target")).rsplit(":", 1)[0] for e in events if e.get("kind") == "net.connect"}
    files = [str(e.get("target")) for e in events if e.get("kind") in ("file.open", "file.modify", "java.file", "sys.open", "sys.modify")]
    hashes = {info["sha256"]: "plugin file"}
    for b in report.get("binaries") or []:
        hashes.setdefault(b["sha256"], f"artifact {b['label']}")
    for e in events:
        if e.get("kind") == "code.compile" and isinstance(e.get("source"), str):
            hashes.setdefault(hashlib.sha256(e["source"].encode("utf-8", "replace")).hexdigest(), "decoded stage")
    return INTEL.match(texts, network_texts, hosts, files, hashes)


def analyse(index, entry, config, sink, rule_set, other_ids, catalog=None):
    stage(config, "static")
    catalog = catalog or {}
    info = prepare_plugin(index, entry)
    report = {k: info.get(k) for k in ("id", "kind", "file_name", "sha256", "size", "source")}
    report["meta"] = {k: str(v)[:300] for k, v in (info.get("meta") or {}).items()}
    sources = static.load_sources(info["path"])
    facts = static.StaticFacts(sources)
    report["static"] = facts.summary()
    compiled = []
    if os.path.isdir(info["path"]):
        for root, _dirs, names in os.walk(info["path"]):
            compiled += [(os.path.relpath(os.path.join(root, n), info["path"]), "") for n in names if n.endswith(".pyc")]
    report["obfuscation"] = obfuscation.python(sources + compiled[:20])
    obfuscation_events = [{"kind": "py.obfuscation", "target": o["family"] or o["technique"], "technique": o["technique"],
                           "detail": o["detail"], "site": f"{o['file']}:{o['line']}" if o["line"] else o["file"]}
                          for o in report["obfuscation"]]
    literals = [v for f in facts.files for v, _ in f.strings]
    known_names = {m.group(0).lower() for v in literals for m in DOMAIN_RE.finditer(v)}
    module_names = {os.path.basename(v) for v in literals if re.fullmatch(r"[\w./-]{1,80}\.py", v)}
    source_paths = {re.sub(r"^https?://[^/]+", "", v).split("?")[0] for v in literals if "/" in v}
    honey = make_honey()
    build_decoy_fs(honey, [p for p in other_ids if p != info["id"]])
    install_at_real_path(info)
    imports = import_roots(info)
    info["dependencies"] = install_dependencies(info["id"], imports, catalog)
    report["dependencies"] = [d["id"] for d in info["dependencies"]]
    report["missing_dependencies"] = missing_dependencies(imports, catalog)
    baseline = snapshot_files()
    passes = max(1, min(3, int(config.get("passes", 2))))
    events, network, runs, all_records, artifacts = list(obfuscation_events), [], [], [], []
    sink.set_cache((config.get("network") or {}).get("cache") or {})
    for pass_no in range(1, passes + 1):
        stage(config, f"pass{pass_no}")
        sink.reset(honey, known_names, module_names, source_paths)
        run = run_sandbox(info, honey, config, pass_no)
        time.sleep(0.4)
        records, queries = sink.take()
        derived, net = network_events(records, queries, run["events"], pass_no)
        derived += mark_remote_code(run["events"], records)
        # What dependencies do while they load is theirs; their own report covers it.
        own_events = [e for e in run["events"] if e.get("phase") != "dependency"]
        events += own_events + derived + run["strace_events"]
        network += net
        all_records += records
        runs.append(run)
        artifacts += collect_artifacts(info, run["events"], facts, baseline) + captured_binaries()
    dex_reports, dex_events = collect_dex(events, facts)
    report["dex"] = dex_reports
    events += dex_events
    stage(config, "binaries")
    sink.reset(honey, known_names, module_names, source_paths)
    bin_reports, bin_events = binscan.analyse_artifacts(artifacts, WORK, use_die=config.get("die", True),
                                                        used_classes=used_classes(events), demote=demote_native,
                                                        native=config.get("native", True))
    report["binaries"] = bin_reports
    events += bin_events
    records, queries = sink.take()
    if records or queries:
        derived, net = network_events(records, queries, [], passes + 1)
        for item in derived + net:
            item["stage"] = "native"
        events += derived
        network += net
        all_records += records
    report["fetch_requests"] = fetch_requests(all_records, sink)
    tag_own_paths(events, info["id"], report.get("dependencies") or [])
    if INTEL is not None:
        matched = intel_events(info, report, sources, events, all_records, network)
        events += matched
        report["campaigns"] = INTEL.campaigns_for(matched)
        for e in events:
            if e.get("kind") in ("net.resolve", "net.dns") and INTEL.allowed_host(str(e.get("target"))):
                e["allowlisted"] = True
    stage(config, "rules")
    findings = rules.Evaluator(rule_set, facts, events).run()
    allowed = INTEL.allow_hashes.get(info["sha256"]) if INTEL is not None else None
    if allowed:
        # Confirmed clean files keep what they did in the sandbox, not what their code could do.
        report["allowlisted"] = allowed.get("reason") or True
        findings = [f for f in findings if f.get("kind") != "capability"]
    label, score = rules.verdict(findings)
    first = runs[0]
    report.update({
        "verdict": label, "score": score, "findings": findings, "network": network,
        "behaviour": behaviour(events),
        "sandbox": {
            "exit_code": first["exit_code"], "timed_out": any(r["timed_out"] for r in runs),
            "elapsed": round(sum(r["elapsed"] for r in runs), 2), "events": sum(len(r["events"]) for r in runs),
            "strace": first["strace"], "passes": len(runs),
            "syscalls": first["syscalls"],
            "completed": any(e.get("kind") == "sandbox.done" for e in events),
            "output": "\n".join(r["output"][-1500:] for r in runs),
        },
        "timeline": [{k: v for k, v in e.items() if k not in ("source", "origin")} for e in events if "phase" in e][:600],
        "recovered_code": recovered_code(events),
    })
    report["provenance"] = provenance(report)
    return report


def main():
    with open(f"{JOB}/config.json", "r", encoding="utf-8") as f:
        config = json.load(f)
    os.chmod(f"{JOB}/config.json", 0o600)
    nonce = config["nonce"]
    os.makedirs(WORK, mode=0o700, exist_ok=True)
    rules_path = f"{JOB}/rules.yaml" if os.path.exists(f"{JOB}/rules.yaml") else f"{HARNESS}/rules.yaml"
    report = {"nonce": nonce, "version": 2, "started": time.time(), "plugins": [], "errors": []}
    try:
        rule_set = rules.load(rules_path)
        report["rules"] = {"source": "job" if rules_path.startswith(JOB) else "default", "count": len(rule_set)}
    except Exception as e:
        report["errors"].append(f"rules: {e}")
        rule_set = rules.load(f"{HARNESS}/rules.yaml")
    global INTEL
    INTEL = intel.Intel.load(f"{JOB}/intel.json")
    if INTEL is not None:
        known = {r["id"] for r in rule_set}
        extra = [r for r in INTEL.rules if r["id"] not in known and "match" in r]
        try:
            rule_set = rule_set + rules.normalize(extra)
        except Exception as e:
            report["errors"].append(f"intel rules: {e}")
        report["intel"] = {"version": INTEL.version, "indicators": len(INTEL.indicators), "hashes": len(INTEL.hashes),
                           "rules": len(extra)}
    setup_guest(config)
    global CLOCK
    CLOCK = GuestClock()
    report["started"] = time.time()
    for command in config.get("diagnose", []):
        try:
            result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=15,
                                    env={**ANDROID_ENV, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
            output = (result.stdout + result.stderr).strip()
        except subprocess.TimeoutExpired as e:
            output = f"timeout; partial: {(e.stdout or b'')[-400:]!r}"
        for line in (f"$ {command}\n" + output).splitlines()[:40]:
            emit("PLUGSCOPE-DIAG " + line[:400])
    sink = netsink.Sinkhole(SINK_PORT, DNS_PORT, UDP_PORT, WORK)
    import certifi
    sink.install_ca([certifi.where(), "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"])
    entries = config.get("plugins", [])
    other_ids = [str(e.get("id") or os.path.splitext(e.get("name") or "x")[0]) for e in entries]
    catalog = build_catalog(entries)
    # Entries sent only as dependencies are loaded for the plugins that import them, not reported on their own.
    targets = [(i, e) for i, e in enumerate(entries) if e.get("role") != "dependency"]
    for position, (index, entry) in enumerate(targets):
        emit(f"PLUGSCOPE-PROGRESS {nonce} {position + 1} {len(targets)} {entry.get('name', '')}")
        try:
            report["plugins"].append(analyse(index, entry, config, sink, rule_set, other_ids, catalog))
        except Exception:
            report["plugins"].append({"file_name": entry.get("name"), "verdict": "error",
                                      "error": traceback.format_exc()[-2000:], "findings": []})
    report["finished"] = time.time()
    payload = base64.b64encode(gzip.compress(json.dumps(report, ensure_ascii=False, default=str).encode())).decode()
    emit(f"PLUGSCOPE-REPORT-BEGIN {nonce} {len(payload)}")
    for i in range(0, len(payload), 1000):
        emit(payload[i:i + 1000])
    emit(f"PLUGSCOPE-REPORT-END {nonce}")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        emit("PLUGSCOPE-FATAL " + traceback.format_exc().replace("\n", " | "))
