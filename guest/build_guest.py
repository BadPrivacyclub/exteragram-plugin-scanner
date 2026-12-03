"""Builds the PlugScope guest: an aarch64 kernel Image and a gzip-compressed initramfs.

The initramfs is assembled straight from Alpine package tarballs into a cpio stream,
so no root filesystem is ever extracted on the host.
"""

import argparse
import gzip
import hashlib
import io
import os
import stat
import struct
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

# Alpine 3.19 ships Python 3.11, the interpreter exteraGram embeds.
ALPINE = "https://dl-cdn.alpinelinux.org/alpine/v3.19"
ARCH = "aarch64"
REPOS = ("main", "community")
ROOT_PACKAGES = (
    "alpine-baselayout-data", "busybox", "musl", "ca-certificates-bundle",
    "python3", "py3-requests", "py3-cryptography", "py3-yaml", "strace",
    "py3-packaging", "py3-beautifulsoup4", "py3-lxml", "py3-pillow",
    "iptables", "iptables-legacy", "iproute2", "tzdata",
    # androguard runtime dependencies available as Alpine packages
    "py3-loguru", "py3-colorama", "py3-asn1crypto",
    # Chaquopy in exteraGram ships typing_extensions; library plugins such as ZwyLib import it.
    "py3-typing-extensions",
)
# Pure-Python packages from PyPI: (name, version, file suffix). Alpine's py3-networkx would pull in
# matplotlib, numpy, pandas and scipy, and androguard is not packaged for Alpine 3.19.
PYPI_PACKAGES = (
    ("androguard", "4.1.4", "py3-none-any.whl"),
    ("networkx", "3.2.1", "py3-none-any.whl"),
    ("apkInspector", "1.3.7", "py3-none-any.whl"),
    ("mutf8", "1.1.0", ".tar.gz"),
)
PYPI_SKIP = ("androguard/ui/", "androguard/pentest/", "androguard/cli/", "apkInspectorCLI/",
             "networkx/generators/atlas.dat")
SITE_PACKAGES = "usr/lib/python3.11/site-packages"
KERNEL_PACKAGE = "linux-virt"
SKIP_PREFIXES = ("usr/include/", "usr/share/man/", "usr/share/doc/", "usr/lib/python3.11/test/",
                 "usr/lib/python3.11/idlelib/", "usr/lib/python3.11/tkinter/", "usr/lib/python3.11/ensurepip/")

HERE = Path(__file__).resolve().parent


def fetch(url, cache_dir):
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = cache_dir / url.rsplit("/", 1)[1]
    if target.exists() and target.stat().st_size > 0:
        return target.read_bytes()
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=60) as resp:
                data = resp.read()
            target.write_bytes(data)
            return data
        except Exception as e:
            if attempt == 3:
                raise RuntimeError(f"download failed: {url}: {e}")
            time.sleep(2 * (attempt + 1))


def fetch_pypi(name, version, suffix, cache):
    """Downloads one release file listed by the PyPI JSON API and checks its sha256."""
    import json
    meta = json.loads(fetch(f"https://pypi.org/pypi/{name}/{version}/json", cache / "pypi" / f"{name}-{version}"))
    entry = next(u for u in meta["urls"] if u["filename"].endswith(suffix))
    data = fetch(entry["url"], cache / "pypi")
    if hashlib.sha256(data).hexdigest() != entry["digests"]["sha256"]:
        (cache / "pypi" / entry["filename"]).unlink()
        raise RuntimeError(f"sha256 mismatch for {entry['filename']}")
    return entry["filename"], data


def add_pypi(cpio, cache):
    import zipfile
    for name, version, suffix in PYPI_PACKAGES:
        filename, data = fetch_pypi(name, version, suffix, cache)
        if filename.endswith(".whl"):
            with zipfile.ZipFile(io.BytesIO(data)) as whl:
                for info in whl.infolist():
                    if info.is_dir() or ".dist-info/" in info.filename or info.filename.startswith(PYPI_SKIP):
                        continue
                    cpio.add_file(f"{SITE_PACKAGES}/{info.filename}", whl.read(info))
        else:
            # sdist: only the Python sources of the package, the optional C extension is not built.
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
                for member in tar.getmembers():
                    parts = member.name.split("/")
                    if member.isfile() and len(parts) >= 3 and parts[1] == name and parts[-1].endswith(".py"):
                        cpio.add_file(f"{SITE_PACKAGES}/{'/'.join(parts[1:])}", tar.extractfile(member).read())
        print(f"pypi: {filename}")


def parse_index(data):
    packages = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        text = tar.extractfile("APKINDEX").read().decode()
    for block in text.split("\n\n"):
        entry = {}
        for line in block.splitlines():
            if len(line) > 2 and line[1] == ":":
                entry[line[0]] = line[2:]
        if "P" in entry:
            packages[entry["P"]] = entry
    return packages


def load_indexes(cache):
    packages, providers = {}, {}
    for repo in REPOS:
        url = f"{ALPINE}/{repo}/{ARCH}/APKINDEX.tar.gz"
        index = parse_index(fetch(url, cache / "index" / repo))
        for name, entry in index.items():
            entry["repo"] = repo
            packages.setdefault(name, entry)
            for provided in entry.get("p", "").split():
                providers.setdefault(provided.split("=")[0], name)
    return packages, providers


def resolve(roots, packages, providers):
    order, seen = [], set()
    stack = list(roots)
    while stack:
        dep = stack.pop()
        if dep.startswith("!"):
            continue
        dep = dep.split(">")[0].split("<")[0].split("=")[0].split("~")[0]
        name = dep if dep in packages else providers.get(dep)
        if name is None:
            print(f"warning: unresolved dependency {dep}", file=sys.stderr)
            continue
        if name in seen:
            continue
        seen.add(name)
        order.append(name)
        stack.extend(packages[name].get("D", "").split())
    return order


def package_members(data):
    """Yields (TarInfo, bytes) for the data part of an apk, skipping metadata entries."""
    raw = gzip.decompress(data)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:", ignore_zeros=True) as tar:
        for member in tar:
            name = member.name.lstrip("./")
            if not name or name.startswith(".") or name.startswith(SKIP_PREFIXES):
                continue
            if "__pycache__" in name:
                continue
            content = tar.extractfile(member).read() if member.isfile() else b""
            yield member, content


class Cpio:
    """Writer for the newc cpio format used by the Linux initramfs loader."""

    def __init__(self):
        self.entries = {}

    def add(self, path, mode, data=b"", link=None):
        path = path.strip("/")
        parts = path.split("/")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i])
            if parent not in self.entries:
                self.entries[parent] = (stat.S_IFDIR | 0o755, b"")
        if link is not None:
            self.entries[path] = (stat.S_IFLNK | 0o777, link.encode())
        else:
            self.entries[path] = (mode, data)

    def add_file(self, path, data, perm=0o644):
        self.add(path, stat.S_IFREG | perm, data)

    def serialize(self):
        out = io.BytesIO()
        ino = 1
        for path in sorted(self.entries, key=lambda p: (p.count("/"), p)):
            mode, data = self.entries[path]
            self._write(out, path, mode, data, ino)
            ino += 1
        self._write(out, "TRAILER!!!", 0, b"", 0)
        return out.getvalue()

    @staticmethod
    def _write(out, name, mode, data, ino):
        name_bytes = name.encode() + b"\0"
        header = "070701" + "".join(f"{v:08x}" for v in (
            ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_bytes), 0))
        out.write(header.encode())
        out.write(name_bytes)
        out.write(b"\0" * ((4 - (110 + len(name_bytes)) % 4) % 4))
        out.write(data)
        out.write(b"\0" * ((4 - len(data) % 4) % 4))


def add_package(cpio, data):
    hardlinks = []
    for member, content in package_members(data):
        name = member.name.lstrip("./")
        perm = member.mode & 0o7777
        if member.isdir():
            cpio.add(name, stat.S_IFDIR | (perm or 0o755))
        elif member.issym():
            cpio.add(name, 0, link=member.linkname)
        elif member.islnk():
            hardlinks.append((name, member.linkname.lstrip("./")))
        elif member.isfile():
            cpio.add(name, stat.S_IFREG | (perm or 0o644), content)
    for name, target in hardlinks:
        if target in cpio.entries:
            cpio.entries[name] = cpio.entries[target]


def extract_kernel(data, wanted_modules):
    """Returns the raw Image, the wanted modules plus their dependencies in load order, and the config."""
    image, files, config, deps_text = None, {}, "", ""
    for member, content in package_members(data):
        name = member.name.lstrip("./")
        if name == "boot/vmlinuz-virt":
            image = content
        elif name.startswith("boot/config-"):
            config = content.decode()
        elif name.endswith("/modules.dep"):
            deps_text = content.decode()
        elif name.startswith("lib/modules/") and member.isfile() and ".ko" in name:
            files[name.split("/", 3)[3]] = content
    deps = {}
    for line in deps_text.splitlines():
        path, _, rest = line.partition(":")
        deps[path] = rest.split()

    def stem(path):
        return path.rsplit("/", 1)[1].split(".ko")[0].replace("-", "_")

    by_stem = {stem(p): p for p in deps}
    order, seen = [], set()

    def visit(path):
        if path in seen:
            return
        seen.add(path)
        for dep in deps.get(path, []):
            visit(dep)
        order.append(path)

    for wanted in wanted_modules:
        if wanted.replace("-", "_") in by_stem:
            visit(by_stem[wanted.replace("-", "_")])
    modules = {}
    for path in order:
        content = files.get(path)
        if content is None:
            continue
        if path.endswith(".gz"):
            content = gzip.decompress(content)
        elif path.endswith(".zst"):
            raise RuntimeError("zstd-compressed kernel modules are not supported")
        modules[stem(path)] = content
    if image is None:
        raise RuntimeError("kernel image not found in linux-virt")
    if image[4:8] == b"zimg":
        # EFI zboot: the raw arm64 Image is a compressed payload at the offset given in the header.
        offset, size = struct.unpack("<II", image[8:16])
        method = image[0x18:0x20].rstrip(b"\0")
        if method != b"gzip":
            raise RuntimeError(f"unsupported zboot compression: {method!r}")
        image = gzip.decompress(image[offset:offset + size])
    elif image[:2] == b"\x1f\x8b":
        image = gzip.decompress(image)
    if image[0x38:0x3c] != b"ARMd":
        raise RuntimeError("kernel is not a raw arm64 Image")
    return image, modules, config


MODULE_CANDIDATES = (
    "virtio_console", "virtio_rng", "crc32c_generic", "crc32c_arm64",
    # Networking for the redirect-based sinkhole: a dummy NIC with a default route plus NAT REDIRECT.
    "dummy", "ip_tables", "iptable_nat", "iptable_filter", "nf_nat", "nf_conntrack", "xt_REDIRECT", "xt_owner",
    "xt_tcpudp", "xt_conntrack", "ip6_tables", "ip6table_filter",
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(HERE / "build" / "out"))
    parser.add_argument("--cache", default=str(HERE / "build" / "cache319"))
    parser.add_argument("--android-jar", default=os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk",
                                                              "platforms", "android-36", "android.jar"))
    parser.add_argument("--exteragram", default=str(HERE.parent.parent / "exteraGram-main"))
    args = parser.parse_args()
    out, cache = Path(args.out), Path(args.cache)
    out.mkdir(parents=True, exist_ok=True)

    packages, providers = load_indexes(cache)
    names = resolve(ROOT_PACKAGES, packages, providers)
    print(f"{len(names)} packages: {' '.join(sorted(names))}")

    cpio = Cpio()
    for name in names:
        entry = packages[name]
        url = f"{ALPINE}/{entry['repo']}/{ARCH}/{name}-{entry['V']}.apk"
        add_package(cpio, fetch(url, cache / "apk"))

    kernel_entry = packages[KERNEL_PACKAGE]
    kernel_url = f"{ALPINE}/{kernel_entry['repo']}/{ARCH}/{KERNEL_PACKAGE}-{kernel_entry['V']}.apk"
    image, modules, config = extract_kernel(fetch(kernel_url, cache / "apk"), MODULE_CANDIDATES)
    builtin = {line.split("=")[0] for line in config.splitlines() if line.endswith("=y")}
    print("kernel config:", {k: (k in builtin) for k in (
        "CONFIG_VIRTIO_PCI", "CONFIG_VIRTIO_CONSOLE", "CONFIG_VIRTIO_BLK", "CONFIG_SERIAL_8250", "CONFIG_HVC_DRIVER")})

    load_order = []
    for stem, content in modules.items():
        cpio.add_file(f"lib/plugscope-modules/{stem}.ko", content)
        load_order.append(stem)
    print("kernel modules:", " ".join(load_order))
    cpio.add_file("lib/plugscope-modules/order", ("\n".join(load_order) + "\n").encode())

    cpio.add_file("init", (HERE / "init.sh").read_bytes().replace(b"\r\n", b"\n"), 0o755)
    harness_dir = HERE / "harness"
    for path in sorted(harness_dir.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            rel = path.relative_to(harness_dir).as_posix()
            cpio.add_file(f"opt/plugscope/{rel}", path.read_bytes())
    die_dir = HERE / "build" / "die"
    if die_dir.is_dir():
        for path in sorted(die_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(die_dir).as_posix()
                executable = rel in ("opt/die/diec", "system/bin/linker64")
                cpio.add_file(rel, path.read_bytes(), 0o755 if executable else 0o644)
    else:
        print("warning: build/die is missing, run build_die.py to include Detect It Easy", file=sys.stderr)
    native_dir = HERE / "build" / "native"
    if native_dir.is_dir():
        for path in sorted(native_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(native_dir).as_posix()
                cpio.add_file(rel, path.read_bytes(), 0o755 if rel.startswith("opt/plugscope-bin/") else 0o644)
    else:
        print("warning: build/native is missing, run build_native.py to include yara, APKiD and the native runner",
              file=sys.stderr)
    add_pypi(cpio, cache)
    index_path = HERE / "build" / "java_index.json.gz"
    sys.path.insert(0, str(HERE))
    import javaindex
    index_path.write_bytes(javaindex.build(args.android_jar, args.exteragram))
    cpio.add_file("opt/plugscope/java_index.json.gz", index_path.read_bytes())
    for d in ("proc", "sys", "dev", "tmp", "run", "job", "root"):
        cpio.add(d, stat.S_IFDIR | 0o755)

    initrd = gzip.compress(cpio.serialize(), compresslevel=9, mtime=0)
    (out / "Image").write_bytes(image)
    (out / "initrd.img").write_bytes(initrd)
    version = hashlib.sha256(image + initrd).hexdigest()[:16]
    (out / "version.txt").write_text(version)
    print(f"kernel {len(image) >> 20} MiB, initrd {len(initrd) >> 20} MiB, version {version}")


if __name__ == "__main__":
    main()
