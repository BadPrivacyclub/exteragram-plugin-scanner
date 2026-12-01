"""Prepares Detect It Easy (diec, Termux build) and the libraries it needs for the guest.

diec is an Android (bionic) executable. The guest runs it with the bionic linker and libc taken
from the build phone over adb, plus the Termux libraries reached through DT_NEEDED. The result is
written to guest/build/die/ and packed into the initramfs by build_guest.py.
"""

import gzip
import io
import lzma
import os
import posixpath
import re
import struct
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
CACHE = HERE / "build" / "cache" / "die"
OUT = HERE / "build" / "die"
DIE_URL = "https://github.com/horsicq/DIE-engine/releases/download/4.0.0/DetectItEasy_Termux_CLI_aarch64.tar.gz"
REPOS = {
    "termux-main": "https://packages.termux.dev/apt/termux-main",
    "termux-x11": "https://packages.termux.dev/apt/termux-x11",
}
INDEXES = {
    "termux-main": "dists/stable/main/binary-aarch64/Packages.gz",
    "termux-x11": "dists/x11/main/binary-aarch64/Packages.gz",
}
PREFIX = "data/data/com.termux/files/usr/lib/"
# Provided by the device's bionic, copied separately.
SYSTEM_LIBS = {"libc.so", "libm.so", "libdl.so", "liblog.so", "ld-android.so", "libz.so", "libandroid.so"}
DEVICE_FILES = {
    "/apex/com.android.runtime/bin/linker64": "system/bin/linker64",
    "/apex/com.android.runtime/lib64/bionic/libc.so": "system/lib64/libc.so",
    "/apex/com.android.runtime/lib64/bionic/libm.so": "system/lib64/libm.so",
    "/apex/com.android.runtime/lib64/bionic/libdl.so": "system/lib64/libdl.so",
    "/system/lib64/ld-android.so": "system/lib64/ld-android.so",
    "/system/lib64/liblog.so": "system/lib64/liblog.so",
    "/system/lib64/libz.so": "system/lib64/libz.so",
}


def fetch(url, name):
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / name
    if not path.exists() or path.stat().st_size == 0:
        with urllib.request.urlopen(url, timeout=120) as resp:
            path.write_bytes(resp.read())
    return path.read_bytes()


def needed(data):
    """DT_NEEDED entries of an ELF64 little-endian file."""
    if data[:4] != b"\x7fELF":
        return []
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    names = sections[shstrndx]

    def name(offset):
        start = names[4] + offset
        return data[start:data.index(b"\0", start)].decode()

    dynamic = next((s for s in sections if name(s[0]) == ".dynamic"), None)
    dynstr = next((s for s in sections if name(s[0]) == ".dynstr"), None)
    if dynamic is None or dynstr is None:
        return []
    result = []
    for off in range(0, dynamic[5], 16):
        tag, value = struct.unpack_from("<qQ", data, dynamic[4] + off)
        if tag == 0:
            break
        if tag == 1:
            start = dynstr[4] + value
            result.append(data[start:data.index(b"\0", start)].decode())
    return result


def load_index():
    packages = {}
    for repo, path in INDEXES.items():
        text = gzip.decompress(fetch(f"{REPOS[repo]}/{path}", f"{repo}.Packages.gz")).decode()
        for block in text.split("\n\n"):
            entry = {}
            for line in block.splitlines():
                if ": " in line and not line.startswith(" "):
                    key, value = line.split(": ", 1)
                    entry[key] = value
            if "Package" in entry:
                entry["repo"] = repo
                packages.setdefault(entry["Package"], entry)
    return packages


def deb_files(data):
    """Yields (path, bytes) for regular files and symlink targets inside a .deb's data archive."""
    if data[:8] != b"!<arch>\n":
        raise ValueError("not a deb")
    offset = 8
    while offset < len(data):
        header = data[offset:offset + 60]
        name = header[:16].decode().strip().rstrip("/").strip()
        size = int(header[48:58].decode().strip())
        body = data[offset + 60:offset + 60 + size]
        offset += 60 + size + (size & 1)
        if name.startswith("data.tar"):
            if name.endswith(".xz"):
                body = lzma.decompress(body)
            elif name.endswith(".gz"):
                body = gzip.decompress(body)
            elif name.endswith(".zst"):
                raise ValueError("zstd deb not supported")
            with tarfile.open(fileobj=io.BytesIO(body), mode="r:") as tar:
                members = {m.name.lstrip("./"): m for m in tar.getmembers()}
                for path, member in members.items():
                    if member.isfile():
                        yield path, tar.extractfile(member).read()
                    elif member.issym():
                        target = posixpath.normpath(posixpath.join(posixpath.dirname(path), member.linkname))
                        real = members.get(target)
                        if real is not None and real.isfile():
                            yield path, tar.extractfile(real).read()


def main():
    packages = load_index()
    archive = fetch(DIE_URL, "termux.tar.gz")
    OUT.mkdir(parents=True, exist_ok=True)
    out_files = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar.getmembers():
            if member.isfile() and (member.name == "diec/diec" or member.name.startswith(("diec/db/", "diec/db_extra/"))):
                rel = member.name[len("diec/"):]
                if "/.vscode/" in rel or rel.startswith("db/_icons/"):
                    continue
                out_files[f"opt/die/{rel}"] = tar.extractfile(member).read()

    # Library-level closure: fetch only the packages that provide missing sonames.
    lib_index = {}
    wanted = set(needed(out_files["opt/die/diec"])) - SYSTEM_LIBS
    fetched = set()
    candidates = ["qt6-qtbase", "qt6-qtdeclarative", "libc++", "libicu", "pcre2", "zstd", "double-conversion",
                  "openssl", "glib", "libandroid-support", "libandroid-posix-semaphore", "libandroid-shmem",
                  "brotli", "zlib", "libiconv", "libffi", "libandroid-execinfo", "libandroid-glob", "libb2", "krb5",
                  "libresolv-wrapper", "libandroid-selinux", "libcrypt", "md4c", "libbz2"]
    while wanted - set(lib_index):
        missing = sorted(wanted - set(lib_index))
        progress = False
        for pkg in candidates:
            if pkg in fetched or pkg not in packages:
                continue
            entry = packages[pkg]
            data = fetch(f"{REPOS[entry['repo']]}/{entry['Filename']}", os.path.basename(entry["Filename"]))
            fetched.add(pkg)
            for path, content in deb_files(data):
                if path.startswith(PREFIX) and ".so" in path and "/" not in path[len(PREFIX):]:
                    lib_index.setdefault(path[len(PREFIX):], content)
            progress = True
            if not (wanted - set(lib_index)):
                break
        added = set()
        for name in list(wanted):
            if name in lib_index:
                added |= set(needed(lib_index[name])) - SYSTEM_LIBS
        if not progress and not (added - wanted):
            break
        wanted |= added
    unresolved = sorted(wanted - set(lib_index))
    if unresolved:
        print("warning: unresolved libraries:", " ".join(unresolved), file=sys.stderr)
    for name in sorted(wanted & set(lib_index)):
        out_files[f"opt/die/lib/{name}"] = lib_index[name]

    adb = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "platform-tools", "adb.exe")
    for remote, local in DEVICE_FILES.items():
        result = subprocess.run([adb, "exec-out", "cat", remote], capture_output=True)
        if result.returncode or not result.stdout.startswith(b"\x7fELF"):
            raise SystemExit(f"cannot read {remote} from the phone")
        out_files[local] = result.stdout

    for rel, content in out_files.items():
        path = OUT / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    total = sum(len(c) for c in out_files.values())
    print(f"die: {len(out_files)} files, {total >> 20} MiB, libs: {' '.join(sorted(wanted & set(lib_index)))}")


if __name__ == "__main__":
    main()
