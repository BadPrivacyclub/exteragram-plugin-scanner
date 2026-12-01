"""Builds the native guest tools with the Android NDK and fetches the APKiD rules.

- yara 4.6 with the dex module (Alpine's yara is built without it), linked against the phone's bionic;
- plugscope-native: the runner that loads a native library under a fake JavaVM/JNIEnv;
- APKiD YARA rules for compilers, packers, obfuscators and protectors in DEX and ELF files.

Output: guest/build/native/opt/plugscope-bin/{yara,yarac,plugscope-native} and opt/apkid/rules.
"""

import argparse
import glob
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from build_guest import fetch

HERE = Path(__file__).resolve().parent
YARA_VERSION = "4.6.0"
APKID_VERSION = "3.2.0"
API = 26
YARA_MODULES = ("tests", "elf", "math", "time", "pe/pe", "pe/pe_utils", "console", "string", "dotnet", "macho", "dex")
YARA_CORE = ("ahocorasick", "arena", "atoms", "base64", "bitmask", "compiler", "endian", "exec", "exefiles", "filemap",
             "grammar", "hash", "hex_grammar", "hex_lexer", "lexer", "libyara", "mem", "modules", "notebook", "object",
             "parser", "proc", "re", "re_grammar", "re_lexer", "rules", "scan", "scanner", "simple_str", "sizedstr",
             "stack", "stopwatch", "strutils", "stream", "tlshc/tlsh", "tlshc/tlsh_impl", "tlshc/tlsh_util",
             "threading", "proc/linux")


def find_ndk():
    for key in ("ANDROID_NDK_HOME", "ANDROID_NDK_LATEST_HOME", "ANDROID_NDK_ROOT"):
        if os.environ.get(key) and os.path.isdir(os.environ[key]):
            return Path(os.environ[key])
    for sdk in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
                os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk")):
        if sdk and os.path.isdir(os.path.join(sdk, "ndk")):
            versions = sorted(os.listdir(os.path.join(sdk, "ndk")), key=lambda v: [int(x) for x in re.findall(r"\d+", v)])
            if versions:
                return Path(sdk) / "ndk" / versions[-1]
    raise SystemExit("Android NDK not found; set ANDROID_NDK_HOME")


def toolchain(ndk):
    host = "windows-x86_64" if os.name == "nt" else ("darwin-x86_64" if sys.platform == "darwin" else "linux-x86_64")
    root = ndk / "toolchains" / "llvm" / "prebuilt" / host
    clang = root / "bin" / ("clang.exe" if os.name == "nt" else "clang")
    return [str(clang), f"--target=aarch64-linux-android{API}", f"--sysroot={root / 'sysroot'}"], root / "sysroot"


def run(cmd, cwd=None):
    result = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"command failed: {' '.join(map(str, cmd))[:300]}\n{result.stderr[-3000:]}")
    return result


def extract(archive, dest):
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        tar.extractall(dest, filter="data")


def build_yara(cc, work, out_dir):
    src = work / f"yara-{YARA_VERSION}"
    if not src.is_dir():
        extract(fetch(f"https://github.com/VirusTotal/yara/archive/refs/tags/v{YARA_VERSION}.tar.gz", work), work)
    objdir = work / "yara-obj"
    objdir.mkdir(exist_ok=True)
    flags = ["-O2", "-fPIC", "-D_GNU_SOURCE", "-DNDEBUG", "-DUSE_LINUX_PROC", "-DHAVE_STDBOOL_H", "-DHAVE_CLOCK_GETTIME",
             "-DHAVE_MEMMEM=1", "-DHAVE_STRLCPY=1", "-DHAVE_STRLCAT=1", "-DDOTNET_MODULE", "-DMACHO_MODULE",
             "-DDEX_MODULE", "-DBUCKETS_128=1", "-DCHECKSUM_1B=1",
             f"-I{src / 'libyara' / 'include'}", f"-I{src / 'libyara'}", f"-I{src}", "-w"]
    sources = [src / "libyara" / f"{name}.c" for name in YARA_CORE]
    sources += [src / "libyara" / "modules" / (m if "/" in m else f"{m}/{m}") for m in YARA_MODULES]
    sources = [s if s.suffix == ".c" else s.with_suffix(".c") for s in sources]

    def compile_one(path):
        obj = objdir / (path.relative_to(src).as_posix().replace("/", "_") + ".o")
        run(cc + flags + ["-c", str(path), "-o", str(obj)])
        return obj

    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        lib_objs = list(pool.map(compile_one, sources))
        cli_common = list(pool.map(compile_one, [src / "cli" / n for n in ("args.c", "common.c", "threading.c")]))
        yara_main = compile_one(src / "cli" / "yara.c")
        yarac_main = compile_one(src / "cli" / "yarac.c")
    for name, main_obj in (("yara", yara_main), ("yarac", yarac_main)):
        run(cc + ["-fPIE", "-pie", "-O2", "-o", str(out_dir / name), str(main_obj)] + [str(o) for o in cli_common + lib_objs] + ["-lm"])
    print("yara", YARA_VERSION, "built with the dex module")


def jni_names(sysroot):
    text = (sysroot / "usr" / "include" / "jni.h").read_text()
    body = text[text.index("struct JNINativeInterface {"):]
    body = body[:body.index("};")]
    slots = []
    for line in body.splitlines():
        line = line.strip()
        if line.startswith("void*") and "reserved" in line:
            slots.append(line.split()[-1].rstrip(";"))
        else:
            m = re.search(r"\(\*(\w+)\)", line)
            if m:
                slots.append(m.group(1))
    lines = [f"#define JNI_SLOTS {len(slots)}", "static const char *JNI_NAMES[JNI_SLOTS] = {"]
    lines += [f'    "{s}",' for s in slots]
    lines += ["};", "#define STUB(i) static long stub_##i(long a0, long a1, long a2, long a3, long a4, long a5) "
              "{ return dispatch(i, a0, a1, a2, a3, a4, a5); }"]
    lines += [f"STUB({i})" for i in range(len(slots))]
    lines += ["static void *STUBS[JNI_SLOTS] = {"] + [f"    (void *)stub_{i}," for i in range(len(slots))] + ["};"]
    return "\n".join(lines) + "\n"


def build_runner(cc, sysroot, work, out_dir):
    gen = work / "runner-gen"
    gen.mkdir(exist_ok=True)
    (gen / "jni_names.h").write_text(jni_names(sysroot))
    run(cc + ["-O2", "-fPIE", "-pie", "-Wall", "-Wno-unused-function", f"-I{gen}", str(HERE / "native" / "runner.c"),
              "-o", str(out_dir / "plugscope-native"), "-ldl"])
    print("plugscope-native built")


def fetch_apkid(work, out_dir):
    src = work / f"APKiD-{APKID_VERSION}"
    if not src.is_dir():
        extract(fetch(f"https://github.com/rednaga/APKiD/archive/refs/tags/v{APKID_VERSION}.tar.gz", work), work)
    target = out_dir / "rules"
    if target.exists():
        shutil.rmtree(target)
    for group in ("dex", "elf", "apk"):
        shutil.copytree(src / "apkid" / "rules" / group, target / group)
    for name in ("LICENSE.GPL", "LICENSE.COMMERCIAL"):
        shutil.copy(src / name, out_dir / name)
    print("APKiD", APKID_VERSION, "rules:", len(glob.glob(str(target / "**" / "*.yara"), recursive=True)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(HERE / "build" / "native"))
    parser.add_argument("--work", default=str(HERE / "build" / "src"))
    args = parser.parse_args()
    out, work = Path(args.out), Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    bin_dir, apkid_dir = out / "opt" / "plugscope-bin", out / "opt" / "apkid"
    bin_dir.mkdir(parents=True, exist_ok=True)
    apkid_dir.mkdir(parents=True, exist_ok=True)
    cc, sysroot = toolchain(find_ndk())
    build_runner(cc, sysroot, work, bin_dir)
    build_yara(cc, work, bin_dir)
    fetch_apkid(work, apkid_dir)


if __name__ == "__main__":
    main()
