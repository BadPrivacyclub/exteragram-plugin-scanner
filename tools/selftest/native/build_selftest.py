"""Builds tools/selftest/native/selftest.c into libpsselftest.so (arm64) with the Android NDK.

    py -3.13 tools/selftest/native/build_selftest.py <out-dir>
"""

import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent.parent / "guest"))
from build_native import find_ndk, toolchain  # noqa: E402

TEXT = b"https://selftest.invalid/native?id=plugscope-native-selftest\0"


def encrypted_blob(size=16384):
    plain = (TEXT + b"\0" * size)[:size]
    out, state = bytearray(), 0x1234567
    for byte in plain:
        state = (state * 1103515245 + 12345) & 0xFFFFFFFF
        out.append(byte ^ ((state >> 16) & 0xFF))
    return bytes(out)


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    cc, _ = toolchain(find_ndk())
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "blob.inc").write_text(",".join(str(b) for b in encrypted_blob()))
        (tmp / "missing.c").write_text("int psmissing_value(void) { return 7; }\n")
        subprocess.run(cc + ["-shared", "-fPIC", "-O2", "-o", str(tmp / "libpsmissing.so"), str(tmp / "missing.c")], check=True)
        subprocess.run(cc + ["-shared", "-fPIC", "-O2", f"-I{tmp}", str(HERE / "selftest.c"), "-o", str(out / "libpsselftest.so"),
                             f"-L{tmp}", "-lpsmissing"], check=True)
    print("wrote", out / "libpsselftest.so")


if __name__ == "__main__":
    main()
