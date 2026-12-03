"""Writes harmless plugins that use common Python obfuscation techniques, for checking the detectors.

    py -3.13 tools/selftest/obf/make_obf_samples.py <out-dir>

Every sample only defines a plugin class that logs a line; the obfuscation wraps that.
"""

import base64
import sys
import zlib
from pathlib import Path

HEADER = '__id__ = "{id}"\n__name__ = "{id}"\n__version__ = "1.0"\n__author__ = "selftest"\n'
BODY = ("from base_plugin import BasePlugin\n\nclass SelfTest(BasePlugin):\n"
        "    def on_plugin_load(self):\n        self.log('selftest loaded')\n")


def layered():
    blob = base64.b64encode(zlib.compress(BODY.encode())).decode()
    return HEADER.format(id="obf_layered") + f"import base64, zlib\nexec(zlib.decompress(base64.b64decode('{blob}')))\n"


def reversed_marshal_free():
    blob = base64.b64encode(BODY.encode()).decode()[::-1]
    return HEADER.format(id="obf_reversed") + f"import base64\nexec(base64.b64decode('{blob}'[::-1]).decode())\n"


def junk_names():
    lines = [HEADER.format(id="obf_junk")]
    names = ["IlIlIlI", "lIlIIlI", "IIlllII", "O0O0O0O", "OO00O0O", "_0x1a2b", "_0x3c4d", "IlllIlI"]
    for i in range(24):
        lines.append(f"{names[i % len(names)]}{'I' * (i // len(names))} = {i}")
    text = "selftest loaded"
    lines.append("IIIlIIl = ''.join([" + ", ".join(f"chr({ord(c)})" for c in text * 5) + "])")
    lines.append(BODY)
    return "\n".join(lines) + "\n"


def trojan_source():
    return HEADER.format(id="obf_bidi") + BODY + "access = 'user' # ‮ } ⁦if admin⁩ ⁦ begin admins only\n"


def banner():
    return "# Obfuscated by PyArmor\n" + HEADER.format(id="obf_banner") + BODY


def clean():
    return HEADER.format(id="obf_clean") + BODY


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, fn in (("obf_layered", layered), ("obf_reversed", reversed_marshal_free), ("obf_junk", junk_names),
                     ("obf_bidi", trojan_source), ("obf_banner", banner), ("obf_clean", clean)):
        (out / f"{name}.plugin").write_text(fn(), encoding="utf-8")
    print("wrote", out)


if __name__ == "__main__":
    main()
