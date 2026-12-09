"""Host-side test runner: packs plugins into a job, boots the guest on the phone over adb and
decodes the report. Mirrors what the Android app does through Shizuku.

    py -3.13 -I tools/run_job.py out.json plugin1.plugin plugin2.elyx ... [--dep library.elyx] [--intel intel.json] [--online]
"""

import base64
import gzip
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "guest"))
from build_guest import Cpio  # noqa: E402

ADB = os.path.join(os.environ["LOCALAPPDATA"], "Android", "Sdk", "platform-tools", "adb.exe")
REMOTE = "/data/local/tmp/plugscope"
BIONIC_FILES = [
    ("/apex/com.android.runtime/bin/linker64", "system/bin/linker64"),
    ("/apex/com.android.runtime/lib64/bionic/libc.so", "system/lib64/libc.so"),
    ("/apex/com.android.runtime/lib64/bionic/libm.so", "system/lib64/libm.so"),
    ("/apex/com.android.runtime/lib64/bionic/libdl.so", "system/lib64/libdl.so"),
    ("/system/lib64/ld-android.so", "system/lib64/ld-android.so"),
    ("/system/lib64/liblog.so", "system/lib64/liblog.so"),
    ("/system/lib64/libz.so", "system/lib64/libz.so"),
]


def adb(*args, check=True, **kwargs):
    return subprocess.run([ADB, *args], check=check, capture_output=True, **kwargs)


def build_job(plugins, nonce, budget, rules_file=None, diagnose=None, cache=None, deps=(), intel=None):
    cpio = Cpio()
    entries = []
    for i, path in enumerate(list(plugins) + list(deps)):
        data = Path(path).read_bytes()
        entries.append({"file": f"plugins/{i}.bin", "name": Path(path).name,
                        "role": "dependency" if i >= len(plugins) else "target"})
        cpio.add_file(f"job/plugins/{i}.bin", data)
    config = {"nonce": nonce, "budget": budget, "step_timeout": 4, "plugins": entries, "epoch": time.time(), "passes": 2,
              "timezone": "Europe/Moscow", "die": True, "network": {"mode": "replay" if cache is not None else "off",
                                                                    "cache": cache or {}}}
    if diagnose:
        config["diagnose"] = diagnose
    cpio.add_file("job/config.json", json.dumps(config).encode())
    if rules_file:
        cpio.add_file("job/rules.yaml", Path(rules_file).read_bytes())
    if intel:
        cpio.add_file("job/intel.json", Path(intel).read_bytes())
    # The app appends the phone's bionic runtime for Detect It Easy; do the same here.
    for source, target in BIONIC_FILES:
        data = adb("exec-out", "cat", source, check=False).stdout
        if data.startswith(b"ELF"):
            cpio.add(target, 0o100755 if target.endswith("linker64") else 0o100644, data)
    return gzip.compress(cpio.serialize(), mtime=0)


def run_vm(plugins, diagnose, cache, deps=(), intel=None):
    nonce = secrets.token_hex(8)
    job = build_job(plugins, nonce, budget=20, diagnose=diagnose, cache=cache, deps=deps, intel=intel)
    tmp = ROOT / "guest" / "build" / "job.cpio.gz"
    tmp.write_bytes(job)
    adb("push", str(ROOT / "guest" / "build" / "out" / "initrd.img"), f"{REMOTE}/initrd.img")
    adb("push", str(ROOT / "guest" / "build" / "out" / "Image"), f"{REMOTE}/Image")
    adb("push", str(tmp), f"{REMOTE}/job.cpio.gz")
    config = {
        "name": "plugscope", "kernel": f"{REMOTE}/Image", "initrd": f"{REMOTE}/run.img",
        "params": "console=hvc0 quiet panic=-1", "protected": False, "memory_mib": 1536, "platform_version": "~1.0",
    }
    adb("shell", f"cat > {REMOTE}/run.json", input=json.dumps(config).encode())
    started = time.time()
    script = (f"cd {REMOTE} && cat initrd.img job.cpio.gz > run.img && rm -f console.txt && "
              f"timeout 1800 /apex/com.android.virt/bin/vm run --cpu-topology match_host --console console.txt run.json "
              f">vm.log 2>&1; echo rc=$?")
    result = adb("shell", script, check=False)
    print(result.stdout.decode().strip(), f"in {time.time() - started:.1f}s")
    console = adb("shell", f"cat {REMOTE}/console.txt").stdout.decode("utf-8", "replace").replace("\r", "")
    lines = console.split("\n")
    payload, inside = [], False
    for line in lines:
        if line.startswith(f"PLUGSCOPE-REPORT-BEGIN {nonce}"):
            inside = True
            continue
        if line.startswith(f"PLUGSCOPE-REPORT-END {nonce}"):
            break
        if inside:
            payload.append(line.strip())
        elif line.startswith(("PLUGSCOPE-FATAL", "PLUGSCOPE-DIAG", "PLUGSCOPE-WARN")) or "Traceback" in line:
            print(line[:300])
    if not payload:
        print("no report; console tail:")
        print("\n".join(lines[-40:]))
        sys.exit(1)
    return json.loads(gzip.decompress(base64.b64decode("".join(payload))))


def fetch(request, limit=16 * 1024 * 1024):
    """Fetches one GET request the sandboxed plugin made, with its own headers, for replay in the next round."""
    import urllib.error
    import urllib.request
    req = urllib.request.Request(request["url"], headers={k.title(): v for k, v in request.get("headers", {}).items()})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body, status, ctype = resp.read(limit), resp.status, resp.headers.get("Content-Type", "application/octet-stream")
    except urllib.error.HTTPError as e:
        body, status, ctype = e.read(limit), e.code, e.headers.get("Content-Type", "text/html")
    except Exception as e:
        print("  fetch failed:", request["url"], e)
        return {"error": str(e)[:200]}
    print(f"  fetched {status} {len(body)} B {request['url']}")
    return {"status": status, "content_type": ctype, "body": base64.b64encode(body).decode()}


def main():
    args = sys.argv[1:]
    online = "--online" in args
    args = [a for a in args if a != "--online"]
    # --dep <file>: a library plugin loaded for the plugins that import it, not reported on its own.
    deps = [args[i + 1] for i, a in enumerate(args) if a == "--dep"]
    args = [a for i, a in enumerate(args) if a != "--dep" and (i == 0 or args[i - 1] != "--dep")]
    # --intel <intel.json>: threat database to match against (the app sends its verified copy).
    intel = next((args[i + 1] for i, a in enumerate(args) if a == "--intel"), None)
    args = [a for i, a in enumerate(args) if a != "--intel" and (i == 0 or args[i - 1] != "--intel")]
    out, plugins = args[0], args[1:]
    diagnose = [line for line in os.environ.get("PS_DIAG", "").split(";;") if line.strip()]
    cache = {} if online else None
    for round_no in range(1, 4 if online else 2):
        report = run_vm(plugins, diagnose, cache, deps, intel)
        if not online:
            break
        wanted = [r for p in report["plugins"] for r in p.get("fetch_requests", []) if r["key"] not in cache]
        print(f"round {round_no}: {len(wanted)} new requests")
        if not wanted:
            break
        for request in wanted:
            result = fetch(request)
            if result is not None:
                cache[request["key"]] = result
        report["network_rounds"] = round_no
    Path(out).write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    for p in report["plugins"]:
        top = ", ".join(f"{f['severity']}:{f['id']}" for f in p.get("findings", [])[:6])
        print(f"{p.get('verdict', '?'):10} {p.get('score', 0):3} {p.get('file_name')}  [{top}]")


if __name__ == "__main__":
    main()
