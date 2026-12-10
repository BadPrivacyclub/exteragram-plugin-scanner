<p align="center"><img src="docs/icon.svg" width="128" height="128" alt="PlugScope icon"></p>

<h1 align="center">exteraGram Plugin Scanner (PlugScope)</h1>

<p align="center">Run exteraGram plugins in a real VM on your phone and see what they actually do.</p>

[Русская версия](README.ru.md)

An Android app that audits exteraGram plugins (`.plugin`, `.elyx`) before you trust them. Each plugin runs inside a real
KVM virtual machine on the phone, in an emulated exteraGram with bait account data, while every connection, file access,
hook, dynamically compiled piece of code and loaded binary is recorded and checked against a rule set.

No root needed: the VM is started through [Shizuku](https://shizuku.rikka.app/) with the shell user's Android
Virtualization Framework permissions.

## What it does

- **Static analysis**: AST facts, decoded embedded blobs (DEX, ELF, zip), obfuscation markers, metadata.
- **Dynamic analysis in a VM**: the plugin is imported and driven through its entry points: `on_plugin_load`, settings,
  menu items, request/update/send hooks, Xposed and partial hook callbacks, app events, deferred tasks, a second "aged"
  pass weeks later with relaunches.
- **Network sinkhole**: kernel-level redirection, fake DNS (NXDOMAIN for generated names), TLS interception with per-SNI
  certificates, honeytoken search in all outgoing data, dead-drop aware responses.
- **Remote code detection**: code compiled from a server response, downloaded modules that get imported, stage loaders.
- **Binaries**: DEX files and native libraries are collected from the package, from embedded blobs, from disk writes and
  from memory at `dlopen` time (memfd), then analysed with [Detect It Easy](https://github.com/horsicq/DIE-engine)
  inside the VM, an ELF parser (imports, JNI exports, encrypted sections) and DEX heuristics.
- **DEX analysis** with [androguard](https://github.com/androguard/androguard): API use per method, behaviours in the spirit of
  [Quark-engine](https://github.com/quark-engine/quark-engine) (for example "reads MessagesStorage and opens a connection"),
  hidden strings recovered by running the DEX's own static decryptors in a small Dalvik interpreter, and decompiled
  classes with the decrypted values added as comments. The classes the Python side of the plugin calls are linked to
  what they do inside the DEX.
- **Native libraries run in the VM**: `plugscope-native` loads arm64 libraries through the phone's bionic linker under a
  fake `JavaVM`/`JNIEnv`, logs JNI calls and `RegisterNatives`, stubs missing dependencies, and dumps memory after the
  constructors and `JNI_OnLoad`. Bytes that differ from the file outside relocation targets reveal code decrypted at
  load time; the recovered image is analysed again.
- **Obfuscators**: Python (PyArmor, Hyperion, BlankOBF, Kramer and others by signature; layered exec/decode chains from
  embedded payloads, marshal, junk identifiers, strings built from character codes, hidden builtins, Trojan Source
  characters, bytecode-only modules) and DEX (identifier dictionaries source code cannot produce, string encryption,
  control flow flattening, reflection with decrypted names, Allatori/StringFog/Paranoid/Obfuscapk markers), with plain
  R8 minification kept apart.
- **Plugin dependencies**: library plugins a plugin imports (ZwyLib and others) are sent with it and loaded first in the
  sandbox; missing ones are reported.
- **Threat database**: [plugscope-intel](https://github.com/BadPrivacyclub/plugscope-intel) holds campaigns, C2 and
  dead-drop indicators, hashes of known samples, an allowlist and extra rules. The app downloads signed updates
  (Ed25519, versions only go up), marks known samples before the VM starts and names the campaign in the report;
  the "Suggest indicators" button prepares an issue for the database.
- **Packers and protectors**: Detect It Easy plus the [APKiD](https://github.com/rednaga/APKiD) rules on a yara build with
  the dex module.
- **Artifact tree**: every binary and code stage records where it came from (embedded, archive member, downloaded,
  written to disk, unpacked from memory), and the report shows it as a tree.
- **Optional network replay**: the VM never goes online. GET requests the plugins made are fetched by the phone and
  served to them in the next round, so downloaded stages, DEX and native libraries reach the analysis.
- **Anti-VM hardening**: the plugin sees Python 3.11 under a Chaquopy path, an Android file system view, a plausible
  `/proc`, an app uid, real-looking DNS/HTTP behaviour, a Java API that raises errors for members that do not exist, and
  a clock that jumps forward instead of patched sleeps.
- **Rules** are a YAML file editable in the app (`guest/harness/rules.yaml`), with Russian and English texts.
- Installed plugins can be exported exactly through the exteraGram dev server (a temporary read-only agent), and the
  live hook registry is shown.

## Requirements

- An arm64 Android device with AVF and `/dev/kvm` (`adb shell /apex/com.android.virt/bin/vm info`).
- Shizuku running (wireless debugging is enough).
- For installed-plugin export: exteraGram plugin developer mode, and a one-time wireless debugging pairing in the app.

## Building

The guest image is built on the host and bundled into the APK.

```bash
# 1. Detect It Easy with its Termux libraries (the app adds the phone's own bionic runtime at scan time)
python3 guest/build_die.py

# 2. yara with the dex module, the native runner (Android NDK) and the APKiD rules
python3 guest/build_native.py

# 3. Guest kernel and initramfs (Alpine 3.19 aarch64, Python 3.11, harness, Java API index)
#    The Java API index is generated from android.jar and an exteraGram source checkout
python3 guest/build_guest.py --exteragram ../exteraGram-main

# 4. The app
cd android && ./gradlew assembleRelease
```

Releases are built by GitHub Actions (`.github/workflows/release.yml`) for every pushed `v*` tag. For a stable APK
signature across releases add the repository secrets `PLUGSCOPE_KEYSTORE_B64` (base64 of a keystore),
`PLUGSCOPE_KEYSTORE_PASSWORD`, `PLUGSCOPE_KEY_ALIAS` and `PLUGSCOPE_KEY_PASSWORD`; without them each build is signed
with a temporary debug key.

`tools/run_job.py out.json plugin1.plugin ...` runs a scan from a PC over adb (add `--online` for network replay), which
is handy when working on the harness. `tools/selftest/antivm_probe.plugin` reports what a plugin can see of the sandbox.

## Layout

| Path | Purpose |
|------|---------|
| `android/` | The app: Shizuku user service, ADB bridge, scanner, Compose UI |
| `guest/build_guest.py` | Builds the guest kernel and initramfs from Alpine packages |
| `guest/build_die.py` | Prepares Detect It Easy (Termux build) with its library closure |
| `guest/javaindex.py` | Java API index from android.jar and exteraGram sources |
| `guest/harness/` | In-VM supervisor, sandbox, Java/SDK emulation, sinkhole, binary analysis, rules |
| `tools/` | PC runner and the anti-VM self-test plugin |

`tools/selftest/dex/make_probe.py` and `tools/selftest/native/build_selftest.py` build harmless samples with hidden
strings, a self-decrypting section and a stubbed dependency to check the analyzers.

## Third-party components

The guest image bundled in the APK contains Alpine Linux packages, Detect It Easy (MIT), yara (BSD-3-Clause), androguard
(Apache-2.0), networkx (BSD-3-Clause) and the APKiD rules (GPL-3.0 or commercial license, see `opt/apkid` in the image).
The app uses the Roboto Flex and JetBrains Mono fonts (SIL Open Font License 1.1).

## Safety notes

- Plugins under analysis never run on the host; only inside the VM.
- Network replay sends requests from your phone and IP. Only GET requests without bait data are sent, and the VM holds
  no real account data.
- A verdict says what the code does, not who wrote it. Opaque protection (encrypted native code) is reported as such.

## Changelog

### 1.0.3
- Compressed blobs (base64 + zlib or gzip) embedded in the plugin source are inflated and scanned as ELF/DEX
  artifacts, so a hidden native library is analysed and matched by its hash instead of being skipped.
- New rule: an embedded binary that builds account deletion or session reset TL requests next to `sendRequest` is
  critical; logout and chat or message deletion requests are reported as a capability.
- Threat database: Culprit Detector targeted wiper and samples shared by Malware Blocker.

### 1.0.2
- Threat database from [plugscope-intel](https://github.com/BadPrivacyclub/plugscope-intel): signed with Ed25519 and
  accepted only with a newer version; checked every 12 hours or on request; a copy is bundled in the APK.
- Known samples are marked in the plugin list before a scan; reports show the matched campaign and its indicators,
  including those that appear only in stages decoded in the VM.
- Rules delivered with the database, allowlisted plugins keep only behaviour findings, "Suggest indicators" opens a
  prefilled issue in the database repository.

### 1.0.1
- Python and DEX obfuscator detection (see above); obfuscation is listed in the overview and per DEX file.
- Fewer false positives: static "could do" findings stay at caution unless observed behaviour backs them up; update
  checks and downloads from GitHub, cosmetic hooks on plugin screens and plugin data files no longer count as risky.
- Plugins that import other plugins run with the real library in the VM.
- Native runner works in the VM on the device, passes the library path to its methods and keeps the byte arrays they
  return, so overlays decrypted by JNI code (Chimera NFT) are recovered and analysed.
- Releases install over each other: stable signing key and versionCode derived from the version.

### 1.0.0
- Material 3 redesign: verdict summary with main reasons, findings linked to hosts and artifacts, network by host,
  artifact tree, code viewer, comparison with the previous scan, HTML export, light/dark and brand colors.
- DEX analysis with androguard (behaviour per method, decrypted strings, decompiled classes), native libraries run in
  the VM under a fake JNI, yara with the dex module and APKiD rules, new icon.

### 0.2.0
- First release: plugins run in a KVM virtual machine through Shizuku, emulated exteraGram with bait data, network
  sinkhole with TLS interception, Detect It Easy, optional network replay, anti-VM hardening, YAML rules, English and
  Russian UI.

## Findings so far

Campaigns found with this tool in plugins shared through unverified channels:

- Loader `# автообновление`: `extera-plugins-updater.club`, token `FSiI5NDNnsPJU0_N8jOZKJp1TJAvhTg7`, downloads
  `sync_runtime` into `files/sync_rt` and keeps an ID in `files/.data_sync`.
- Loader `# === injected ===`: base64 + XOR stub, C2 resolved through `raw.githubusercontent.com/nikinikita599-cloud`,
  a Google Docs document and `t.me/s/test737374`, fallback `81.29.146.143` / `89.125.129.100`, `GET :8080/api/v1/rt`
  with token `FtrlfEoP92dGUlwFANd9fyvU0aFxl3L_`, executes the response, ID in `files/.did`.
- Chimera NFT (`chimeranft`, `.elyx`): a three-layer loader. The Python runtime is encrypted with a key derived from a
  server share that `chimera.xarmaq.tech/api/v1/key/<build>?uid=<telegram id>` issues per user, and runs only from
  memory; the core DEX (455 classes) is an encrypted overlay inside `libtdcompat.so`, opened by its JNI method
  `nativeOpenCore` after debugger checks. The native runner recovers the core in the VM without the server. The core
  hooks Telegram to fake Star Gift messages and rewrites gift replies; the user ID is sent to the licensing server.
- Culprit Detector (`culprit-wiper`): a working diagnostics plugin that writes an embedded `libculprit.so` and loads
  it. On load the library waits 30 to 600 seconds, checks that it runs inside the messenger and compares every
  logged-in account with hardcoded lists of 59 user IDs and 68 usernames. For a match it deletes owned channels,
  clears every dialog, ends sessions and sends `account.deleteAccount` with the reason
  "Automatic (Culprit Detector +SQ).". The lists are not published.
