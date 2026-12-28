<div align="center">

# 🦋 Glasswing

**See through Flutter's TLS.**

*Bypass BoringSSL certificate pinning in Flutter Android apps — static `libflutter.so` patching + Frida runtime hooks, no engine rebuild required.*

[![CI](https://github.com/hasharmujahid/glasswing/actions/workflows/ci.yml/badge.svg)](https://github.com/hasharmujahid/glasswing/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Flutter](https://img.shields.io/badge/Flutter-3.32%20to%203.50-42A5F5.svg?logo=flutter)](https://flutter.dev)
[![Android](https://img.shields.io/badge/Android-8.0+-3DDC84.svg?logo=android)](https://www.android.com)
[![Python](https://img.shields.io/badge/Python-3.9+-3776AB.svg?logo=python)](https://python.org)

*The glasswing butterfly's transparent wings let you see straight through — Glasswing does the same to encrypted Flutter traffic.*

**Authorized penetration testing only.**

</div>

---

## Why Glasswing exists

Flutter apps don't use the OS TLS stack. `dart:io`'s `HttpClient` (and therefore every Dart HTTP client — `dio`, generated gRPC, hand-rolled networking) goes through **BoringSSL statically linked inside `libflutter.so`**. That breaks every standard Android SSL-pinning bypass:

| Standard Android technique | On a Flutter app |
|---|---|
| Install a user CA certificate | ❌ ignored — verification happens in BoringSSL, not Android's trust store |
| Hook `TrustManager` / `OkHttp` / `Conscrypt` | ❌ never called for dart:io traffic |
| `objection` / Frida SSL-pinning scripts | ❌ target Java/Kotlin TLS paths that don't exist here |

What about existing Flutter-specific tools? [reFlutter](https://github.com/Impact-I/reFlutter) rebuilds the **entire Flutter engine** from source with a one-line patch — correct but heavy: you need depot_tools, the matching engine commit, and a full ninja build per engine version. It also refuses valid Flutter APKs that don't ship `arm64-v8a/libapp.so` (see the [head-to-head comparison](#head-to-head-glasswing-vs-reflutter) below). Glasswing applies the **same semantic patch directly to the shipped binary** — a few seconds, per APK, no toolchain.

## What it does

Glasswing locates BoringSSL's `ssl_crypto_x509_session_verify_cert_chain` inside `libflutter.so` and overwrites its entry with a **return-true stub** — the binary equivalent of reFlutter's source-level `return true;`:

| Architecture | Stub injected |
|---|---|
| `arm64-v8a` | `mov w0, #1 ; ret` |
| `armeabi-v7a` (thumb) | `movs r0, #1 ; bx lr` |
| `x86_64` | `mov eax, 1 ; ret` |

Certificate verification now always succeeds → the app accepts your interception proxy's certificate → **traffic appears in Burp Suite / mitmproxy**, decrypted.

### Two bypass modes

| Mode | Command | Needs root? | How it works |
|---|---|---|---|
| **Static patch** | `glasswing patch app.apk -o out.apk` | **No** | Patches `libflutter.so` inside the APK, repacks, re-signs. Install the output and browse. |
| **Runtime hook** *(experimental)* | `glasswing hook app.apk` | Yes (frida-server) | Patches the same function **in memory** at process spawn. Original APK untouched on disk. |

`patch --gadget` (embedding frida-gadget) exists but is untested; don't rely on it.

### How it finds the function (no offsets table needed)

Engine versions change constantly, so Glasswing doesn't hardcode offsets. `session_verify_cert_chain` is a member of BoringSSL's `SSL_X509_METHOD` vtable — a block of consecutive function pointers in `.data.rel.ro`, each with one `RELATIVE` dynamic relocation. Glasswing:

1. Scans the ELF relocation table for dense runs of consecutive slots whose addends all point into `.text`
2. Filters runs whose addend sequence is monotonically increasing with ≤2 outliers (translation-unit link order)
3. Validates the candidate whose function body references **both** `"ssl_client"` and `"ssl_server"` — the compiled `ssl->server ? "ssl_client" : "ssl_server"` ternary that lives only inside this function

Checked against nine official Flutter releases from 3.32 to the 3.52 beta (see [Supported Flutter engines](#supported-flutter-engines)), plus real third-party apps from F-Droid. If the search fails, byte signatures from `db/signatures.yaml` are the fallback; `gen-sig` produces entries for new engines in one command. If neither gives a clear answer, Glasswing refuses instead of guessing.

> **32-bit ARM (`armeabi-v7a`):** versions before 0.4.0 patched the wrong function on this ABI, so pinning stayed active. Re-patch any `armeabi-v7a` build made with an older version.

## Supported Flutter engines

Newest stable release tested: **Flutter 3.50.4** (Dart 3.14.4). The current 3.52 beta works too.

| Flutter | Dart | arm64-v8a | armeabi-v7a | x86_64 |
|---|---|---|---|---|
| 3.52.0-0.2.pre (beta) | 3.15.0 | ✅ | ✅ | ✅ |
| 3.51.0-0.3.pre (beta) | 3.15.0 | ✅ | ✅ | ✅ |
| **3.50.4 (stable)** | 3.14.4 | ✅ | ✅ | ✅ |
| 3.47.9 | 3.13.7 | ✅ | ✅ | ☑️ |
| 3.44.9 | 3.12.2 | ✅ | ✅ | ☑️ |
| 3.41.9 | 3.11.5 | ✅ | ✅ | ✅ |
| 3.38.10 | 3.10.9 | ✅ | ✅ | ✅ |
| 3.35.7 | 3.9.2 | ✅ | ✅ | ☑️ |
| 3.32.8 | 3.8.1 | ✅ | ✅ | ☑️ |

✅ The function Glasswing finds in the official engine is
`ssl_crypto_x509_session_verify_cert_chain`, confirmed by the engine's own debug symbols.
☑️ Found through the same string check, but that engine build ships without symbols to confirm it.

This table covers finding the function in the official release engines. Tests on running apps are
listed under [Verified results](#verified-results). Older versions, and apps with a custom-built
engine, may work: `glasswing inspect app.apk` tells you without changing anything.

## What's new in 0.4.0

- **32-bit ARM fixed.** Earlier versions patched the wrong function on `armeabi-v7a`.
- **Split APKs.** `patch`, `inspect` and `hook` work with apps installed from Google Play, from
  files or straight from the device. `glasswing pull` copies an installed app.
- **Traffic routing.** `hook --proxy` sends the app's `dart:io` connections to a normal Burp or
  mitmproxy listener.
- **More reliable hooking.** The agent patches as soon as `libflutter.so` loads, checks the original
  bytes first, and reports success only once the patch is confirmed.
- **`hook --trace`** shows each bypassed certificate check, **`glasswing doctor`** checks your
  setup, and **`patch --report`** writes a JSON record for your documentation.
- **Signing with your own keystore works**, and native libraries are aligned for devices with
  16 KB memory pages.

Changed behaviour: `hook --proxy` used to set the device-wide proxy. That is now
`hook --system-proxy`, and the previous value is restored on exit.

## Install

```bash
pip install .          # from a checkout
# or straight from GitHub:
pip install git+https://github.com/hasharmujahid/glasswing.git
glasswing --version
```

Patched APKs are re-signed with an auto-generated debug keystore
(`~/.glasswing/debug.keystore`) on first use. To sign with your own identity,
pass `--keystore` (plus `--ks-pass` / `--key-alias`) to `glasswing patch`.

**System requirements** (found through `$ANDROID_HOME`, Android Studio's default SDK folder, or `PATH`) — run `glasswing doctor` to check them all:

- Android build-tools (`apksigner`) and a Java runtime — for static patching. `zipalign` is used if present; otherwise a built-in aligner does the job
- `adb` — for `hook`, `pull`, `--package` and `--install`
- Frida **17.x** for `hook` mode — the on-device frida-server must match the major
  version. glasswing serves the Java/ObjC/Swift bridges to `-l` user scripts itself
  (frida 17 no longer bundles them), so community scripts using `Java.perform` work.

## Quick start

```bash
# 0. Is everything installed and is the device ready?
glasswing doctor

# 1. What is this APK? Can the bypass be applied?
glasswing inspect app.apk

# 2a. Static patch — no root needed
glasswing patch app.apk -o app-patched.apk --install

# 2b. Runtime hook — rooted device / emulator with frida-server.
#     Reads the installed app, so the offsets always match, and routes its
#     traffic to Burp/mitmproxy on this computer.
glasswing hook --package com.target.app --proxy 127.0.0.1:8080

# bring your own Frida scripts — loaded into the same session after the bypass
glasswing hook --package com.target.app -l my-interceptor.js -l log-everything.js
```

### Split apps (Google Play)

Apps from Google Play usually consist of several APKs, and `libflutter.so` isn't in `base.apk`.
`patch`, `inspect` and `hook` accept a folder of APKs or an `.apks` / `.xapk` / `.apkm` bundle.
`patch` signs every APK with the same key and writes them to a folder:

```bash
glasswing patch --package com.target.app -o patched/ --install   # straight from the device
glasswing pull com.target.app -o original/                       # or copy it first
glasswing patch original/ -o patched/
```

Android won't install a re-signed app over the original. Uninstall the original first; this
deletes the app's data.

### Getting the traffic into your proxy

`dart:io` ignores Android's proxy setting. With `hook --proxy host:port`, Glasswing redirects the
app's TCP connections to ports 443 and 80 (change with `--ports`) through a small relay on your
computer, which opens ordinary `CONNECT` tunnels to the proxy. Burp and mitmproxy work with their
default listener, and nothing is changed on the device except temporary `adb reverse` entries.
QUIC/UDP is not redirected, and a TLS connection without a server name can't be routed.

A statically patched app needs another way to reach the proxy, such as a VPN-based proxy app or
iptables rules on a rooted device.

### Useful options

| Option | Purpose |
|---|---|
| `hook --trace` | Reports each certificate check that gets bypassed. No reports while the app is online means its traffic uses another TLS stack |
| `hook --no-spawn` | Attaches to the running app |
| `patch --report out.json` | Records hashes, offsets and changed bytes for your pentest documentation |
| `patch --no-sign` | Leaves signing to you |
| `--device SERIAL` | Picks one of several connected devices |

## Runtime hooking — experimental

> ⚠️ **Experimental:** the Frida runtime-hook path is newer than static patching.
> The success rate so far is **promising** — validated end-to-end on a production
> Flutter app (screenshots below) as well as the test corpus — but treat it as a
> preview: keep `glasswing patch` as the battle-tested fallback while `hook`
> matures. The session handling was rewritten in 0.4.0: `bypass active` now only
> appears once the agent has confirmed the patch, and a libflutter.so that doesn't
> match the APK is refused instead of overwritten.

<div align="center">

**One command, two agents, one session** — the SSL-pinning bypass runs alongside
your own Frida scripts (via `-l`), then the app resumes:

<img src="images/runtime-hook-cli.png" alt="glasswing hook: bypass agent and a user script loading together, install-source hooks firing" width="100%">

The same run, seen from the other side — the app's **Flutter `dart:io` traffic
fully decrypted** in Burp Suite (`User-Agent: Dart/3.11 (dart:io)`), while the app
works normally:

<img src="images/runtime-hook-burp-traffic.png" alt="Decrypted dart:io traffic in Burp Suite after glasswing hook" width="100%">

</div>

### Target classification

Not every app with a `libflutter.so` is a valid target. Glasswing inspects every APK for **other native TLS stacks** (Alibaba ANet/SLIGHT_SSL, XQUIC, Cronet, shared `libopenssl.so`, ...) and warns you **before** you waste time:

```
╭─────────────────── Target classification ───────────────────╮
│ Not a pure glasswing target.                               │
│ mixed app: libflutter.so present, but pinning also enforced │
│ by other native stacks — covers only the Flutter layer      │
╰─────────────────────────────────────────────────────────────╯
```

- **Pure Flutter app** → green light, patch and go.
- **Mixed app** → warning: Glasswing still patches the Flutter layer, but the app's *main* traffic may ride a separate pinned stack that Glasswing deliberately does not touch.
- **Non-Flutter app** → refused. Out of scope by design.

## Verified results

Every claim below was reproduced on Android emulators against a hostile HTTPS server presenting an untrusted certificate:

| Target | Flutter version | Mode | Result |
|---|---|---|---|
| pinnedprobe (test corpus) | 3.47.7 | static patch | `HTTP 200` ✅ |
| pinnedprobe | 3.47.7 | Frida runtime hook | `HTTP 200` ✅ |
| pinnedprobe | 3.47.7 | static patch on **rootless production build** | `HTTP 200` ✅ |
| Production app A (F-Droid, real app) | 3.47.5 | static patch | Dart HTTP client intercepted ✅ |
| Flutter engine artifacts | 3.32.8 to 3.52 beta | offline: function located (patch roundtrip on 3.44.9, 3.47.9, 3.50.4) | all 3 ABIs ✅ (armeabi-v7a not yet confirmed on a device) |
| Two production apps (F-Droid) | 3.4x | static patch | locator + patch verified ✅ |
| Control (unpatched) | — | — | `CERTIFICATE_VERIFY_FAILED` ✅ |

### Head-to-head: Glasswing vs reFlutter

Two production Flutter APKs, both tools, same machine — reFlutter refused to
patch either one:

| Test | reFlutter | Glasswing |
|---|---|---|
| **1** — x86_64 Flutter app (Dart 3.13) | ❌ refuses: *"There was no libapp.so (Android)… Make sure there is arm64-v8a/libapp.so in the package"* | ✅ located via struct-locator, patched, re-signed (`signature verified: True`) → `dart:io` traffic decrypted in Burp (`User-Agent: Dart/3.13 (dart:io)`) |
| **2** — x86_64 Flutter app, Dart version not detectable | ❌ same refusal | ✅ located via struct-locator, patched → `/mobile/external/mobile-content/api/v1/Content` decrypted, `app-framework: flutter` visible |

Why: reFlutter keys its patch on finding `arm64-v8a/libapp.so` (and engine-version
assumptions); an APK that ships another ABI or hides the version string gets
refused. Glasswing never reads `libapp.so` — it locates the verify function inside
`libflutter.so` structurally, for every ABI the APK actually ships.

**Test 1 — reFlutter refuses the APK; Glasswing patches it and the traffic decrypts:**

<div align="center">
  <img src="images/comparison-test1-reflutter-fail.png" alt="reFlutter refuses the APK: no libapp.so found" width="49%">
  <img src="images/comparison-test1-glasswing-patch.png" alt="glasswing patch: struct-locator hit, signature verified" width="49%">
  <br>
  <img src="images/comparison-test1-glasswing-traffic.png" alt="Decrypted dart:io traffic in Burp: User-Agent Dart/3.13 (dart:io)" width="86%">
</div>

**Test 2 — same refusal from reFlutter; the app patched and decrypted:**

<div align="center">
  <img src="images/comparison-test2-reflutter-fail.png" alt="reFlutter refuses again: same libapp.so error" width="49%">
  <img src="images/comparison-test2-glasswing-patch.png" alt="glasswing inspect + patch: struct-locator hit" width="49%">
  <br>
  <img src="images/comparison-test2-glasswing-traffic.png" alt="Decrypted traffic in Burp: app-framework flutter, HTTP/2 200" width="86%">
</div>

## Known limitations

- **iOS** not supported (same technique applies to `App.framework` + codesigning; not implemented).
- **Mixed apps** (AliExpress-style): the Flutter layer is patched but ANet/XQUIC/Cronet traffic uses separate pinned stacks — Glasswing warns rather than pretending.
- **WebView traffic** uses the OS TLS stack, not BoringSSL — out of scope; the test harness distinguishes traffic by User-Agent so evidence is never misattributed.
- **New Flutter engine majors**: the locator is structural (works across versions), but validate with `inspect` after major releases; `gen-sig` + a PR to `db/signatures.yaml` is the contribution path.

## Contributing

- `glasswing gen-sig app.apk --version X.Y` → PR-ready signature entry
- CI (`.github/workflows/ci.yml`) validates locate+patch roundtrips against the latest stable engine **weekly** — new engine breakage is caught automatically

## Versioning

Glasswing follows [SemVer](https://semver.org/): releases are tagged `vMAJOR.MINOR.PATCH`.
While pre-`1.0`, new features land in the **minor** version and fixes in the **patch**
version; the Python/CLI surface may still evolve between minors. The single source of
truth for the version is `glasswing.__version__` (packaging reads it dynamically).

## Authorized use only

Glasswing is for **security research and penetration testing** of applications you own, or have **explicit written permission** to assess. Intercepting traffic of apps you are not authorized to test is illegal in most jurisdictions. The authors accept no liability for misuse.

## Credits

- [reFlutter](https://github.com/Impact-I/reFlutter) — proved the `return true;` engine patch works; Glasswing reimplements it as a binary patch
- [BoringSSL](https://github.com/google/boringssl) `ssl_x509.cc` / `x509_vpm.cc` — the source-level ground truth the locator is built on
- The Flutter, Frida, and androguard communities

## License

MIT — see [LICENSE](LICENSE).
