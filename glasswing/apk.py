"""APK zip handling: extract, repack, and re-sign an APK.

Key detail: Android requires uncompressed, 4-byte-aligned native libraries
(`lib/**/*.so`) when `extractNativeLibs=false`. Most modern Flutter builds ship
that way, so when we repack we must preserve that property or the app crashes on
install with a packaging error. We therefore re-write entries with
`compress_type=ZIP_STORED` for .so files and page-align them with zipalign
before signing.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import zipfile
from typing import Optional

STORED = zipfile.ZIP_STORED
DEFLATED = zipfile.ZIP_DEFLATED

DEFAULT_DEBUG_KEYSTORE = os.path.expanduser("~/.glasswing/debug.keystore")
KS_PASS = "glasswing"
KEY_ALIAS = "glasswing"

# Fixed timestamp for archive entries: keeps repacks byte-reproducible.
_ZIP_EPOCH = (2026, 1, 1, 0, 0, 0)


def sdk_root() -> Optional[str]:
    """The Android SDK: $ANDROID_HOME, or where Android Studio puts it."""
    env = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if env:
        return env
    for path in ("~/Library/Android/sdk", "~/Android/Sdk"):
        if os.path.isdir(os.path.expanduser(path)):
            return os.path.expanduser(path)
    return None


def find_build_tool(name: str) -> Optional[str]:
    """Locate an Android build-tool binary in the SDK, or on PATH."""
    home = sdk_root()
    if home:
        bt_root = os.path.join(home, "build-tools")
        if os.path.isdir(bt_root):
            versions = sorted(
                os.listdir(bt_root),
                key=lambda v: [int(x) for x in v.split(".") if x.isdigit()] or [9999],
                reverse=True,
            )
            for ver in versions:
                candidate = os.path.join(bt_root, ver, name)
                if os.path.isfile(candidate):
                    return candidate
    found = shutil.which(name)
    return found


def run_zipalign(src: str, dst: str) -> str:
    """Align the repacked APK (`src` → `dst`).

    Native libraries are aligned to 16 KB where zipalign supports it (build-tools
    35+): devices with 16 KB pages can't map a 4 KB-aligned library, and 16 KB
    alignment is valid on 4 KB devices too. Without zipalign the built-in
    aligner does the same job."""
    exe = find_build_tool("zipalign")
    if not exe:
        return align_zip(src, dst)
    if subprocess.run([exe, "-f", "-P", "16", "4", src, dst],
                      capture_output=True, check=False).returncode != 0:
        subprocess.run([exe, "-f", "-p", "4", src, dst], check=True)
    return dst


_ALIGN_EXTRA_ID = 0xD935   # Android's zip-alignment extra field (same as apksigner)
_SO_ALIGN = 16384
_ENTRY_ALIGN = 4


def align_zip(src: str, dst: str) -> str:
    """Pure-Python zipalign: pad stored entries so their data is aligned."""
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info)
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.create_system = info.create_system
            if info.compress_type == STORED and data:
                align = _SO_ALIGN if info.filename.endswith(".so") else _ENTRY_ALIGN
                raw_name = info.filename.encode("utf-8")
                # field = id(2) + size(2) + alignment(2) + zero padding
                start = zout.fp.tell() + 30 + len(raw_name) + 6
                pad = -start % align
                zi.extra = struct.pack("<HHH", _ALIGN_EXTRA_ID, 2 + pad, align) + b"\0" * pad
            zout.writestr(zi, data)
    return dst


def data_offset(apk_path: str, entry: str) -> int:
    """File offset of an entry's data (local header + name + extra field)."""
    with zipfile.ZipFile(apk_path) as zf, open(apk_path, "rb") as fh:
        off = zf.getinfo(entry).header_offset
        fh.seek(off + 26)
        name_len, extra_len = struct.unpack("<HH", fh.read(4))
    return off + 30 + name_len + extra_len


def ensure_debug_keystore(keystore_path: Optional[str] = None) -> str:
    """Return the keystore to sign with.

    The default debug keystore is created on first use. A keystore the user
    named must exist: silently creating one would sign with the wrong identity."""
    if keystore_path:
        if not os.path.isfile(keystore_path):
            raise RuntimeError(f"keystore not found: {keystore_path}")
        return keystore_path
    ks = DEFAULT_DEBUG_KEYSTORE
    os.makedirs(os.path.dirname(ks), exist_ok=True)
    if not os.path.isfile(ks):
        _run_tool("keytool (needs a Java runtime)",
            [
                "keytool", "-genkeypair",
                "-storetype", "PKCS12",
                "-keystore", ks,
                "-storepass", KS_PASS,
                "-keypass", KS_PASS,
                "-alias", KEY_ALIAS,
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-validity", "10000",
                "-dname", "CN=glasswing, OU=Pentest, O=Security, L=Internet, S=Internet, C=O1",
            ],
        )
    return ks


def _run_tool(label: str, cmd: list[str], env: Optional[dict] = None) -> None:
    """Run an external tool; turn any failure into one readable RuntimeError."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, env=env)
    except FileNotFoundError as exc:
        raise RuntimeError(f"{label} not found: {cmd[0]}") from exc
    if proc.returncode != 0:
        reason = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"{label} failed: {reason or f'exit code {proc.returncode}'}")


def sign_apk(
    apk_path: str,
    keystore_path: Optional[str] = None,
    ks_pass: str = KS_PASS,
    key_alias: str = KEY_ALIAS,
    key_pass: Optional[str] = None,
) -> str:
    """Sign an APK with apksigner (v1+v2 schemes). Returns the same path.

    `key_pass` defaults to `ks_pass`. Passwords go through the environment, not
    the command line, so they don't show up in the process list."""
    exe = find_build_tool("apksigner")
    if not exe:
        raise RuntimeError(
            "apksigner not found — install Android build-tools or set ANDROID_HOME."
        )
    ks = ensure_debug_keystore(keystore_path)
    env = dict(os.environ, GLASSWING_KS_PASS=ks_pass, GLASSWING_KEY_PASS=key_pass or ks_pass)
    _run_tool("apksigner", [
        exe, "sign",
        "--ks", ks,
        "--ks-pass", "env:GLASSWING_KS_PASS",
        "--key-pass", "env:GLASSWING_KEY_PASS",
        "--ks-key-alias", key_alias,
        "--v1-signing-enabled", "true",
        "--v2-signing-enabled", "true",
        apk_path,
    ], env=env)
    return apk_path


def verify_signature(apk_path: str) -> bool:
    """Verify a signed APK with apksigner; False if verification fails."""
    exe = find_build_tool("apksigner")
    if not exe:
        return False
    proc = subprocess.run(
        [exe, "verify", apk_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return proc.returncode == 0


def repack_apk(
    apk_path: str,
    out_path: str,
    *,
    replacements: Optional[list[tuple[str, bytes]]] = None,
    added_files: Optional[list[tuple[str, bytes]]] = None,
    removed: Optional[list[str]] = None,
    work_dir: Optional[str] = None,
) -> str:
    """Rebuild an APK file from `apk_path` with modifications applied.

    Preserves APK entry order (manifest first) and stores native libraries
    uncompressed so Android's `extractNativeLibs=false` layout still works —
    zipalign -p then page-aligns them correctly.

    Args:
        replacements: list of (entry_name, new_bytes) swapped in-place.
        added_files: list of (entry_name, bytes) appended to the archive; one
            that already exists replaces the original (Android rejects APKs
            with duplicate entries).
        removed: entry names to drop entirely.
        work_dir: scratch directory (defaults to a new temp dir).
    Returns `out_path`.
    """
    replacements = replacements or []
    added = added_files or []
    removed = set(removed or []) | {name for name, _ in added}
    replace_map = dict(replacements)

    tmp_out = out_path + ".tmp"
    tmp_align = out_path + ".align"

    try:
        with zipfile.ZipFile(apk_path) as src, zipfile.ZipFile(
            tmp_out, "w", compression=zipfile.ZIP_DEFLATED
        ) as dst:
            for info in src.infolist():
                if info.filename in removed:
                    continue
                data = replace_map.pop(info.filename, None)
                if data is None:
                    data = src.read(info.filename)
                # Android requires lib/*.so AND resources.arsc uncompressed when
                # extractNativeLibs=false / targetSdk>=30 (the latter must also be
                # 4-byte aligned — zipalign handles alignment either way we STORE both).
                # Everything else keeps its original mode: apps open stored assets
                # (media, fonts) by file descriptor, which fails once compressed.
                compression = STORED if (info.filename.endswith(".so") or
                                         info.filename == "resources.arsc" or
                                         info.compress_type == STORED) else DEFLATED
                # Preserve original manifest compression level for v2 signature perf.
                zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                zi.compress_type = compression
                zi.external_attr = info.external_attr
                zi.create_system = 0
                dst.writestr(zi, data)
            for name, blob in added:
                zi = zipfile.ZipInfo(name, date_time=_ZIP_EPOCH)
                zi.compress_type = STORED if name.endswith(".so") else DEFLATED
                zi.external_attr = 0o755 << 16
                zi.create_system = 0
                dst.writestr(zi, blob)

        if replace_map:
            leftovers = ", ".join(sorted(replace_map))
            raise ValueError(f"replacement targets not found in apk: {leftovers}")

        # zipalign -p 4: page-align .so libraries; required for extractNativeLibs=false.
        run_zipalign(tmp_out, tmp_align)
        os.replace(tmp_align, out_path)
    finally:
        for leftover in (tmp_out, tmp_align):
            if os.path.exists(leftover):
                os.remove(leftover)
    if work_dir:
        shutil.rmtree(work_dir, ignore_errors=True)
    return out_path
