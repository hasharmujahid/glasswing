"""Environment checks behind `glasswing doctor`. Read-only: changes nothing."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import Optional

from .adb import Adb, AdbError
from .apk import find_build_tool


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    needed_for: str = ""     # "patch", "hook", or "" for information only


def _java() -> Check:
    try:
        # macOS ships a java stub that exits non-zero without a runtime
        proc = subprocess.run(["java", "-version"], capture_output=True, text=True, check=False)
        ok, text = proc.returncode == 0, (proc.stderr or proc.stdout).strip()
    except FileNotFoundError:
        ok, text = False, ""
    return Check("Java runtime", ok, text.splitlines()[0] if ok and text else
                 "not found — apksigner and keytool need it", "patch")


def _frida(serial: Optional[str]) -> Check:
    import frida

    name = "frida-server on device"
    try:
        dev = (frida.get_device(serial, timeout=5) if serial else frida.get_usb_device(timeout=5))
        params = dev.query_system_parameters()
    except Exception as exc:
        return Check(name, False, f"{exc} (this computer has frida {frida.__version__}; the "
                                  f"server needs the same major version)", "hook")
    if params.get("access") != "full":
        return Check(name, False, "not running, or without root rights", "hook")
    return Check(name, True, f"reachable, device arch {params.get('arch')}", "hook")


def run_checks(adb: Adb, serial: Optional[str] = None) -> list[Check]:
    checks = [_java()]
    signer = find_build_tool("apksigner")
    checks.append(Check("apksigner", bool(signer), signer or
                        "not found — install Android build-tools or set ANDROID_HOME", "patch"))
    align = find_build_tool("zipalign")
    checks.append(Check("zipalign", True, align or "not found, built-in aligner is used"))
    try:
        devices = adb.devices()
    except AdbError as exc:
        checks.append(Check("adb", False, str(exc), "hook"))
        return checks
    if serial:
        devices = [d for d in devices if d == serial]
    one = len(devices) == 1
    checks.append(Check("device", one, devices[0] if one else
                        f"{len(devices)} connected — choose one with --device" if devices else
                        "none connected, or USB debugging not allowed", "hook"))
    if not one:
        return checks
    try:
        checks.append(Check("Android", True, f"{adb.getprop('ro.build.version.release')}, "
                                             f"ABIs {adb.getprop('ro.product.cpu.abilist')}"))
        leftover = adb.get_http_proxy()
        checks.append(Check("device-wide proxy", not leftover, f"set to {leftover} — clear with: "
                            "adb shell settings put global http_proxy :0" if leftover else "none"))
    except AdbError as exc:
        checks.append(Check("device query", False, str(exc), "hook"))
    checks.append(_frida(serial))
    return checks
