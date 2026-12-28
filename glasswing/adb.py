"""Thin adb wrapper: every device command goes through here."""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Optional

from .apk import sdk_root


class AdbError(RuntimeError):
    """adb is missing, or a device command failed."""


def _adb_path() -> str:
    found = shutil.which("adb")
    if not found and sdk_root():
        candidate = os.path.join(sdk_root(), "platform-tools", "adb")
        found = candidate if os.path.isfile(candidate) else None
    return found or "adb"


class Adb:
    def __init__(self, serial: Optional[str] = None):
        self.serial = serial

    def run(self, *args: str, timeout: float = 60) -> str:
        cmd = [_adb_path(), *(["-s", self.serial] if self.serial else []), *args]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  check=False, timeout=timeout)
        except FileNotFoundError as exc:
            raise AdbError("adb not found — install Android platform-tools") from exc
        except subprocess.TimeoutExpired as exc:
            raise AdbError(f"adb {args[0]} timed out") from exc
        if proc.returncode != 0:
            raise AdbError((proc.stderr or proc.stdout).strip() or f"adb {args[0]} failed")
        return proc.stdout.strip()

    def devices(self) -> list[str]:
        """Serials of devices that are ready (not offline / unauthorized)."""
        lines = self.run("devices").splitlines()[1:]
        return [ln.split()[0] for ln in lines if ln.split()[1:2] == ["device"]]

    def getprop(self, name: str) -> str:
        return self.run("shell", "getprop", name)

    def pull_package(self, package: str, dest: str) -> list[str]:
        """Copy every APK of an installed app into `dest`."""
        try:
            listing = self.run("shell", "pm", "path", package)
        except AdbError as exc:
            if str(exc).startswith(("adb not found", "error:")) or "device" in str(exc):
                raise
            listing = ""      # pm exits 1 without output for unknown packages
        remote = [ln[len("package:"):].strip() for ln in listing.splitlines()
                  if ln.startswith("package:")]
        if not remote:
            raise AdbError(f"{package} is not installed on the device")
        os.makedirs(dest, exist_ok=True)
        local = []
        for path in remote:
            target = os.path.join(dest, os.path.basename(path))
            self.run("pull", path, target, timeout=600)
            local.append(target)
        return local

    def install(self, apks: list[str]) -> None:
        verb = ["install"] if len(apks) == 1 else ["install-multiple"]
        self.run(*verb, "-r", *apks, timeout=600)

    # -- proxy plumbing -----------------------------------------------------

    def reverse(self, port: int) -> None:
        """Make the device's 127.0.0.1:port reach this computer's port."""
        self.run("reverse", f"tcp:{port}", f"tcp:{port}")

    def unreverse(self, port: int) -> None:
        self.run("reverse", "--remove", f"tcp:{port}")

    def get_http_proxy(self) -> str:
        value = self.run("shell", "settings", "get", "global", "http_proxy")
        return "" if value in ("", "null", ":0") else value

    def set_http_proxy(self, value: str) -> None:
        # ":0" is how Android spells "no proxy" without needing a reboot
        self.run("shell", "settings", "put", "global", "http_proxy", value or ":0")
