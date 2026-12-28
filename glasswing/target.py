"""Load the app under test: one APK, a folder of split APKs, or a bundle archive.

Apps installed from Google Play are usually split: `libflutter.so` then sits in
`split_config.<abi>.apk`, not in `base.apk`. Everything here treats an app as a
list of APKs so both layouts work the same way.
"""

from __future__ import annotations

import os
import zipfile
from dataclasses import dataclass, field
from typing import Optional

from .detectors import FLUTTER_LIB_NAME

BUNDLE_SUFFIXES = (".apks", ".xapk", ".apkm", ".zip")


class TargetError(RuntimeError):
    """The given path is not an app glasswing can work with."""


@dataclass
class EngineLib:
    """One libflutter.so inside one of the app's APKs."""

    apk: str
    entry: str
    abi: str

    def read(self) -> bytes:
        with zipfile.ZipFile(self.apk) as zf:
            return zf.read(self.entry)


@dataclass
class AppTarget:
    apks: list[str]
    libs: list[EngineLib] = field(default_factory=list)
    package: Optional[str] = None

    @property
    def is_split(self) -> bool:
        return len(self.apks) > 1

    @property
    def abis(self) -> list[str]:
        return sorted({lib.abi for lib in self.libs})


def _inner_apks(zf: zipfile.ZipFile) -> list[str]:
    """APK entries of a bundle archive; empty for a normal APK."""
    names = zf.namelist()
    if "AndroidManifest.xml" in names:
        return []
    inner = [n for n in names if n.lower().endswith(".apk")]
    splits = [n for n in inner if n.startswith("splits/")]
    return splits or inner   # bundletool also ships standalones/: alternatives, not parts


def _extract_bundle(path: str, inner: list[str], work_dir: str) -> list[str]:
    out = []
    with zipfile.ZipFile(path) as zf:
        for name in inner:
            # basename only: entry names come from an untrusted archive
            dest = os.path.join(work_dir, os.path.basename(name.replace("\\", "/")))
            if os.path.exists(dest):
                raise TargetError(f"two APKs named {os.path.basename(dest)} in {path}")
            with open(dest, "wb") as fh:
                fh.write(zf.read(name))
            out.append(dest)
    return out


def _find_libs(apk: str) -> list[EngineLib]:
    with zipfile.ZipFile(apk) as zf:
        return [EngineLib(apk=apk, entry=n, abi=n.split("/")[1])
                for n in zf.namelist()
                if n.startswith("lib/") and n.count("/") == 2
                and n.endswith("/" + FLUTTER_LIB_NAME)]


def _package_name(apks: list[str]) -> Optional[str]:
    """Every split carries the package name, so ask the smallest (fastest) first."""
    for apk in sorted(apks, key=os.path.getsize):
        try:
            from androguard.core.apk import APK  # type: ignore

            name = APK(apk).get_package()
        except Exception:
            name = None
        if name:
            return name
    return None


def load_target(path: str, work_dir: str) -> AppTarget:
    """Resolve `path` to an app. Bundle archives are unpacked into `work_dir`."""
    if os.path.isdir(path):
        apks = sorted(os.path.join(path, n) for n in os.listdir(path)
                      if n.lower().endswith(".apk"))
        if not apks:
            raise TargetError(f"no .apk files in {path}")
    elif not os.path.isfile(path):
        raise TargetError(f"no such file: {path}")
    elif not zipfile.is_zipfile(path):
        raise TargetError(f"not an APK or app bundle: {path}")
    else:
        with zipfile.ZipFile(path) as zf:
            inner = _inner_apks(zf)
        if not inner and path.lower().endswith(BUNDLE_SUFFIXES):
            with zipfile.ZipFile(path) as zf:
                if "AndroidManifest.xml" not in zf.namelist():
                    raise TargetError(f"no APKs inside {path}")
        apks = _extract_bundle(path, inner, work_dir) if inner else [path]

    try:
        libs = [lib for apk in apks for lib in _find_libs(apk)]
    except zipfile.BadZipFile as exc:
        raise TargetError(f"damaged APK in {path}: {exc}") from exc
    return AppTarget(apks=apks, libs=libs, package=_package_name(apks))
