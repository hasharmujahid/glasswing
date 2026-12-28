"""glasswing CLI — inspect, patch, and hook Flutter apps for authorized pentesting."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from . import __version__, scanner
from . import apk as apkmod
from .adb import Adb, AdbError
from .so_patch import (
    STUBS,
    LocateFailed,
    find_entry,
    patch_so_bytes,
    resolve_entry,
    stub_disassembly_hint,
    stub_for,
)
from .target import AppTarget, TargetError, load_target

app = typer.Typer(
    name="glasswing",
    help="Bypass Flutter SSL pinning for authorized penetration testing.",
    add_completion=False,
    no_args_is_help=True,
    context_settings={"help_option_names": ["-h", "--help"]},
)
console = Console()

DISCLAIMER = (
    "[bold yellow]Authorized use only:[/bold yellow] this tool is for security testing "
    "apps you own or have written permission to test."
)

_BANNER = r"""
       _                        _
  __ _| | __ _ ___ _____      _(_)_ __   __ _
 / _` | |/ _` / __/ __\ \ /\ / / | '_ \ / _` |
| (_| | | (_| \__ \__ \\ V  V /| | | | | (_| |
 \__, |_|\__,_|___/___/ \_/\_/ |_|_| |_|\__, |
 |___/                                  |___/
"""


_LOG_OPTION = typer.Option(
    False, "--androguard-logs",
    help="Show androguard's internal DEBUG logs (default: suppressed)")
_DEVICE_OPTION = typer.Option(
    None, "--device", "-D", help="adb serial of the device (default: the only one connected)")


def _load_signatures(db: Optional[str] = None) -> dict:
    if db and not os.path.isfile(db):
        _fail(f"signature DB not found: {db}")
    return scanner.load_signatures(db or str(Path(__file__).parent / "db" / "signatures.yaml"))


def _fail(msg: str) -> None:
    """Print an error and exit with status 1."""
    console.print(f"[red]{escape(msg)}[/red]")
    raise typer.Exit(1)


def _start(androguard_logs: bool) -> None:
    from .detectors import configure_androguard_logging

    configure_androguard_logging(androguard_logs)
    console.print(_BANNER, style="cyan", highlight=False)
    console.print(_disclaimer_panel(), justify="left")


def _load_app(path: Optional[str], package: Optional[str], adb: Adb, work_dir: str) -> AppTarget:
    """The app from `path`, or the installed copy of `package`."""
    if path is None:
        if not package:
            _fail("give an APK path, or --package to use the installed app")
        path = os.path.join(work_dir, "pulled")
        console.print(f"reading {package} from the device…")
        try:
            adb.pull_package(package, path)
        except AdbError as exc:
            _fail(str(exc))
    unpacked = os.path.join(work_dir, "unpacked")
    os.makedirs(unpacked, exist_ok=True)
    try:
        return load_target(path, unpacked)
    except TargetError as exc:
        _fail(str(exc))


def _check_flutter(target: AppTarget) -> None:
    """Refuse non-Flutter apps, warn about apps with further TLS stacks."""
    from .classify import classify_apks

    verdict = classify_apks(target.apks)
    if verdict.is_flutter_target:
        return
    style = "yellow" if verdict.mixed else "red"
    reason = verdict.reason
    if not verdict.has_flutter_engine:
        reason += (". If this is the base APK of a split app, the engine is in another split: "
                   "use --package, or a folder with all of its APKs")
    console.print(Panel(f"[{style}]Not a pure glasswing target.[/]\n{reason}",
                        title="Target classification", border_style=style))
    if not verdict.mixed:
        raise typer.Exit(1)


def _select_libs(target: AppTarget, arch: Optional[str]) -> list:
    """Engine libraries to work on; fails if --arch isn't in the app."""
    libs = [lib for lib in target.libs if arch in (None, lib.abi)]
    if not libs:
        _fail(f"no libflutter.so for {arch} — the app ships: {', '.join(target.abis)}")
    unsupported = sorted({lib.abi for lib in libs} - set(STUBS))
    if unsupported:
        _fail(f"unsupported ABI: {', '.join(unsupported)} — pick a supported one with --arch")
    return sorted(libs, key=lambda lib: lib.abi)


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _try_serve_bridge(message, script) -> bool:
    """Serve frida 17+ runtime bridge requests (Java/ObjC/Swift).

    Frida 17 removed the bundled bridges: when a script references `Java` etc.,
    the runtime emits {payload: {type: 'frida:load-bridge', name}} and expects
    the host to post back the bridge source — the same exchange the official
    REPL performs."""
    if message.get("type") != "send":
        return False
    payload = message.get("payload")
    if not isinstance(payload, dict) or payload.get("type") != "frida:load-bridge":
        return False

    stem = str(payload.get("name", "")).lower()
    try:
        import frida_tools

        bridges = Path(frida_tools.__file__).parent / "bridges"
        bridge = next(p for p in bridges.glob("*.js") if p.stem == stem)
    except (ImportError, StopIteration) as exc:
        console.print(f"[red]script requested the {stem!r} bridge but it could not be "
                      f"served ({exc}) — reinstall glasswing (ships frida-tools)[/red]")
        return True
    script.post({
        "type": "frida:bridge-loaded",
        "filename": bridge.name,
        "source": bridge.read_text(encoding="utf-8"),
    })
    return True


def _frida_message_handler(script, tag: Optional[str] = None, on_status=None):
    """Message handler: serve bridge requests, route agent status, print the rest."""
    def _handler(message, data):
        if _try_serve_bridge(message, script):
            return
        payload = message.get("payload")
        if on_status and isinstance(payload, dict) and payload.get("type") == "glasswing":
            on_status(payload)
            return
        prefix = f"[{tag}] " if tag else ""
        if message.get("type") == "error":
            text = message.get("stack") or message.get("description")
            console.print(f"  [red]{escape(f'{prefix}{text}')}[/red]")
            return
        console.print(f"  [dim]{escape(f'{prefix}{message}')}[/dim]")
    return _handler


@app.command()
def inspect(
    path: str = typer.Argument(
        ..., help="APK, folder of split APKs, .apks/.xapk/.apkm bundle, or a bare libflutter.so"),
    arch: Optional[str] = typer.Option(None, "--arch", help="ABI to inspect (default: all)"),
    db: Optional[str] = typer.Option(None, "--db", help="Signature DB override (YAML)"),
    androguard_logs: bool = _LOG_OPTION,
) -> None:
    """Show Flutter metadata and test whether the bypass can be applied."""
    from .detectors import _extract_snapshot_hashes, _sniff, elf_abi

    _start(androguard_logs)
    if not os.path.exists(path):
        _fail(f"no such file: {path}")
    sigs = _load_signatures(db)

    table = Table(title=f"Flutter app summary — {os.path.basename(os.path.abspath(path))}",
                  show_lines=False)
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Value")
    table.add_row("path", path)

    with tempfile.TemporaryDirectory(prefix="glasswing-") as work_dir:
        if os.path.isfile(path) and _sniff(path) == "elf":
            blob = Path(path).read_bytes()
            engines = [(arch or elf_abi(blob), os.path.basename(path), blob)]
        else:
            target = _load_app(path, None, Adb(), work_dir)
            _check_flutter(target)
            engines = [(lib.abi, lib.entry, lib.read()) for lib in _select_libs(target, arch)]
            if target.package:
                table.add_row("package", target.package)
            if target.is_split:
                table.add_row("split APKs", ", ".join(os.path.basename(a) for a in target.apks))
            table.add_row("Flutter ABIs", ", ".join(target.abis))

    all_found = True
    for abi, name, blob in engines:
        version = scanner.extract_dart_version(blob)
        table.add_row(f"{abi} engine", f"{name} ({len(blob):,} bytes), "
                                       f"Dart {version or 'version not detectable'}")
        try:
            strategy, off, detail = find_entry(blob, abi, version, sigs)
            table.add_row(f"{abi} bypass",
                          f"[green]supported[/green]: {strategy}, offset 0x{off:x} ({detail})")
        except (LocateFailed, ValueError) as exc:
            all_found = False
            table.add_row(f"{abi} bypass", f"[red]not supported[/red]: {escape(str(exc))}")
    for h in _extract_snapshot_hashes(engines[0][2]):
        table.add_row("snapshot hash candidate", h)
    console.print(table)
    if not all_found:
        raise typer.Exit(1)


def _disclaimer_panel() -> Panel:
    return Panel(DISCLAIMER, expand=False, border_style="yellow")


def _output_paths(target: AppTarget, path: Optional[str], out: Optional[str]) -> dict[str, str]:
    """{input APK: output APK}. Never overwrites the input."""
    if not target.is_split:
        dest = out or "patched.apk"
        if os.path.isdir(dest):
            _fail(f"{dest} is a folder — give a file name with -o")
        if path and os.path.exists(dest) and os.path.samefile(dest, path):
            _fail("the output would overwrite the original APK — choose another -o")
        return {target.apks[0]: dest}
    dest = out or "patched"
    if dest.lower().endswith(".apk"):
        _fail(f"this app has {len(target.apks)} APKs — give a folder with -o, not a file")
    if path and os.path.exists(dest) and os.path.samefile(dest, path):
        _fail("the output would overwrite the original APKs — choose another -o")
    outputs = {apk: os.path.join(dest, os.path.basename(apk)) for apk in target.apks}
    if os.path.isdir(dest):
        stale = {n for n in os.listdir(dest) if n.lower().endswith(".apk")}
        stale -= {os.path.basename(p) for p in outputs.values()}
        if stale:
            _fail(f"{dest} already holds other APKs ({', '.join(sorted(stale))}) — "
                  f"choose an empty folder")
    os.makedirs(dest, exist_ok=True)
    return outputs


@app.command()
def patch(
    path: Optional[str] = typer.Argument(
        None, help="APK, folder of split APKs, or .apks/.xapk/.apkm bundle"),
    package: Optional[str] = typer.Option(
        None, "--package", "-p", help="Patch this installed app instead of a file"),
    out: Optional[str] = typer.Option(
        None, "--out", "-o",
        help="Output APK (default: patched.apk), or output folder for split apps "
             "(default: patched/)"),
    arch: Optional[str] = typer.Option(None, "--arch", help="ABI to patch (default: all)"),
    version: Optional[str] = typer.Option(
        None, "--version",
        help="Override the detected engine version: Dart (e.g. 3.14.0) or "
             "Flutter signature label (e.g. 3.50.x)"),
    db: Optional[str] = typer.Option(None, "--db", help="Signature DB override (YAML)"),
    gadget: bool = typer.Option(
        False, "--gadget", help="Also embed frida-gadget (untested; single APKs only)"),
    keystore: Optional[str] = typer.Option(None, "--keystore", help="Keystore for re-signing"),
    ks_pass: str = typer.Option(
        apkmod.KS_PASS, "--ks-pass", help="Keystore password (with --keystore)"),
    key_alias: str = typer.Option(
        apkmod.KEY_ALIAS, "--key-alias", help="Key alias (with --keystore)"),
    key_pass: Optional[str] = typer.Option(
        None, "--key-pass", help="Key password, if it differs from --ks-pass"),
    no_sign: bool = typer.Option(
        False, "--no-sign", help="Leave the output unsigned (sign it yourself before installing)"),
    report: Optional[str] = typer.Option(
        None, "--report", help="Write a JSON record of what was changed"),
    install: bool = typer.Option(False, "--install", help="Install via adb after patching"),
    device: Optional[str] = _DEVICE_OPTION,
    androguard_logs: bool = _LOG_OPTION,
):
    """Patch libflutter.so (static), repackage, and re-sign — no root needed."""
    _start(androguard_logs)
    if no_sign and (install or gadget):
        _fail("--no-sign can't be combined with --install or --gadget")
    if not no_sign and not apkmod.find_build_tool("apksigner"):
        _fail("apksigner not found — install Android build-tools or set ANDROID_HOME "
              "(or use --no-sign)")
    adb = Adb(device)
    sigs = _load_signatures(db)

    with tempfile.TemporaryDirectory(prefix="glasswing-") as work_dir:
        target = _load_app(path, package, adb, work_dir)
        _check_flutter(target)
        libs = _select_libs(target, arch)
        if gadget and target.is_split:
            _fail("--gadget doesn't support split apps")
        outputs = _output_paths(target, path, out)

        # Patch EVERY ABI the app ships: the device loads whichever matches its
        # own CPU, and pentesters must not depend on the target's architecture.
        replaced: dict[str, list] = {}
        records = []
        for lib in libs:
            blob = lib.read()
            dart = scanner.extract_dart_version(blob)
            try:
                patched, result = patch_so_bytes(blob, lib.abi, version or dart, sigs)
            except LocateFailed as exc:
                _fail(f"{lib.abi}: {exc}")
            console.print(f"[cyan]{lib.abi}:[/cyan] target located strategy={result.strategy}"
                          f" offset=0x{result.file_off:x} ({result.detail or ''})")
            console.print(f"  patch: {stub_disassembly_hint(lib.abi)}")
            replaced.setdefault(lib.apk, []).append((lib.entry, patched))
            end = result.file_off + result.stub_size
            records.append({
                "apk": os.path.basename(lib.apk), "entry": lib.entry, "abi": lib.abi,
                "dart_version": dart, "strategy": result.strategy, "detail": result.detail,
                "file_offset": result.file_off, "vaddr": result.vaddr,
                "original_bytes": blob[result.file_off:end].hex(),
                "patched_bytes": patched[result.file_off:end].hex(),
            })

        try:
            for src, dst in outputs.items():
                if src in replaced:
                    apkmod.repack_apk(src, dst, replacements=replaced[src])
                else:
                    shutil.copyfile(src, dst)     # other splits only need the same signature
                if not no_sign:
                    apkmod.sign_apk(dst, keystore_path=keystore, ks_pass=ks_pass,
                                    key_alias=key_alias, key_pass=key_pass)
            if gadget:
                _embed_gadget(next(iter(outputs.values())), {lib.abi for lib in libs},
                              target.package, keystore, ks_pass, key_alias)
        except RuntimeError as exc:
            _fail(str(exc))

        if not no_sign:
            bad = [dst for dst in outputs.values() if not apkmod.verify_signature(dst)]
            if bad:
                _fail(f"signature check failed: {', '.join(bad)}")
        for dst in outputs.values():
            console.print(f"[green]wrote[/green] {dst}  "
                          f"({'unsigned' if no_sign else 'signature verified'})")
        if report:
            Path(report).write_text(json.dumps({
                "tool": f"glasswing {__version__}",
                "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "package": target.package,
                "files": [{"input": os.path.basename(s), "input_sha256": _sha256(s),
                           "output": d, "output_sha256": _sha256(d)}
                          for s, d in outputs.items()],
                "patches": records,
            }, indent=2) + "\n")
            console.print(f"[green]wrote[/green] {report}")

    if install:
        try:
            adb.install(list(outputs.values()))
        except AdbError as exc:
            if "UPDATE_INCOMPATIBLE" in str(exc):
                _fail(f"the original app is still installed with another signature. Uninstall it "
                      f"first (this deletes its data): adb uninstall {target.package}")
            _fail(f"install failed: {exc}")
        console.print("[green]installed[/green]")


def _embed_gadget(apk: str, abis: set, package: Optional[str], keystore: Optional[str],
                  ks_pass: str, key_alias: str) -> None:
    from .gadget import ABI_TO_FRIDA_ARCH, GADGET_VERSION, download_gadget, inject_gadget

    # every patched ABI needs it: the device loads the library for its own CPU
    for abi in sorted(abis):
        blob = Path(download_gadget(GADGET_VERSION, ABI_TO_FRIDA_ARCH[abi])).read_bytes()
        inject_gadget(apk, apk, abi=abi, gadget_blob=blob, package=package,
                      keystore_path=keystore, ks_pass=ks_pass, key_alias=key_alias)
    console.print(f"[green]frida-gadget embedded for:[/green] {', '.join(sorted(abis))}")


@app.command()
def pull(
    package: str = typer.Argument(..., help="Package name of the installed app"),
    out: Optional[str] = typer.Option(None, "--out", "-o", help="Folder (default: the package)"),
    device: Optional[str] = _DEVICE_OPTION,
):
    """Copy an installed app, with all of its split APKs, from the device."""
    try:
        for apk in Adb(device).pull_package(package, out or package):
            console.print(f"[green]wrote[/green] {apk}")
    except AdbError as exc:
        _fail(str(exc))


@app.command()
def hook(
    path: Optional[str] = typer.Argument(
        None, help="APK, split folder or bundle (default: read the installed app)"),
    package: Optional[str] = typer.Option(
        None, "--package", "-p", help="Installed package (overrides reading the APK)"),
    proxy: Optional[str] = typer.Option(
        None, "--proxy", help="host:port of Burp/mitmproxy, as seen from this computer: "
                              "route the app's connections there"),
    ports: str = typer.Option(
        "443,80", "--ports", help="Destination ports to route with --proxy"),
    system_proxy: Optional[str] = typer.Option(
        None, "--system-proxy", help="Also set this host:port as the device-wide proxy "
                                     "(restored on exit; dart:io ignores it)"),
    arch: Optional[str] = typer.Option(None, "--arch", help="Only prepare this ABI"),
    trace: bool = typer.Option(
        False, "--trace", help="Report each certificate check that gets bypassed"),
    gadget: bool = typer.Option(False, "--gadget", hidden=True),
    no_spawn: bool = typer.Option(
        False, "--no-spawn", help="Attach to the running app instead of starting it"),
    load: list[str] = typer.Option(
        [], "--load", "-l",
        help="Additional Frida script(s) to inject after the bypass agent (repeatable)"),
    device: Optional[str] = _DEVICE_OPTION,
    androguard_logs: bool = _LOG_OPTION,
):
    """Launch the app on a device and bypass pinning in memory (needs frida-server)."""
    import frida

    from .hook import EXPECTED_LEN, HookError, build_hook_script, run_hook

    _start(androguard_logs)
    if gadget:
        _fail("hook --gadget is not implemented; use frida-server")
    # everything that can fail without the device is checked before the app starts
    scripts = []
    for user_path in load:
        if not os.path.isfile(user_path):
            _fail(f"script not found: {user_path}")
        scripts.append((user_path, Path(user_path).read_text(encoding="utf-8")))
    route_ports = _parse_ports(ports) if proxy else []
    proxy_addr = _reachable_proxy(proxy) if proxy else None

    adb = Adb(device)
    try:
        adb.run("get-state")
    except AdbError as exc:
        _fail(f"no usable device: {exc}")

    with tempfile.TemporaryDirectory(prefix="glasswing-") as work_dir:
        target = _load_app(path, package, adb, work_dir)
        _check_flutter(target)
        package = package or target.package
        if not package:
            _fail("could not read the package name — pass --package")
        sigs = _load_signatures()
        offsets: dict = {}
        stubs: dict = {}
        expected: dict = {}
        for lib in _select_libs(target, arch):
            blob = lib.read()
            version = scanner.extract_dart_version(blob)
            try:
                strategy, vaddr, off, detail = resolve_entry(blob, lib.abi, version, sigs)
            except LocateFailed as exc:
                console.print(f"[red]{lib.abi}: locate failed:[/red] {escape(str(exc))}")
                continue
            offsets[lib.abi] = vaddr
            stubs[lib.abi] = stub_for(lib.abi).hex()
            expected[lib.abi] = blob[off:off + EXPECTED_LEN].hex()
            console.print(f"[cyan]{lib.abi}:[/cyan] entry located strategy={strategy} "
                          f"vaddr=0x{vaddr:x} ({detail})")
    if not offsets:
        _fail("no usable ABI offsets — cannot hook")

    try:
        frida_device = (frida.get_device(device, timeout=10) if device
                        else frida.get_usb_device(timeout=10))
    except Exception as exc:
        _fail(f"could not reach the device via frida: {exc}. Is frida-server running? "
              f"`glasswing doctor` checks the setup")

    frida_errors = tuple(getattr(frida, n) for n in dir(frida) if n.endswith("Error"))
    cleanup: list = []
    try:
        redirect = _start_relays(proxy_addr, route_ports, adb, cleanup) if proxy_addr else {}
        if system_proxy:
            previous = adb.get_http_proxy()
            cleanup.append(lambda: adb.set_http_proxy(previous))
            adb.set_http_proxy(system_proxy)
        console.print(f"[cyan]hooking[/cyan] {package}")

        def on_active(info: dict) -> None:
            note = ", app was already patched" if info.get("status") == "already_patched" else ""
            route = (f"Traffic goes to {proxy}." if proxy else
                     "No --proxy given: route the app's traffic to your proxy yourself.")
            console.print(f"[green]bypass active[/green] ({info.get('arch')}{note}). {route} "
                          f"Ctrl-C to exit.")

        reason = run_hook(
            frida_device, package,
            build_hook_script(offsets, stubs, expected, trace=trace, redirect=redirect),
            scripts, spawn=not no_spawn, make_handler=_frida_message_handler,
            log=lambda msg: console.print(f"  {escape(msg)}"), on_active=on_active)
        console.print(f"[yellow]session ended:[/yellow] {reason}")
    except KeyboardInterrupt:
        console.print("stopped")
    except (HookError, AdbError) as exc:
        _fail(str(exc))
    except frida_errors as exc:
        _fail(f"frida: {exc}")
    finally:
        for undo in reversed(cleanup):
            try:
                undo()
            except (AdbError, OSError) as exc:
                console.print(f"[yellow]cleanup:[/yellow] {escape(str(exc))}")


def _parse_ports(value: str) -> list[int]:
    items = [p.strip() for p in value.split(",") if p.strip()]
    if not items or not all(p.isdigit() and 0 < int(p) < 65536 for p in items):
        _fail(f"invalid --ports: {value}")
    return sorted({int(p) for p in items})


def _reachable_proxy(value: str) -> tuple[str, int]:
    from .relay import parse_proxy

    try:
        addr = parse_proxy(value)
        socket.create_connection(addr, timeout=3).close()
    except ValueError as exc:
        _fail(f"--proxy: {exc}")
    except OSError as exc:
        _fail(f"nothing answers at the proxy {value}: {exc}")
    return addr


def _start_relays(proxy_addr: tuple[str, int], ports: list[int], adb: Adb,
                  cleanup: list) -> dict[int, int]:
    """One relay per destination port, reachable from the device via adb reverse."""
    from .relay import Relay

    redirect = {}
    for port in ports:
        relay = Relay(proxy_addr, port, log=lambda msg: console.print(f"  {escape(msg)}"))
        cleanup.append(relay.close)
        adb.reverse(relay.port)
        cleanup.append(lambda p=relay.port: adb.unreverse(p))
        redirect[port] = relay.port
    return redirect


@app.command()
def doctor(device: Optional[str] = _DEVICE_OPTION) -> None:
    """Check whether this computer and the device are ready for patch and hook."""
    from .doctor import run_checks

    table = Table(title="glasswing doctor")
    for col in ("", "Check", "Result", "Needed for"):
        table.add_column(col)
    checks = run_checks(Adb(device), device)
    for c in checks:
        table.add_row("[green]ok[/green]" if c.ok else "[red]missing[/red]" if c.needed_for
                      else "[yellow]note[/yellow]", c.name, escape(c.detail), c.needed_for)
    console.print(table)
    for mode in ("patch", "hook"):
        ready = all(c.ok for c in checks if mode in c.needed_for)
        console.print(f"{mode}: {'[green]ready[/green]' if ready else '[red]not ready[/red]'}")
    if not all(c.ok for c in checks if c.needed_for):
        raise typer.Exit(1)


@app.command("gen-sig")
def gen_sig(
    path: str = typer.Argument(..., help="libflutter.so (or APK) from an unknown engine release"),
    out: str = typer.Option("signature.yaml", "--out", "-o", help="Where to write the YAML entry"),
    arch: Optional[str] = typer.Option(None, "--arch", help="ABI override"),
    version: Optional[str] = typer.Option(
        None, "--version", help="Flutter release label for the entry (e.g. 3.50.x)"),
    androguard_logs: bool = _LOG_OPTION,
):
    """Generate a signature entry for an engine version missing from the DB."""
    from .detectors import configure_androguard_logging

    configure_androguard_logging(androguard_logs)
    console.print(_BANNER, style="cyan", highlight=False)
    from .gen_signature import generate_signature

    try:
        entries = generate_signature(path, out, arch=arch, version=version, console=console)
    except (RuntimeError, ValueError) as exc:
        _fail(str(exc))
    if not entries:
        console.print("[red]no signature generated — nothing written[/red]")
        raise typer.Exit(1)


def _version_callback(value: bool) -> None:
    if value:
        console.print(_BANNER, style="cyan", highlight=False)
        console.print(f"glasswing v{__version__}")
        raise typer.Exit(0)


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None, "--version", callback=_version_callback,
        help="Print the version and exit"),
):
    """glasswing — authorized-use Flutter SSL pinning bypass."""
