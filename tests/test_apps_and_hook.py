"""Tests for app loading, repacking, signing, the relay, hook sessions and the CLI."""

from __future__ import annotations

import json
import os
import socket
import ssl
import stat
import struct
import threading
import types
import zipfile

import pytest
from typer.testing import CliRunner

from glasswing import apk, cli, hook, locate, scanner
from glasswing.relay import Relay, host_from_http, parse_proxy, sni_from_client_hello
from glasswing.so_patch import PatchResult
from glasswing.target import TargetError, load_target

LIB = "lib/arm64-v8a/libflutter.so"
ENGINE = b"\x7fELF" + b"\x00" * 14 + b"\xb7\x00" + b"\x11" * 200    # e_machine = AArch64


def make_apk(path, entries, compress=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w", compression=compress) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return str(path)


def single(tmp_path, name="app.apk"):
    return make_apk(tmp_path / name, {"AndroidManifest.xml": b"m", LIB: ENGINE})


def split_dir(tmp_path):
    folder = tmp_path / "splits"
    folder.mkdir()
    make_apk(folder / "base.apk", {"AndroidManifest.xml": b"m", "classes.dex": b"d"})
    make_apk(folder / "split_config.arm64_v8a.apk", {"AndroidManifest.xml": b"m", LIB: ENGINE})
    return folder


def run(*args):
    result = CliRunner().invoke(cli.app, [str(a) for a in args],
                                env={"NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "300"})
    return result.exit_code, " ".join(result.output.split())


@pytest.fixture
def fake_sdk(tmp_path, monkeypatch):
    """ANDROID_HOME with an apksigner that logs its arguments and passwords."""
    tools = tmp_path / "sdk" / "build-tools" / "35.0.0"
    tools.mkdir(parents=True)
    log = tmp_path / "signer.log"
    exe = tools / "apksigner"
    exe.write_text("#!/bin/sh\n"
                   f'echo "$@ ks=$GLASSWING_KS_PASS key=$GLASSWING_KEY_PASS" >> "{log}"\n')
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path / "sdk"))
    keystore = tmp_path / "own.jks"
    keystore.write_bytes(b"")
    return types.SimpleNamespace(log=log, keystore=keystore)


@pytest.fixture
def fake_patch(monkeypatch):
    """Patch without a real engine: the locator needs a full libflutter.so."""
    def patch(blob, abi, version, sigs):
        return b"\x7fELF-patched" + blob[12:], PatchResult(
            arch=abi, strategy="struct-locator", file_off=4, vaddr=4, stub_size=8, detail="t")
    monkeypatch.setattr(cli, "patch_so_bytes", patch)


# --- repacking and signing ---------------------------------------------------


def test_repack_aligns_and_keeps_stored_assets(tmp_path, monkeypatch):
    monkeypatch.setattr(apk, "find_build_tool", lambda _name: None)
    src = tmp_path / "in.apk"
    with zipfile.ZipFile(src, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"m" * 7, compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("assets/clip.mp4", b"v" * 13, compress_type=zipfile.ZIP_STORED)
        zf.writestr("resources.arsc", b"r" * 5, compress_type=zipfile.ZIP_STORED)
        zf.writestr(LIB, ENGINE, compress_type=zipfile.ZIP_DEFLATED)
    out = str(tmp_path / "out.apk")
    apk.repack_apk(str(src), out, replacements=[(LIB, b"new")])
    with zipfile.ZipFile(out) as zf:
        assert zf.testzip() is None
        assert zf.read(LIB) == b"new"
        assert zf.getinfo("assets/clip.mp4").compress_type == zipfile.ZIP_STORED
    assert apk.data_offset(out, LIB) % 16384 == 0
    assert apk.data_offset(out, "resources.arsc") % 4 == 0
    assert sorted(os.listdir(tmp_path)) == ["in.apk", "out.apk"]     # no temp files left


def test_added_file_replaces_existing_entry(tmp_path, monkeypatch):
    monkeypatch.setattr(apk, "find_build_tool", lambda _name: None)
    out = str(tmp_path / "out.apk")
    apk.repack_apk(single(tmp_path), out, added_files=[(LIB, b"new"), ("lib/x.so", b"g")])
    with zipfile.ZipFile(out) as zf:
        assert zf.namelist().count(LIB) == 1 and zf.read(LIB) == b"new"


def test_failed_repack_leaves_nothing_behind(tmp_path):
    with pytest.raises(ValueError):
        apk.repack_apk(single(tmp_path), str(tmp_path / "out.apk"), replacements=[("no", b"")])
    assert os.listdir(tmp_path) == ["app.apk"]


def test_signing_uses_the_given_passwords(tmp_path, fake_sdk):
    apk.sign_apk("x.apk", str(fake_sdk.keystore), ks_pass="store-pw", key_alias="me")
    apk.sign_apk("x.apk", str(fake_sdk.keystore), ks_pass="store-pw", key_pass="key-pw")
    first, second = fake_sdk.log.read_text().splitlines()
    assert first.endswith("ks=store-pw key=store-pw") and "--ks-key-alias me" in first
    assert second.endswith("ks=store-pw key=key-pw")
    assert "pass:" not in first      # nothing secret on the command line


def test_missing_user_keystore_is_an_error(tmp_path):
    with pytest.raises(RuntimeError, match="keystore not found"):
        apk.ensure_debug_keystore(str(tmp_path / "typo.jks"))
    assert not (tmp_path / "typo.jks").exists()


# --- app loading -------------------------------------------------------------


def test_load_single_split_and_bundle(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    assert load_target(single(tmp_path), str(work)).abis == ["arm64-v8a"]

    folder = split_dir(tmp_path)
    app = load_target(str(folder), str(work))
    assert app.is_split and [os.path.basename(x.apk) for x in app.libs] == [
        "split_config.arm64_v8a.apk"]

    bundle = tmp_path / "app.apks"
    with zipfile.ZipFile(bundle, "w") as zf:
        for name in os.listdir(folder):
            zf.write(folder / name, f"splits/{name}")
        zf.writestr("standalones/standalone.apk", b"ignored")
        zf.writestr("splits/../../evil.apk", (folder / "base.apk").read_bytes())
    app = load_target(str(bundle), str(work))
    assert sorted(os.path.basename(a) for a in app.apks) == [
        "base.apk", "evil.apk", "split_config.arm64_v8a.apk"]
    assert all(os.path.dirname(a) == str(work) for a in app.apks)     # stays in work dir


def test_load_rejects_non_apps(tmp_path):
    (tmp_path / "empty").mkdir()
    (tmp_path / "x.apk").write_bytes(b"nope")
    for bad in ("empty", "x.apk", "missing.apk"):
        with pytest.raises(TargetError):
            load_target(str(tmp_path / bad), str(tmp_path))


# --- locator and signatures --------------------------------------------------


def test_thumb_anchor_references_are_followed(monkeypatch):
    monkeypatch.setattr(locate, "_off_to_va", lambda _elf, off: off)
    text = bytearray(0x80)
    text[0x40:0x4B] = b"ssl_client\x00"
    text[0x50:0x5B] = b"ssl_server\x00"
    code = struct.pack("<HHHHHH", 0x4803, 0x4478,      # ldr r0,[pc,#12]; add r0,pc
                       0x4903, 0x4479, 0x4770, 0xBF00)  # ldr r1,[pc,#12]; add r1,pc; bx lr
    text[0:len(code)] = code
    text[16:24] = struct.pack("<II", 0x40 - 6, 0x50 - 10)
    assert locate._thumb_anchor_count(bytes(text), None, 1, 1, 0x19) == 2
    text[20:24] = struct.pack("<I", 0)
    assert locate._thumb_anchor_count(bytes(text), None, 1, 1, 0x19) == 1


def test_ambiguous_signature_is_refused():
    sig = scanner.SignatureEntry(version="3.50.x", arch="x86_64", pattern="AB CD", offset=99)
    data = b"\xab\xcd\x00\xab\xcd"
    assert scanner.find_by_signature(data, "x86_64", None, {"x86_64": {"3.50.x": sig}}) == (
        None, None)
    sig.offset = 3       # the recorded offset settles it
    assert scanner.find_by_signature(data, "x86_64", None, {"x86_64": {"3.50.x": sig}}) == (
        3, "3.50.x")


# --- proxy relay -------------------------------------------------------------


def client_hello(host):
    ctx = ssl.create_default_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname=host)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def test_hostname_extraction():
    hello = client_hello("api.example.test")
    assert sni_from_client_hello(hello) == "api.example.test"
    with pytest.raises(IndexError):
        sni_from_client_hello(hello[:50])
    assert host_from_http(b"GET / HTTP/1.1\r\nHost: a.test:80\r\n\r\n") == "a.test"
    assert parse_proxy("127.0.0.1:8080") == ("127.0.0.1", 8080)
    for bad in ("8080", "host:", "host:99999", ":1"):
        with pytest.raises(ValueError):
            parse_proxy(bad)


@pytest.mark.parametrize("pieces", [1, 3])
def test_relay_tunnels_through_the_proxy(pieces):
    seen = []
    proxy = socket.create_server(("127.0.0.1", 0))

    def serve():
        conn, _ = proxy.accept()
        with conn:
            head = b""
            while b"\r\n\r\n" not in head:
                head += conn.recv(4096)
            seen.append(head.split(b"\r\n")[0])
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            body = b""
            while len(body) < len(hello):
                body += conn.recv(65536)
            seen.append(body)
            conn.sendall(b"answer")

    hello = client_hello("api.example.test")
    threading.Thread(target=serve, daemon=True).start()
    relay = Relay(proxy.getsockname(), 443)
    try:
        with socket.create_connection(("127.0.0.1", relay.port), timeout=5) as conn:
            step = len(hello) // pieces + 1
            for i in range(0, len(hello), step):
                conn.sendall(hello[i:i + step])
            assert conn.recv(100) == b"answer"
    finally:
        relay.close()
        proxy.close()
    assert seen == [b"CONNECT api.example.test:443 HTTP/1.1", hello]


# --- hook session ------------------------------------------------------------


class FakeScript:
    def __init__(self, device, source):
        self.device, self.source = device, source

    def on(self, _event, handler):
        self.handler = handler

    def load(self):
        if "BROKEN" in self.source:
            raise RuntimeError("syntax error")
        if "AGENT" in self.source:
            self.device.agent = self


class FakeDevice:
    """Behaves like frida: libflutter loads, and the agent reports, after resume()."""

    def __init__(self, status):
        self.status, self.calls, self.agent = status, [], None

    def spawn(self, argv):
        self.calls.append(f"spawn {argv[0]}")
        return 7

    def attach(self, pid):
        self.calls.append(f"attach {pid}")
        return self

    def on(self, _event, handler):
        self.detached = handler

    def create_script(self, source):
        return FakeScript(self, source)

    def resume(self, _pid):
        self.calls.append("resume")
        if self.status == "crash":
            self.detached("process-terminated", None)
            return
        self.agent.handler({"type": "send", "payload": {
            "type": "glasswing", "status": self.status, "arch": "arm64-v8a"}}, None)
        self.detached("application-requested", None)

    def kill(self, _pid):
        self.calls.append("kill")

    def detach(self):
        self.calls.append("detach")

    def enumerate_applications(self, _ids):
        return [types.SimpleNamespace(identifier="com.x", name="Shown Name", pid=42)]


def session(device, scripts=(), spawn=True):
    active = []
    reason = hook.run_hook(device, "com.x", "AGENT", list(scripts), spawn=spawn,
                           make_handler=cli._frida_message_handler, log=lambda _m: None,
                           on_active=active.append)
    return reason, active


def test_hook_reports_active_only_after_the_agent_confirms():
    reason, active = session(FakeDevice("patched"))
    assert reason == "application-requested" and active[0]["status"] == "patched"


@pytest.mark.parametrize("status,text", [("mismatch", "different libflutter.so"),
                                         ("unsupported_abi", "arm64-v8a"),
                                         ("failed", "patching failed"),
                                         ("crash", "closed before the bypass")])
def test_hook_failures_are_errors(status, text):
    with pytest.raises(hook.HookError, match=text):
        session(FakeDevice(status))


def test_broken_user_script_does_not_leave_the_app_suspended():
    device = FakeDevice("patched")
    with pytest.raises(hook.HookError, match=r"failed to load my\.js"):
        session(device, [("my.js", "BROKEN")])
    assert "kill" in device.calls and "resume" not in device.calls


def test_attach_finds_the_app_by_package_name():
    assert hook.running_pid(FakeDevice("patched"), "com.x") == 42
    with pytest.raises(hook.HookError, match="not running"):
        hook.running_pid(FakeDevice("patched"), "com.other")


# --- CLI ---------------------------------------------------------------------


def test_patch_split_app(tmp_path, fake_sdk, fake_patch):
    out, report = tmp_path / "out", tmp_path / "r.json"
    code, text = run("patch", split_dir(tmp_path), "-o", out, "--keystore", fake_sdk.keystore,
                     "--ks-pass", "pw", "--report", report)
    assert code == 0, text
    assert sorted(os.listdir(out)) == ["base.apk", "split_config.arm64_v8a.apk"]
    with zipfile.ZipFile(out / "split_config.arm64_v8a.apk") as zf:
        assert zf.read(LIB).startswith(b"\x7fELF-patched")
    log = fake_sdk.log.read_text()
    assert log.count("sign --ks") == 2 and log.count("verify") == 2    # every split, same key
    record = json.loads(report.read_text())
    assert record["patches"][0]["abi"] == "arm64-v8a" and len(record["files"]) == 2


def test_patch_refuses_instead_of_pretending(tmp_path, fake_sdk, fake_patch):
    app = single(tmp_path)
    before = open(app, "rb").read()
    out = tmp_path / "out.apk"
    code, text = run("patch", app, "-o", out, "--arch", "armeabi-v7a")
    assert code == 1 and "no libflutter.so for armeabi-v7a" in text and not out.exists()
    code, text = run("patch", app, "-o", app)
    assert code == 1 and "overwrite" in text and open(app, "rb").read() == before
    code, text = run("patch", split_dir(tmp_path), "-o", out)
    assert code == 1 and "folder" in text


def test_base_apk_of_a_split_app_gets_a_useful_message(tmp_path, fake_sdk):
    code, text = run("patch", split_dir(tmp_path) / "base.apk", "-o", tmp_path / "o.apk")
    assert code == 1 and "another split" in text


def test_patch_without_sdk(tmp_path, monkeypatch, fake_patch):
    monkeypatch.setattr(apk, "find_build_tool", lambda _name: None)
    app, out = single(tmp_path), tmp_path / "o.apk"
    code, text = run("patch", app, "-o", out)
    assert code == 1 and "apksigner not found" in text
    code, text = run("patch", app, "-o", out, "--no-sign")
    assert code == 0 and "unsigned" in text and out.exists()


def test_inspect_bare_engine_reads_the_abi_from_the_file(tmp_path):
    lib = tmp_path / "libflutter.so"
    lib.write_bytes(ENGINE)
    code, text = run("inspect", lib)
    assert code == 1 and "arm64-v8a bypass" in text and "not supported" in text


@pytest.fixture
def fake_phone(tmp_path, monkeypatch):
    """An adb that serves one installed split app and logs every command."""
    folder = split_dir(tmp_path)
    bindir, log = tmp_path / "bin", tmp_path / "adb.log"
    bindir.mkdir()
    exe = bindir / "adb"
    exe.write_text(f"""#!/bin/sh
echo "$*" >> "{log}"
case "$*" in
  "shell pm path com.x") for f in "{folder}"/*.apk; do echo "package:$f"; done;;
  "shell pm path "*) exit 1;;
  "pull "*) cp "$2" "$3";;
  "shell settings get global http_proxy") echo "old:1";;
esac
""")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    return log


def test_hook_reads_installed_app_and_cleans_up(fake_phone, monkeypatch):
    frida = pytest.importorskip("frida")
    device = FakeDevice("patched")
    monkeypatch.setattr(frida, "get_usb_device", lambda timeout=0: device)
    monkeypatch.setattr(cli, "resolve_entry", lambda *_a: ("struct-locator", 0x40, 0x20, "t"))
    built = {}

    def build(offsets, stubs, expected, trace, redirect):
        built.update(offsets=offsets, expected=expected, redirect=redirect)
        return "AGENT"
    monkeypatch.setattr(hook, "build_hook_script", build)
    with socket.create_server(("127.0.0.1", 0)) as proxy:
        code, text = run("hook", "-p", "com.x", "--proxy", f"127.0.0.1:{proxy.getsockname()[1]}",
                         "--system-proxy", "10.0.0.1:8080")
    assert code == 0, text
    assert "bypass active" in text
    assert built["offsets"] == {"arm64-v8a": 0x40}
    assert built["expected"] == {"arm64-v8a": ENGINE[0x20:0x30].hex()}
    assert set(built["redirect"]) == {80, 443}
    log = fake_phone.read_text()
    assert log.count("reverse tcp:") == 2 and log.count("reverse --remove") == 2
    assert log.strip().splitlines()[0] == "get-state"
    assert "http_proxy 10.0.0.1:8080" in log
    assert log.rindex("http_proxy old:1") > log.index("http_proxy 10.0.0.1:8080")


def test_pull(fake_phone, tmp_path):
    code, _text = run("pull", "com.x", "-o", tmp_path / "got")
    assert code == 0 and len(os.listdir(tmp_path / "got")) == 2
    code, text = run("pull", "com.nope", "-o", tmp_path / "none")
    assert code == 1 and "not installed" in text


def test_commands_without_adb_fail_cleanly(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
    for args in (("pull", "com.x"), ("hook", "-p", "com.x"), ("doctor",)):
        code, text = run(*args)
        assert code == 1 and "adb not found" in text, (args, text)
