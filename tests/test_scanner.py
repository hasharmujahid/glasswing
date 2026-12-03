"""Unit tests for glasswing's core helpers (offline, deterministic)."""

from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from glasswing import scanner
from glasswing.gen_signature import _wildcard_bytes
from glasswing.so_patch import STUBS, UnsupportedArch, stub_for


def test_pattern_roundtrip():
    val, mask = scanner.pattern_to_bytes("AB ?? C? 5F")
    assert val[0] == 0xAB and mask[0] == 0xFF
    assert mask[1] == 0x00
    assert mask[2] == 0xF0 and (val[2] & 0xF0) == 0xC0  # 'C?' → high nibble literal
    assert val[3] == 0x5F and mask[3] == 0xFF


def test_match_pattern_basic():
    data = b"\x90\x10\xAB\xCD\xEF\x00\xAB\xCD\xEF\x99"
    hits = scanner.match_pattern(data, "AB CD EF ??")
    assert 0x02 in hits and 0x06 in hits


def test_match_pattern_all_wildcard_fails():
    with pytest.raises(ValueError):
        scanner.match_pattern(b"whatever", "?? ??")


def test_signature_yaml_roundtrip(tmp_path):
    entry = scanner.SignatureEntry(
        version="3.47.x", arch="x86_64",
        pattern="55 41 57 41 56", offset=0x1234, source="test")
    path = tmp_path / "sigs.yaml"
    scanner.dump_signatures([entry], str(path))
    loaded = scanner.load_signatures(str(path))
    assert loaded["x86_64"]["3.47.x"].pattern == "55 41 57 41 56"
    assert loaded["x86_64"]["3.47.x"].offset == 0x1234


def test_find_by_signature_strict_requested_version():
    e_ok = scanner.SignatureEntry(version="3.47.x", arch="x86_64", pattern="AB CD EF 01")
    e_other = scanner.SignatureEntry(version="2.10.x", arch="x86_64", pattern="AB CD EF 02")
    db_dict = {"x86_64": {"3.47.x": e_ok, "2.10.x": e_other}}
    data = b"\x00\x00\x00\xAB\xCD\xEF\x02\x00"  # only the other version matches

    # requested version not present in the data → strict: no fallback
    off, ver = scanner.find_by_signature(data, "x86_64", "3.47.x", db_dict)
    assert off is None and ver is None

    # version=None → try all candidates in insertion order
    off, ver = scanner.find_by_signature(data, "x86_64", None, db_dict)
    assert off == 0x03 and ver == "2.10.x"


def test_copy_stubs_are_sane():
    # arm64 return-true stub: mov w0,#1; ret
    assert STUBS["arm64-v8a"] == b"\x20\x00\x80\x52\xc0\x03\x5f\xd6"
    # arm thumb: movs r0,#1; bx lr
    assert STUBS["armeabi-v7a"] == b"\x01\x20\x70\x47"
    # x86_64: mov eax,1; ret
    assert STUBS["x86_64"] == b"\xb8\x01\x00\x00\x00\xc3"
    # unknown arch is rejected loudly, not silently
    with pytest.raises(UnsupportedArch):
        stub_for("mips")


def _make_apk(tmp_path, entries):
    import zipfile

    p = tmp_path / "app.apk"
    with zipfile.ZipFile(p, "w") as zf:
        for name in entries:
            zf.writestr(name, b"\x00" * 16)
    return str(p)


def test_classify_pure_flutter(tmp_path):
    from glasswing.classify import classify_apk

    apk = _make_apk(tmp_path, ["lib/arm64-v8a/libflutter.so", "lib/arm64-v8a/libapp.so"])
    v = classify_apk(apk)
    assert v.is_flutter_target and not v.mixed


def test_classify_mixed_app(tmp_path):
    from glasswing.classify import classify_apk

    apk = _make_apk(tmp_path, ["lib/arm64-v8a/libflutter.so", "lib/arm64-v8a/libxquic.so"])
    v = classify_apk(apk)
    assert v.has_flutter_engine and v.mixed and not v.is_flutter_target


def test_classify_non_flutter(tmp_path):
    from glasswing.classify import classify_apk

    apk = _make_apk(tmp_path, ["lib/arm64-v8a/libnative.so"])
    v = classify_apk(apk)
    assert not v.is_flutter_target and not v.has_flutter_engine and not v.mixed


def test_build_hook_script_substitutes_offsets():
    from glasswing.hook import build_hook_script

    js = build_hook_script({"arm64-v8a": 0x1000}, {"arm64-v8a": "20008052c0035fd6"})
    assert '"arm64-v8a": 4096' in js
    assert '"arm64-v8a": "20008052c0035fd6"' in js
    # template placeholders fully consumed
    assert "{{" not in js and "}}" not in js


def test_hook_agent_is_valid_javascript(tmp_path):
    """Guard against Python-isms (e.g. implicit string concat) in the JS template.

    The agent only reaches frida at runtime, so a SyntaxError there would
    otherwise surface as a cryptic create_script() crash on-device."""
    import shutil
    import subprocess

    from glasswing.hook import build_hook_script

    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available for JS syntax checking")

    js = build_hook_script(
        {"arm64-v8a": 0x1000, "x86_64": 0x2000},
        {"arm64-v8a": "20008052c0035fd6", "x86_64": "b8010000c3"},
    )
    script = tmp_path / "agent.js"
    script.write_text(js)
    proc = subprocess.run([node, "--check", str(script)], capture_output=True, text=True)
    assert proc.returncode == 0, f"agent template is not valid JS:\n{proc.stderr}"


def test_hook_exposes_load_flag():
    from typer.testing import CliRunner

    from glasswing.cli import app

    result = CliRunner().invoke(app, ["hook", "--help"],
                                env={"NO_COLOR": "1", "TERM": "dumb"})
    assert result.exit_code == 0
    # strip any residual ANSI escapes (CI terminals may still colorize)
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert "--load" in plain
    assert "-l" in plain


def test_wrap_user_script_composes_bootstrap():
    from glasswing.hook import wrap_user_script

    js = wrap_user_script("Java.perform(function () { send('hi'); });", "/target/my.js")
    assert "__glasswing_load_bridge" in js           # bridge bootstrap present
    assert 'Script.evaluate("/target/my.js"' in js   # named evaluation for clean stacks
    assert "Java.perform" in js


def test_wrapped_user_script_is_valid_javascript(tmp_path):
    import shutil
    import subprocess

    from glasswing.hook import wrap_user_script

    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available for JS syntax checking")

    js = wrap_user_script("Java.perform(function () { send('hi'); });", "/target/my.js")
    script = tmp_path / "wrapped.js"
    script.write_text(js)
    proc = subprocess.run([node, "--check", str(script)], capture_output=True, text=True)
    assert proc.returncode == 0, f"wrapped user script is not valid JS:\n{proc.stderr}"


def test_bridge_request_is_served():
    """frida 17+ runtimes ask for the Java bridge; the handler must post it back."""
    from glasswing.cli import _frida_message_handler

    posted = []

    class FakeScript:
        def post(self, message):
            posted.append(message)

    handler = _frida_message_handler(FakeScript(), tag="x.js")
    handler({"type": "send", "payload": {"type": "frida:load-bridge", "name": "Java"}}, None)

    assert len(posted) == 1
    assert posted[0]["type"] == "frida:bridge-loaded"
    assert posted[0]["filename"] == "java.js"
    assert "Java" in posted[0]["source"]


def test_bridge_handler_passes_normal_messages_through(capsys):
    from glasswing.cli import _frida_message_handler

    calls = []

    class FakeScript:
        def post(self, message):
            calls.append(message)

    handler = _frida_message_handler(FakeScript())
    handler({"type": "send", "payload": {"type": "patched"}}, None)
    assert calls == []  # nothing bridge-like: no post
    assert "patched" in capsys.readouterr().out


def test_wildcard_arm64_volatile_words():
    pattern = _wildcard_bytes(
        b"\x20\x00\x80\x52" + b"\xc0\x03\x5f\xd6" + b"\x01\x00\x00\x94",
        0, 12, "arm64-v8a")
    # BL (0x94xxxxxx) is volatile → the last qword is wildcarded
    assert pattern == "20 00 80 52 c0 03 5f d6 ?? ?? ?? ??"


def test_wildcard_x86_rip_rel_wildcards():
    pattern = _wildcard_bytes(
        b"\x48" + b"\x8d\x3d\x11\x22\x33\x44" + b"\x55\x48\x89\xe5",
        0, 11, "x86_64")
    # LEA with rip-relative disp32 → wildcard the 4-byte displacement
    assert pattern == "48 8d 3d ?? ?? ?? ?? 55 48 89 e5"


def test_extract_dart_version():
    blob = b"junk\x00Dart VM version: 3.47.7 (stable) abc\x00trailer"
    assert scanner.extract_dart_version(blob).startswith("3.47.7")
    assert scanner.extract_dart_version(b"nothing here") is None


def test_extract_dart_version_engine_format():
    # how engines actually embed it: no "Dart VM version:" prefix
    blob = (b"\x00\x013.14.0 (stable) (Wed Nov 4 16:28:39 2026 -0800) "
            b"on \"android_arm64\"\x00")
    assert scanner.extract_dart_version(blob) == "3.14.0"
    assert scanner.extract_dart_version(b"\x0013.14.0 not a version\x00") is None


def test_find_by_signature_selects_by_dart_or_flutter_version():
    e47 = scanner.SignatureEntry(version="3.47.x", dart="3.13.x", arch="x86_64",
                                 pattern="AB CD EF 01")
    e50 = scanner.SignatureEntry(version="3.50.x", dart="3.14.x", arch="x86_64",
                                 pattern="AB CD EF 02")
    db_dict = {"x86_64": {"3.47.x": e47, "3.50.x": e50}}
    data = b"\x00\xAB\xCD\xEF\x01\x00\xAB\xCD\xEF\x02"

    assert scanner.find_by_signature(data, "x86_64", "3.14.0", db_dict) == (0x06, "3.50.x")
    assert scanner.find_by_signature(data, "x86_64", "3.13.7", db_dict) == (0x01, "3.47.x")
    assert scanner.find_by_signature(data, "x86_64", "3.50.1", db_dict) == (0x06, "3.50.x")
    # unknown engine → strict, never another engine's pattern
    assert scanner.find_by_signature(data, "x86_64", "3.15.0", db_dict) == (None, None)


def test_signature_yaml_roundtrip_keeps_dart(tmp_path):
    entry = scanner.SignatureEntry(version="3.50.x", dart="3.14.x", arch="x86_64",
                                   pattern="55 41 57", offset=0x10, source="test")
    path = tmp_path / "sigs.yaml"
    scanner.dump_signatures([entry], str(path))
    assert scanner.load_signatures(str(path))["x86_64"]["3.50.x"].dart == "3.14.x"


def test_shipped_signature_db_is_consistent():
    db_path = os.path.join(os.path.dirname(scanner.__file__), "db", "signatures.yaml")
    entries = [e for per_arch in scanner.load_signatures(db_path).values()
               for e in per_arch.values()]
    assert entries
    for e in entries:
        assert e.dart, f"{e.arch} {e.version}: missing dart version"
        align = {"arm64-v8a": 4, "armeabi-v7a": 2}.get(e.arch, 1)
        assert e.offset % align == 0, f"{e.arch} {e.version}: misaligned entry offset"


_PACIASP = (0xD503233F).to_bytes(4, "little")
_BTI_C = (0xD503245F).to_bytes(4, "little")
_SUB_SP = bytes.fromhex("ffc301d1")


def test_signature_entry_steps_back_over_arm64_pac_and_bti():
    from glasswing.so_patch import _signature_entry

    data = b"\x00" * 4 + _BTI_C + _PACIASP + _SUB_SP
    # a pattern that matched after the hints → entry is the first hint
    assert _signature_entry(data, "arm64-v8a", 12) == 4
    assert _signature_entry(data, "arm64-v8a", 4) == 4      # already at entry
    assert _signature_entry(data, "x86_64", 12) == 12        # arm64-only rule


def test_signature_entry_refuses_misaligned_hits():
    from glasswing.so_patch import LocateFailed, _signature_entry

    with pytest.raises(LocateFailed):
        _signature_entry(b"\x00" * 16, "armeabi-v7a", 5)    # mid Thumb insn
    with pytest.raises(LocateFailed):
        _signature_entry(b"\x00" * 16, "arm64-v8a", 6)


# --- Android packed relocations (APS2), used by Flutter 3.50+ engines ---


def _sleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and not b & 0x40) or (v == -1 and b & 0x40):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _aps2(*nums: int) -> bytes:
    return b"APS2" + b"".join(_sleb(n) for n in nums)


def test_android_packed_rela_decoding():
    from glasswing.locate import _iter_android_packed

    rel, jump = 1027, 1026  # R_AARCH64_RELATIVE, R_AARCH64_JUMP_SLOT
    blob = _aps2(
        6, 0x1000,                          # count, initial r_offset
        # group: by_info|by_offset_delta|has_addend, per-reloc addend deltas
        3, 1 | 2 | 8, 8, rel, 0x5000, 0x10, -0x8,
        # group: by_info|by_addend|has_addend, per-reloc offset deltas
        2, 1 | 4 | 8, jump, -0x5008, 0x100, 0x8,
        # group: nothing grouped, no addend -> addend resets to 0
        1, 0, 0x10, rel,
    )
    assert list(_iter_android_packed(blob, is_rela=True)) == [
        (0x1008, rel, 0x5000),
        (0x1010, rel, 0x5010),
        (0x1018, rel, 0x5008),
        (0x1118, jump, 0),
        (0x1120, jump, 0),
        (0x1130, rel, 0),
    ]


def test_android_packed_rel_decoding_ignores_addends():
    from glasswing.locate import _iter_android_packed

    # REL tables carry no addends even if the has_addend flag is set
    blob = _aps2(2, 0x2000, 2, 1 | 2 | 8, 4, 23)  # R_ARM_RELATIVE
    assert list(_iter_android_packed(blob, is_rela=False)) == [
        (0x2004, 23, 0),
        (0x2008, 23, 0),
    ]


def test_android_packed_rejects_bad_magic():
    from glasswing.locate import _iter_android_packed

    with pytest.raises(ValueError):
        list(_iter_android_packed(b"APS1\x00\x00", is_rela=True))


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
