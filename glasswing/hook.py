"""In-memory (Frida) runtime bypass.

Flow: the HOST locates `session_verify_cert_chain` statically for every ABI in
the APK (struct locator — same binaries the device loads) and embeds the
resulting offsets in a small Frida agent. The agent waits for libflutter.so,
checks that the bytes at module_base + offset are the ones the host saw, and
only then patches. It reports every outcome, so the host never claims a hook
that did not happen.

Works with frida-server on a rooted device or emulator.
"""

from __future__ import annotations

import json
import threading
from typing import Callable, Optional

# Bytes compared before patching. Longer than any stub, so an app that was
# already patched statically can be told apart from a different engine build.
EXPECTED_LEN = 16

AGENT_TEMPLATE = r"""
// glasswing runtime agent — authorized use only.
'use strict';

// All maps are ABI -> value, computed on the host.
var OFFSETS = {{offsets}};          // entry vaddr relative to the module base
var STUBS = {{stubs}};              // return-true stub (hex)
var EXPECTED = {{expected}};        // original bytes at the entry (hex)
var TRACE = {{trace}};              // replace the function and report each call
var REDIRECT = {{redirect}};        // original TCP port -> local relay port
var MODULE_NAME = "libflutter.so";

var EM = { 183: 'arm64-v8a', 40: 'armeabi-v7a', 62: 'x86_64', 3: 'x86' };
var FRIDA_ARCH = { arm64: 'arm64-v8a', arm: 'armeabi-v7a', x64: 'x86_64', ia32: 'x86' };

function report(status, extra) {
  var msg = { type: 'glasswing', status: status };
  for (var k in (extra || {})) msg[k] = extra[k];
  send(msg);
}

function archOfModule(base) {
  // ELF header: e_ident 16 bytes, then e_type(2), e_machine(2)
  return EM[base.add(0x12).readU16()] || FRIDA_ARCH[Process.arch] || null;
}

function toHex(ptr, len) {
  return Array.from(new Uint8Array(ptr.readByteArray(len)))
    .map(function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
}

function fromHex(hex) {
  var out = [];
  for (var i = 0; i < hex.length; i += 2) out.push(parseInt(hex.substr(i, 2), 16));
  return out;
}

var handled = false;
var traceCallback = null;           // keeps the NativeCallback alive
var traceCalls = 0;

function installTrace(target, arch) {
  traceCallback = new NativeCallback(function () {
    report('verify_call', { count: ++traceCalls });
    return 1;
  }, 'int', ['pointer', 'pointer', 'pointer']);
  // Thumb code addresses carry the LSB
  Interceptor.replace(arch === 'armeabi-v7a' ? target.or(1) : target, traceCallback);
  Interceptor.flush();
}

function writeStub(target, bytes) {
  try {
    Memory.patchCode(target, bytes.length, function (code) { code.writeByteArray(bytes); });
  } catch (e) {
    // fallback: protect + write for sandboxed mappings
    Memory.protect(target, bytes.length, 'rwx');
    target.writeByteArray(bytes);
    Memory.protect(target, bytes.length, 'r-x');
  }
}

function handleModule(mod) {
  if (handled) return;
  handled = true;
  try {
    var arch = archOfModule(mod.base);
    if (arch === null || OFFSETS[arch] === undefined) {
      report('unsupported_abi', { arch: arch });
      return;
    }
    var target = mod.base.add(OFFSETS[arch]);
    var info = { arch: arch, target: target.toString() };
    var stub = STUBS[arch], expected = EXPECTED[arch];
    if (OFFSETS[arch] + 16 > mod.size) {
      report('mismatch', info);
      return;
    }
    var stubbed = toHex(target, stub.length / 2) === stub;
    if (!stubbed && expected && toHex(target, expected.length / 2) !== expected) {
      report('mismatch', info);
      return;
    }
    if (TRACE) {
      installTrace(target, arch);
    } else if (!stubbed) {
      writeStub(target, fromHex(stub));
      if (toHex(target, stub.length / 2) !== stub) {
        report('failed', { arch: arch, error: 'the patch did not stick' });
        return;
      }
    }
    report(stubbed ? 'already_patched' : 'patched', info);
  } catch (e) {
    report('failed', { error: String(e) });
  }
}

function watchForModule() {
  // The observer runs before the app can use the library, so no early
  // connection slips through. Polling is the safety net behind it.
  try {
    Process.attachModuleObserver({
      onAdded: function (mod) { if (mod.name === MODULE_NAME) handleModule(mod); }
    });
  } catch (e) {}
  var ticks = 0;
  var timer = setInterval(function () {
    if (!handled) {
      var mod = Process.findModuleByName(MODULE_NAME);
      if (mod !== null) handleModule(mod);
      else if (++ticks === 100) report('waiting');        // ~10s
    }
    if (handled) clearInterval(timer);
  }, 100);
}

function installRedirect() {
  // dart:io ignores Android's proxy setting: send its connections to the
  // host's relay instead (reachable on 127.0.0.1 through `adb reverse`).
  var AF_INET = 2, AF_INET6 = 10;
  Interceptor.attach(Module.getGlobalExportByName('connect'), {
    onEnter: function (args) {
      var addr = args[1];
      if (addr.isNull()) return;
      var family = addr.readU16();
      if (family !== AF_INET && family !== AF_INET6) return;
      var port = (addr.add(2).readU8() << 8) | addr.add(3).readU8();
      var relay = REDIRECT[port];
      if (relay === undefined) return;
      if (family === AF_INET && addr.add(4).readU8() === 127) return;   // app-local
      var kind = Socket.type(args[0].toInt32());
      if (kind !== 'tcp' && kind !== 'tcp6') return;                    // leave UDP alone
      // rewrite a copy: the caller's sockaddr is const
      var size = family === AF_INET ? 16 : 28;
      var copy = Memory.alloc(size);
      Memory.copy(copy, addr, size);
      copy.add(2).writeByteArray([relay >> 8, relay & 0xff]);
      if (family === AF_INET) copy.add(4).writeByteArray([127, 0, 0, 1]);
      else copy.add(8).writeByteArray([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]);
      this.keepAlive = copy;
      args[1] = copy;
    }
  });
}

if (Object.keys(REDIRECT).length > 0) {
  try { installRedirect(); }
  catch (e) { report('redirect_failed', { error: String(e) }); }
}
watchForModule();
"""


USER_SCRIPT_BOOTSTRAP = r"""
// glasswing: load frida 17+ bridges (Java/ObjC/Swift) on demand — same
// contract as the official REPL. No-op on runtimes that bundle them (frida 16).
function __glasswing_load_bridge(name) {
  var result;
  send({ type: 'frida:load-bridge', name: name });
  recv('frida:bridge-loaded', function (m) {
    result = Script.evaluate('/frida/bridges/' + m.filename, '(function () { ' +
      [m.source,
       "Object.defineProperty(globalThis, '" + name + "', { value: bridge });",
       'return bridge;'].join('\n') + ' })();');
  }).wait();
  return result;
}
['ObjC', 'Swift', 'Java'].forEach(function (name) {
  try {
    if (typeof globalThis[name] !== 'undefined')
      return;                       // runtime bundles this bridge already
    Object.defineProperty(globalThis, name, {
      configurable: true,
      get: function () { return __glasswing_load_bridge(name); }
    });
  } catch (e) {}                    // keep going if the slot is not writable
});
"""


def wrap_user_script(source: str, name: str) -> str:
    """Compose a `-l` user script: bridge bootstrap + named evaluation.

    frida 17 removed the bundled Java/ObjC/Swift bridges; the glasswing host
    serves them when the runtime asks (frida:load-bridge -> frida:bridge-loaded),
    mirroring frida-tools' REPL so community scripts keep working unchanged.
    """
    return (USER_SCRIPT_BOOTSTRAP + "\n" +
            f"Script.evaluate({json.dumps(name)}, {json.dumps(source)});\n")


def build_hook_script(
    offsets: dict[str, int],
    stub_hexes: dict[str, str],
    expected_hexes: Optional[dict[str, str]] = None,
    trace: bool = False,
    redirect: Optional[dict[int, int]] = None,
) -> str:
    """Render the Frida agent with the host-computed per-ABI maps."""
    values = {
        "offsets": offsets,
        "stubs": stub_hexes,
        "expected": expected_hexes or {},
        "trace": trace,
        "redirect": redirect or {},
    }
    js = AGENT_TEMPLATE
    for name, value in values.items():
        js = js.replace("{{" + name + "}}", json.dumps(value))
    return js


# ---------------------------------------------------------------------------
# Host side: run the session
# ---------------------------------------------------------------------------


class HookError(RuntimeError):
    """The bypass is not active; the message says why."""


_FAILURES = {
    "mismatch": "the app on the device uses a different libflutter.so than this APK, so "
                "nothing was patched. Leave out the APK path and pass --package: glasswing "
                "then reads the installed version",
    "unsupported_abi": "the app runs with ABI {arch}, which this APK (or --arch) doesn't cover",
    "failed": "patching failed: {error}",
}


def running_pid(device, package: str) -> int:
    """PID of a running app. Frida lists Android processes by display name, so
    look the package up by its identifier."""
    for app in device.enumerate_applications([package]):
        if app.identifier == package and app.pid:
            return app.pid
    raise HookError(f"{package} is not running — start it, or drop --no-spawn")


def run_hook(
    device,
    package: str,
    agent_src: str,
    user_scripts: list[tuple[str, str]],
    *,
    spawn: bool,
    make_handler: Callable,
    log: Callable[[str], None],
    on_active: Callable[[dict], None],
) -> str:
    """Hook the app and block until the session ends; returns the reason.

    `on_active` runs once the agent confirmed the bypass. Raises HookError if
    it could not be applied. A spawned app is never left suspended: if setup
    fails before the app was resumed, it is closed."""
    decided, ended = threading.Event(), threading.Event()
    outcome: dict = {}
    end_reason = ["session closed"]

    def on_status(payload: dict) -> None:
        status = payload.get("status")
        if status == "waiting":
            log("libflutter.so isn't loaded yet — open a Flutter screen in the app")
        elif status == "verify_call":
            log(f"certificate check #{payload.get('count')} bypassed")
        elif status == "redirect_failed":
            log(f"proxy redirect failed: {payload.get('error')}")
        elif not decided.is_set():
            outcome.update(payload)
            decided.set()

    def on_detached(reason, *_crash) -> None:
        end_reason[0] = str(reason)
        ended.set()

    pid = device.spawn([package]) if spawn else running_pid(device, package)
    suspended = spawn
    session = None
    try:
        session = device.attach(pid)
        session.on("detached", on_detached)
        agent = session.create_script(agent_src)
        agent.on("message", make_handler(agent, None, on_status))
        agent.load()
        # user scripts share the session and load after the bypass agent
        for name, source in user_scripts:
            try:
                script = session.create_script(wrap_user_script(source, name))
                script.on("message", make_handler(script, name, None))
                script.load()
            except Exception as exc:
                raise HookError(f"failed to load {name}: {exc}") from exc
            log(f"loaded user script {name}")
        if spawn:
            device.resume(pid)
            suspended = False

        while not decided.wait(0.2):
            if ended.is_set():
                raise HookError(f"the app closed before the bypass was active ({end_reason[0]})")
        status = outcome.get("status")
        if status not in ("patched", "already_patched"):
            text = _FAILURES.get(status, "unexpected agent status: {status}")
            raise HookError(text.format(**{"arch": None, "error": None, **outcome}))
        on_active(outcome)
        while not ended.wait(0.5):
            pass
        return end_reason[0]
    finally:
        if suspended:
            try:
                device.kill(pid)
            except Exception as exc:
                log(f"could not close the suspended app: {exc}")
        if session is not None and not ended.is_set():
            session.detach()
