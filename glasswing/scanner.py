"""Signature matching and misc libflutter metadata.

Responsibilities kept here (locate.py owns the struct-locator heuristic):
  * wildcard pattern compilation + matching (db fast path),
  * db/signatures.yaml loading / writing / merging,
  * best-effort Dart version extraction from the libflutter.so bytes.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Optional

import yaml

# ---------------------------------------------------------------------------
# Wildcard patterns
# ---------------------------------------------------------------------------


def pattern_to_bytes(pattern: str) -> tuple[bytes, bytes]:
    """Convert a hex wildcard string into (value_bytes, mask_bytes).

    'AB CD ??' -> values b'\\xAB\\xCD\\x00', mask b'\\xFF\\xFF\\x00'.
    Mask is 0xFF for literal bytes, 0x00 for skipped ones; `5?`-style tokens
    allow half-byte matching (mask 0xF0 or 0x0F).
    """
    tokens = pattern.split()
    if not tokens:
        raise ValueError("empty pattern")
    val = bytearray()
    mask = bytearray()
    for tok in tokens:
        if tok in ("??", "*", "?"):
            val.append(0x00)
            mask.append(0x00)
            continue
        if len(tok) == 2 and "?" in tok:
            hi_mask = 0x00 if tok[0] == "?" else 0xF0
            lo_mask = 0x00 if tok[1] == "?" else 0x0F
            hi_val = 0x00 if tok[0] == "?" else (int(tok[0], 16) << 4)
            lo_val = 0x00 if tok[1] == "?" else int(tok[1], 16)
            val.append(hi_val | lo_val)
            mask.append(hi_mask | lo_mask)
            continue
        try:
            byte = int(tok, 16)
        except ValueError as exc:
            raise ValueError(f"bad token {tok!r} in pattern {pattern!r}") from exc
        val.append(byte)
        mask.append(0xFF)
    return bytes(val), bytes(mask)


def _longest_literal(value: bytes, mask: bytes) -> tuple[int, int]:
    """Return (offset, length) of the longest fully-wildcard-free byte run."""
    best_off, best_len, run_off, run_len = 0, 0, 0, 0
    for i, m in enumerate(mask):
        if m == 0xFF:
            if run_len == 0:
                run_off = i
            run_len += 1
            if run_len > best_len:
                best_off, best_len = run_off, run_len
        else:
            run_len = 0
    return best_off, best_len


def match_pattern(data: bytes, pattern: str, max_matches: int = 64) -> list[int]:
    """Return file offsets in `data` matching wildcard `pattern`.

    Fast path: anchor on the longest literal byte-run and use bytes.find, then
    verify the full pattern at each anchor hit."""
    val, mask = pattern_to_bytes(pattern)
    lit_off, lit_len = _longest_literal(val, mask)
    if lit_len == 0:
        raise ValueError("pattern has no literal bytes to anchor on")
    literal = bytes(v & 0xFF for v in val[lit_off:lit_off + lit_len])
    matches: list[int] = []
    start = 0
    while len(matches) < max_matches:
        idx = data.find(literal, start)
        if idx == -1:
            break
        start = idx + 1
        cand = idx - lit_off
        if cand < 0:
            continue
        chunk = data[cand:cand + len(val)]
        if len(chunk) != len(val):
            break
        if all(c & m == v & m for c, v, m in zip(chunk, val, mask)):
            matches.append(cand)
    return matches


# ---------------------------------------------------------------------------
# Signature DB
# ---------------------------------------------------------------------------


@dataclass
class SignatureEntry:
    version: str                  # Flutter release label, e.g. "3.50.x" (the DB key)
    arch: str
    pattern: str
    offset: Optional[int] = None  # file offset within libflutter.so (informational)
    source: Optional[str] = None
    dart: Optional[str] = None    # Dart SDK version(s) of that engine, e.g. "3.14.x";
                                  # this is what extract_dart_version detects

    def dump(self) -> dict:
        out: dict = {"version": self.version}
        if self.dart:
            out["dart"] = self.dart
        out.update(arch=self.arch, pattern=self.pattern,
                   offset=self.offset, source=self.source)
        return out


def load_signatures(path: str) -> dict[str, dict[str, SignatureEntry]]:
    """Load signatures.yaml into {arch: {version: entry}}."""
    if not os.path.isfile(path):
        return {}
    entries: dict[str, dict[str, SignatureEntry]] = {}
    with open(path) as fh:
        doc = yaml.safe_load(fh) or {}
    for item in doc.get("signatures", []):
        entry = SignatureEntry(
            version=str(item["version"]),
            arch=item["arch"],
            pattern=item["pattern"],
            offset=item.get("offset"),
            source=item.get("source"),
            dart=str(item["dart"]) if item.get("dart") is not None else None,
        )
        entries.setdefault(entry.arch, {})[entry.version] = entry
    return entries


def dump_signatures(entries: list[SignatureEntry], path: str) -> None:
    """Write a flat signature list to YAML (overwrites)."""
    doc = {"signatures": [e.dump() for e in sorted(entries, key=lambda e: (e.arch, e.version))]}
    with open(path, "w") as fh:
        yaml.safe_dump(doc, fh, sort_keys=False)


def merge_signature_list(
    base: dict[str, dict[str, SignatureEntry]], new: list[SignatureEntry]
) -> list[SignatureEntry]:
    """Merge `new` entries over `base` (same arch+version => overwrite)."""
    merged: dict[tuple[str, str], SignatureEntry] = {}
    for arch_versions in base.values():
        for version, entry in arch_versions.items():
            merged[(entry.arch, version)] = entry
    for entry in new:
        merged[(entry.arch, entry.version)] = entry
    return list(merged.values())


# ---------------------------------------------------------------------------
# Version extraction
# ---------------------------------------------------------------------------

# Engines embed Dart_VersionString() as e.g.
#   3.14.0 (stable) (Wed Nov 4 16:28:39 2026 -0800) on "android_arm64"
# The "Dart VM version: " prefix is only added at runtime, so it is optional.
_DART_VERSION_RE = re.compile(
    rb"(?:Dart VM version: )?(?<![0-9.])([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?)"
    rb" \((?:stable|beta|dev|main)\)(?: \([^()\x00]{1,64}\) on \"[a-z]+_[a-z0-9_]+\")?"
)
_SEMVER_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


def extract_dart_version(data: bytes) -> Optional[str]:
    """Best-effort Dart SDK version (e.g. "3.14.0") from the libflutter.so blob."""
    m = _DART_VERSION_RE.search(data)
    return m.group(1).decode("ascii", "replace") if m else None


def _version_key_matches(requested: str, key: Optional[str]) -> bool:
    """Exact label match, "3.14.x"-style minor wildcard, or semver equality."""
    if not key:
        return False
    if requested == key:
        return True
    m = _SEMVER_RE.match(requested.strip())
    if not m:
        return False
    req = m.group(0)
    return req.startswith(key[:-1]) if key.endswith(".x") else req == key


def signature_matches_version(entry: SignatureEntry, requested: str) -> bool:
    """Does `requested` select this entry? Accepts the detected Dart version
    (matched against `dart`) or a Flutter label like "3.50.x" (against `version`)."""
    return (_version_key_matches(requested, entry.dart)
            or _version_key_matches(requested, entry.version))


# ---------------------------------------------------------------------------
# Strategy: known signature lookup
# ---------------------------------------------------------------------------


def find_by_signature(
    data: bytes,
    arch: str,
    version: Optional[str],
    signatures: dict[str, dict[str, SignatureEntry]],
) -> tuple[Optional[int], Optional[str]]:
    """Locate the verify-cert-chain entry via a known signature.

    With a version, only entries for that engine are tried (strict: another
    engine's pattern is never applied); without one, all entries are tried.
    A pattern that hits several places counts only if one of them is the
    recorded offset: guessing could patch an unrelated function.

    Returns (file_offset, matched_version) or (None, None)."""
    search_order = list(signatures.get(arch, {}).values())
    if version:
        search_order = [e for e in search_order if signature_matches_version(e, version)]
    for sig in search_order:
        matches = match_pattern(data, sig.pattern)
        if matches:
            if sig.offset is not None and sig.offset in matches:
                return sig.offset, sig.version
            if len(matches) == 1:
                return matches[0], sig.version
    return None, None
