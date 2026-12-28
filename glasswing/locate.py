"""Locate BoringSSL's ssl_crypto_x509_session_verify_cert_chain via the SSL_X509_METHOD vtable.

Primary (arch-independent) locator, derived from ground-truth analysis of
BoringSSL's ssl/ssl_x509.cc and validated on real libflutter.so binaries
(x86_64 + arm64 release) plus runtime confirmation on-device with Frida.

How it works (version-independent):
  * Flutter embeds BoringSSL statically in libflutter.so. dart:io TLS uses
    `SSL_CTX_new(TLS_method())` + `SSL_CTX_set_verify(SSL_VERIFY_PEER, cb)`,
    i.e. the X509 method path: every client handshake's certificate
    verification runs through `ssl_crypto_x509_session_verify_cert_chain`.
  * The binary is stripped; function names are not present as strings in
    recent engines (verified empirically).
  * `session_verify_cert_chain` is a member of the
    `SSL_X509_METHOD ssl_crypto_x509_method` vtable: consecutive function
    pointers in .data.rel.ro, one RELATIVE dynamic relocation per slot.
  * So: collect RELATIVE relocations, find dense runs of consecutive slots
    whose addends all point into .text with a tight span, then validate the
    candidate whose addend's function body references BOTH "ssl_client" and
    "ssl_server" (the ternary that appears only inside this function).

Validation per engine version is documented in db/signatures.yaml once the
byte-level signature has been extracted (gen-sig), which serves as the fallback.
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from typing import Optional

from elftools.elf.elffile import ELFFile

# ABI: (RELATIVE reloc code, slot size, thumb entry)
_ARCH = {
    "x86_64": {"rel": 8, "slot": 8, "thumb": False},
    "x86": {"rel": 8, "slot": 4, "thumb": False},
    "arm64-v8a": {"rel": 1027, "slot": 8, "thumb": False},   # R_AARCH64_RELATIVE
    "armeabi-v7a": {"rel": 23, "slot": 4, "thumb": True},    # R_ARM_RELATIVE
}

ANCHOR_STRINGS = (b"ssl_client\x00", b"ssl_server\x00")


@dataclass
class RelocSlot:
    slot_va: int     # relocated slot's virtual address
    addend_va: int   # value (target VA) the slot will hold at load time


@dataclass
class MethodVtableCandidate:
    slots: list[RelocSlot]
    base_slot: int

    @property
    def addends(self) -> list[int]:
        return [s.addend_va for s in self.slots]


@dataclass
class VerifyChainHit:
    arch: str
    entry_vaddr: int
    slot_va: int
    vtable_slots: list[int] = field(default_factory=list)
    validated_by: str = "string-anchors"


# ---------------------------------------------------------------------------
# ELF helpers
# ---------------------------------------------------------------------------


# Android packed relocation sections (lld --pack-dyn-relocs=android, "APS2").
# pyelftools doesn't know these types and reports the raw sh_type integer.
# Flutter 3.50+ engines ship .rela.dyn in this format.
_ANDROID_PACKED = {
    0x60000001: False, "SHT_ANDROID_REL": False,   # value: is_rela
    0x60000002: True, "SHT_ANDROID_RELA": True,
}

# APS2 group flags (bionic linker/linker_reloc_iterators.h)
_APS2_GROUPED_BY_INFO = 1
_APS2_GROUPED_BY_OFFSET_DELTA = 2
_APS2_GROUPED_BY_ADDEND = 4
_APS2_GROUP_HAS_ADDEND = 8


def _sleb128_stream(buf: bytes, pos: int):
    """Yield consecutive SLEB128-encoded integers from buf[pos:]."""
    n = len(buf)
    while pos < n:
        result = shift = 0
        while True:
            b = buf[pos]
            pos += 1
            result |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                break
        if b & 0x40:
            result -= 1 << shift
        yield result


def _iter_android_packed(blob: bytes, is_rela: bool):
    """Yield (r_offset, r_info, r_addend) from an Android APS2 packed table.

    Mirrors bionic's packed_reloc_iterator: a SLEB128 stream of
    [count, initial_offset, groups...], each group being
    [size, flags, (offset_delta), (info), (addend), per-reloc fields...].
    Offsets and addends are delta-encoded. r_addend is 0 for REL tables."""
    if blob[:4] != b"APS2":
        raise ValueError("not an APS2 packed relocation table")
    nums = _sleb128_stream(blob, 4)
    count = next(nums)
    offset = next(nums)
    info = addend = 0
    done = 0
    while done < count:
        size = next(nums)
        flags = next(nums)
        by_delta = flags & _APS2_GROUPED_BY_OFFSET_DELTA
        by_info = flags & _APS2_GROUPED_BY_INFO
        by_addend = flags & _APS2_GROUPED_BY_ADDEND
        has_addend = is_rela and flags & _APS2_GROUP_HAS_ADDEND
        delta = next(nums) if by_delta else 0
        if by_info:
            info = next(nums)
        if has_addend and by_addend:
            addend += next(nums)
        elif not has_addend:
            addend = 0
        for _ in range(size):
            offset += delta if by_delta else next(nums)
            if not by_info:
                info = next(nums)
            if has_addend and not by_addend:
                addend += next(nums)
            yield offset, info, addend
        done += size


def _iter_dyn_relocs(elf: ELFFile):
    """Yield (r_offset, r_type, r_addend or None) across REL/RELA sections,
    including Android APS2-packed ones. r_addend is None for REL (implicit)."""
    is64 = elf.elfclass == 64
    addr_mask = (1 << elf.elfclass) - 1
    for sec in elf.iter_sections():
        st = sec.header["sh_type"]
        if st in ("SHT_RELA", "SHT_REL"):
            is_rela = st == "SHT_RELA"
            for r in sec.iter_relocations():
                yield r["r_offset"], r["r_info_type"], (r["r_addend"] if is_rela else None)
        elif st in _ANDROID_PACKED:
            is_rela = _ANDROID_PACKED[st]
            for off, info, addend in _iter_android_packed(sec.data(), is_rela):
                info &= addr_mask
                r_type = info & 0xFFFFFFFF if is64 else info & 0xFF
                yield off & addr_mask, r_type, ((addend & addr_mask) if is_rela else None)


def _iter_rela_relative(data: bytes, arch: str) -> dict[int, int]:
    """slot VA -> addend VA for RELATIVE-type dynamic relocations."""
    meta = _ARCH[arch]
    elf = ELFFile(io.BytesIO(data))
    out: dict[int, int] = {}
    for slot, r_type, addend in _iter_dyn_relocs(elf):
        if r_type != meta["rel"]:
            continue
        if addend is None:
            off = _va_to_off(elf, slot)
            if off is None:
                continue
            addend = int.from_bytes(data[off:off + 4], "little")
        out[slot] = addend
    return out


def _vas(data: bytes) -> tuple[Optional[int], Optional[int], ELFFile]:
    """(text_vaddr, text_size, elf) — from .text section or exec PT_LOAD."""
    elf = ELFFile(io.BytesIO(data))
    for sec in elf.iter_sections():
        if sec.name == ".text":
            return int(sec["sh_addr"]), int(sec["sh_size"]), elf
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and (seg["p_flags"] & 0x1):
            return int(seg["p_vaddr"]), int(seg["p_filesz"]), elf
    return None, None, elf


def _va_to_off(elf: ELFFile, vaddr: int) -> Optional[int]:
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            va, off, filesz = int(seg["p_vaddr"]), int(seg["p_offset"]), int(seg["p_filesz"])
            if va <= vaddr < va + filesz:
                return off + (vaddr - va)
    return None


def _off_to_va(elf: ELFFile, off: int) -> Optional[int]:
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            va, off0, filesz = int(seg["p_vaddr"]), int(seg["p_offset"]), int(seg["p_filesz"])
            if off0 <= off < off0 + filesz:
                return va + (off - off0)
    return None


# ---------------------------------------------------------------------------
# Candidate discovery
# ---------------------------------------------------------------------------


def _dense_runs(
    relocs: dict[int, int], slot_size: int, text_lo: int, text_hi: int,
    min_members: int = 12, max_span: int = 0x4000,
) -> list[MethodVtableCandidate]:
    """Group slots into dense runs: consecutive slot addresses (exact spacing)
    whose addends all land in the executable range within a tight span.

    Additional structure filter (ground-truthed):
      * the vtable is (almost) ascending: reject runs whose addend sequence
        is not monotonically increasing with <= 2 exceptions."""
    if not relocs:
        return []
    slots = sorted(relocs)
    runs: list[MethodVtableCandidate] = []
    n = len(slots)
    i = 0
    while i < n:
        run: list[RelocSlot] = []
        j = i
        while j < n:
            slot = slots[j]
            addend = relocs[slot]
            expected = run[-1].slot_va + slot_size if run else slot
            if slot != expected:
                break
            if not (text_lo <= addend < text_hi):
                break
            run.append(RelocSlot(slot_va=slot, addend_va=addend))
            span = max(r.addend_va for r in run) - min(r.addend_va for r in run)
            if len(run) >= min_members and span > max_span:
                break
            j += 1
        if len(run) >= min_members:
            addends = [r.addend_va for r in run]
            excs = sum(
                1 for a, b in zip(addends, addends[1:]) if a >= b
            )
            if excs <= 2:
                runs.append(MethodVtableCandidate(slots=run, base_slot=run[0].slot_va))
        i = max(j, i + 1)
    return runs


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _validate_entry(
    data: bytes, elf: ELFFile, arch: str, entry_va: int, entry_end: int
) -> int:
    """How many DISTINCT anchor strings does the function body reference?

    The vtable supplies each function's size implicitly: the body spans
    [entry_va, entry_end) where entry_end is the next member's entry (the
    compiler packs functions from one translation unit adjacently)."""
    lo = _va_to_off(elf, entry_va)
    hi = _va_to_off(elf, entry_end)
    if lo is None or hi is None or hi <= lo:
        return 0
    if arch == "armeabi-v7a" and entry_va & 1:
        return _thumb_anchor_count(data, elf, entry_va, lo, hi)
    refs = _anchor_xrefs(data, elf, arch)  # memoized: {anchor_off: {insn_off, ...}}
    hit_anchors = set()
    for anchor, insns in refs.items():
        for insn_off in insns:
            if lo <= insn_off < hi:
                hit_anchors.add(anchor)
                break
    return len(hit_anchors)


# REX.W-style prefix, LEA opcode, ModRM mod=00 rm=101 (rip-relative)
_RIP_LEA_RE = re.compile(rb"(?=[\x40-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])")


def _thumb_anchor_count(data: bytes, elf: ELFFile, entry_va: int, lo: int, hi: int) -> int:
    """Distinct anchor strings a Thumb function body references.

    Position-independent Thumb code loads a pc-relative distance from the
    literal pool (or via movw/movt) and adds pc, so the string's address never
    appears as a plain word. Follow those register values through the body."""
    wanted = {}
    for text in ANCHOR_STRINGS:
        off = data.find(text)
        if off >= 0:
            wanted[_off_to_va(elf, off)] = off
    base = entry_va & ~1
    lo &= ~1
    regs: dict[int, int] = {}
    seen = set()
    i = lo
    while i + 4 <= hi:
        op = int.from_bytes(data[i:i + 2], "little")
        pc = base + (i - lo) + 4
        if op & 0xF800 == 0x4800:                           # LDR rt, [pc, #imm8*4]
            pool = lo + ((pc & ~3) + (op & 0xFF) * 4 - base)
            regs[(op >> 8) & 7] = int.from_bytes(data[pool:pool + 4], "little")
        elif op & 0xFF78 == 0x4478:                         # ADD rd, pc
            rd = (op & 7) | ((op >> 4) & 8)
            if rd in regs:
                target = (regs.pop(rd) + pc) & 0xFFFFFFFF
                if target in wanted:
                    seen.add(target)
        elif op & 0xF800 in (0xE800, 0xF000, 0xF800):       # 32-bit instruction
            op2 = int.from_bytes(data[i + 2:i + 4], "little")
            if op & 0xFF7F == 0xF85F:                       # LDR.W rt, [pc, #±imm12]
                delta = (op2 & 0xFFF) if op & 0x80 else -(op2 & 0xFFF)
                pool = lo + ((pc & ~3) + delta - base)
                regs[op2 >> 12] = int.from_bytes(data[pool:pool + 4], "little")
            elif op & 0xFB70 == 0xF240:                     # MOVW / MOVT
                imm = ((op & 0xF) << 12 | (op & 0x400) << 1 | (op2 & 0x7000) >> 4 | op2 & 0xFF)
                rd = (op2 >> 8) & 0xF
                regs[rd] = (regs.get(rd, 0) & 0xFFFF) | imm << 16 if op & 0x80 else imm
            i += 2
        i += 2
    return len(seen)


# Memo for _anchor_xrefs: (id(data), arch) -> (data, elf, refs).
# The cache holds a strong reference to `data` (and `elf`) on purpose: bare
# id() keys would be unsafe after garbage collection recycles an address.
_XREF_MEMO: dict[tuple[int, str], tuple[bytes, ELFFile, dict[int, set]]] = {}
_XREF_MEMO_MAX = 8  # blobs retained across calls (each ~libflutter-sized)


def _anchor_xrefs(data: bytes, elf: ELFFile, arch: str) -> dict[int, set]:
    """Memoized map: anchor-string file offset -> set of instruction file offsets
    referencing it. Computed once per (data, arch); references are:
      x86_64/x86 : any rip-relative LEA (REX? 8D mod=00 rm=101)
      arm64-v8a  : ADRP+ADD pair materializing the anchor VA
      armeabi-v7a: 4-byte literal words equal to the anchor VA (ARM-mode code;
                   Thumb bodies are handled by _thumb_anchor_count)
    """
    key = (id(data), arch)
    cached = _XREF_MEMO.get(key)
    if cached is not None and cached[0] is data:
        return cached[2]

    anchors = {data.find(s) for s in ANCHOR_STRINGS}
    anchors = {o for o in anchors if o >= 0}
    refs: dict[int, set] = {a: set() for a in anchors}
    if not anchors:
        _store_xref_memo(key, data, elf, refs)
        return refs

    if arch in ("x86_64", "x86"):
        loads = [(int(seg["p_vaddr"]), int(seg["p_offset"]), int(seg["p_filesz"]))
                 for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD"]
        wanted = {_off_to_va(elf, a): a for a in anchors}
        for m in _RIP_LEA_RE.finditer(data):
            i = m.start()
            if i + 7 > len(data):
                break
            disp = int.from_bytes(data[i + 3:i + 7], "little", signed=True)
            for va, off, size in loads:
                if off <= i < off + size:
                    hit = wanted.get(va + (i - off) + 7 + disp)
                    if hit is not None:
                        refs[hit].add(i)
                    break
    elif arch == "arm64-v8a":
        import array as _array
        words = None
        # scan every executable PT_LOAD
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            off0, filesz = int(seg["p_offset"]), int(seg["p_filesz"])
            if filesz < 8:
                continue
            code = data[off0:off0 + (filesz // 4) * 4]
            n = len(code) // 4
            if n == 0:
                continue
            if words is None:
                words = _array.array("I")
            words.frombytes(code)
            base_va = int(seg["p_vaddr"])
            adrp: dict[int, int] = {}
            for k in range(n):
                insn = words[k]
                pc = base_va + k * 4
                if (insn & 0x9F000000) == 0x90000000:  # ADRP
                    rd = insn & 0x1F
                    immlo = (insn >> 29) & 0x3
                    immhi = (insn >> 5) & 0x7FFFF
                    imm21 = (immhi << 2) | immlo
                    if imm21 & (1 << 20):
                        imm21 -= 1 << 21
                    adrp[rd] = ((pc >> 12) << 12) + (imm21 << 12)
                    continue
                if (insn & 0xFFC00000) == 0x91000000:  # ADD (imm, 64-bit)
                    rd, rn = insn & 0x1F, (insn >> 5) & 0x1F
                    imm12 = (insn >> 10) & 0xFFF
                    if rd == rn and rd in adrp:
                        toff = _va_to_off(elf, adrp[rd] + imm12)
                        if toff in refs:
                            refs[toff].add(off0 + k * 4)
                        adrp.pop(rd, None)
            words = None
    else:  # armeabi-v7a literal pools
        import struct
        # find 4-byte words matching anchor VAs
        anchor_vas = {(_off_to_va(elf, a), a) for a in anchors}
        anchor_vas = {(v, o) for v, o in anchor_vas if v is not None}
        for va, aoff in anchor_vas:
            needle = struct.pack("<I", va)
            start = 0
            while True:
                i = data.find(needle, start)
                if i < 0:
                    break
                refs[aoff].add(i)
                start = i + 4

    _store_xref_memo(key, data, elf, refs)
    return refs


def _store_xref_memo(
    key: tuple[int, str], data: bytes, elf: ELFFile, refs: dict[int, set]
) -> None:
    """Store an xref result, retaining strong refs to (data, elf) for key safety."""
    if len(_XREF_MEMO) >= _XREF_MEMO_MAX:
        _XREF_MEMO.clear()
    _XREF_MEMO[key] = (data, elf, refs)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def locate_verify_chain(data: bytes, arch: str) -> Optional[VerifyChainHit]:
    """Locate session_verify_cert_chain's entry VA in a libflutter.so blob."""
    meta = _ARCH.get(arch)
    if meta is None:
        raise ValueError(f"unsupported arch: {arch!r}")

    text_va, text_size, elf = _vas(data)
    if text_va is None:
        return None
    relocs = _iter_rela_relative(data, arch)
    runs = _dense_runs(relocs, meta["slot"], text_va, text_va + text_size,
                       min_members=12, max_span=0x4000)

    # anchor-validated addend, window bounded by the next member
    MAX_FUNC = 0x2000
    for run in runs:
        addends = [s.addend_va for s in run.slots]
        for k, slot in enumerate(run.slots):
            entry = addends[k]
            end = min(addends[k + 1] if k + 1 < len(addends) else entry + MAX_FUNC,
                      entry + MAX_FUNC)
            if _validate_entry(data, elf, arch, entry, end) == 2:
                return VerifyChainHit(
                    arch=arch, entry_vaddr=entry, slot_va=slot.slot_va,
                    vtable_slots=addends,
                    validated_by="string-anchors",
                )

    # No guess by table position: checked against nine official engines, that
    # rule never pointed at this function. Refusing beats patching another one.
    return None
