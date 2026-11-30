"""Read-only views of one firmware library: names, PLT and GOT, RTTI vtables, strings, code.

Everything here parses bytes as data; nothing is executed. Built on
``tools/research/elf32_lite.py`` (ELF, masked Thumb patterns) and on the decoder of
``tools/wifisync_hook_profile.py`` (Thumb sweep, PLT stubs), reused as they are.
"""
from __future__ import annotations

import bisect
import hashlib
import re
import struct
from functools import cached_property
from pathlib import Path

from tools import wifisync_hook_profile as hp
from tools.research.elf32_lite import (Elf32Image, _thumb2_mask_32, _thumb16_mask, is_thumb32,
                                       scan_masked)

R_ARM_ABS32, R_ARM_GLOB_DAT, R_ARM_RELATIVE = 2, 21, 23
SHN_UNDEF = 0
_CLASS_NAME = re.compile(rb"^[1-9][0-9]{0,2}[A-Za-z_][A-Za-z0-9_]*$")


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


class Lib:
    """One ARM ELF32 file of a firmware, opened read-only."""

    def __init__(self, path: Path | str, data: bytes | None = None):
        self.path = Path(path)
        self.name = self.path.name
        self.data = data if data is not None else self.path.read_bytes()
        self.elf = Elf32Image(self.data, self.path)

    # ----------------------------------------------------------- identity

    @cached_property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def size(self) -> int:
        return len(self.data)

    def build_ids(self) -> list[str]:
        """'Sony CE Linux X.Y.Z.W' versions named in .comment, oldest first."""
        sec = self.elf.section(".comment")
        blob = self.elf.section_bytes(sec) if sec else b""
        found = {m.decode() for m in re.findall(rb"Sony CE Linux (\d+\.\d+\.\d+\.\d+)", blob)}
        return sorted(found, key=version_key)

    # ----------------------------------------------------------- bytes

    def off(self, va: int, n: int = 1) -> int | None:
        for s in self.elf.load_segments():
            o = s.p_offset + va - s.p_vaddr
            if s.p_vaddr <= va and va + n <= s.p_vaddr + s.p_filesz and o + n <= len(self.data):
                return o
        return None

    def read(self, va: int, n: int) -> bytes | None:
        o = self.off(va, n)
        return None if o is None else self.data[o:o + n]

    def u32(self, va: int) -> int | None:
        b = self.read(va, 4)
        return None if b is None else struct.unpack("<I", b)[0]

    def cstr(self, va: int, limit: int = 256) -> bytes | None:
        o = self.off(va)
        if o is None:
            return None
        end = self.data.find(b"\0", o, o + limit)
        return None if end < 0 else self.data[o:end]

    @cached_property
    def exec_spans(self) -> list[tuple[int, int, int]]:
        """(va, file offset, length) of the file-backed part of every executable section."""
        out = []
        for lo, hi in self.elf.executable_ranges():
            fo = self.off(lo)
            if fo is None:
                continue
            out.append((lo, fo, max(0, min(hi - lo, len(self.data) - fo))))
        return out

    @cached_property
    def load_spans(self) -> list[tuple[int, int, int]]:
        return [(s.p_vaddr, s.p_offset, max(0, min(s.p_filesz, len(self.data) - s.p_offset)))
                for s in self.elf.load_segments()]

    def scan(self, pattern: bytes, mask: bytes, code: bool = True) -> list[int]:
        """Addresses where the masked pattern matches: executable sections (2-byte steps) for
        code, every loaded byte (4-byte steps) for tables."""
        hits = []
        step = 2 if code else 4
        for va, fo, n in (self.exec_spans if code else self.load_spans):
            for o in scan_masked(self.data[fo:fo + n], pattern, mask, step=1):
                if (va + o) % step == 0:
                    hits.append(va + o)
        return sorted(set(hits))

    def masked(self, va: int, n: int, code: bool = True) -> tuple[bytes, bytes] | None:
        """``n`` bytes at ``va`` and their mask. For code, a linear Thumb sweep masks what moves
        between builds: branch and call offsets, PC-relative load offsets and the literal words
        those loads read (elf32_lite's Thumb-2 masks, plus the literal pool). Tables keep every
        byte."""
        va &= ~1
        fo = self.off(va, n)
        if fo is None:
            return None
        raw = self.data[fo:fo + n]
        if not code:
            return raw, b"\xff" * n
        msk = bytearray(b"\xff" * n)
        lits: set[int] = set()
        pos, end = va, va + n
        while pos < end:
            if pos in lits:
                pos += 2
                continue
            b = self.read(pos, 4) or (self.read(pos, 2) or b"") + b"\0\0"
            if len(b) < 4:
                break
            hw1, hw2 = struct.unpack("<HH", b)
            ins = hp.decode_thumb(self.image, pos)
            if ins is not None and ins.lit is not None:
                lits.update(range(ins.lit, ins.lit + (8 if ins.kind == "ldrd_lit" else 4)))
            if is_thumb32(hw1):
                m = struct.pack("<HH", *_thumb2_mask_32(hw1, hw2, structural=False))
                size = 4
            else:
                m = struct.pack("<H", _thumb16_mask(hw1, structural=False))
                size = 2
            for k in range(size):
                if pos - va + k < n:
                    msk[pos - va + k] = m[k]
            pos += size
        for a in lits:
            if va <= a < end:
                msk[a - va] = 0
        return bytes(r & m for r, m in zip(raw, msk)), bytes(msk)

    # ----------------------------------------------------------- names

    @cached_property
    def dynsyms(self) -> list[tuple[str, int, int, int, int]]:
        """(name, value, size, info, shndx) of every .dynsym entry."""
        sec = self.elf.section(".dynsym")
        if sec is None or not sec.sh_size or not (0 <= sec.sh_link < len(self.elf.sections)):
            return []
        strtab = self.elf.section_bytes(self.elf.sections[sec.sh_link])
        blob = self.elf.section_bytes(sec)
        out = []
        for pos in range(0, len(blob) - 15, sec.sh_entsize or 16):
            st_name, value, size, info, _other, shndx = struct.unpack_from("<IIIBBH", blob, pos)
            end = strtab.find(b"\0", st_name)
            name = strtab[st_name:end if end >= 0 else len(strtab)].decode("ascii", "replace")
            if name:
                out.append((name, value, size, info, shndx))
        return out

    @cached_property
    def defined(self) -> dict[str, list[tuple[int, int, str]]]:
        """Exported name -> [(value, size, 'func' | 'object' | 'other')] of the symbols this
        file defines (value keeps the Thumb bit of a function)."""
        out: dict[str, list[tuple[int, int, str]]] = {}
        for name, value, size, info, shndx in self.dynsyms:
            if shndx != SHN_UNDEF and value:
                typ = {2: "func", 1: "object"}.get(info & 0xF, "other")
                out.setdefault(name, []).append((value, size, typ))
        return out

    @cached_property
    def _by_addr(self) -> tuple[list[int], list[tuple[int, int, str, int, str]]]:
        rows = sorted(((v & ~1), max(size, 1), n, v, t) for n, vals in self.defined.items() for v, size, t in vals)
        return [r[0] for r in rows], rows

    def symbols_covering(self, va: int) -> list[tuple[str, int, int, str]]:
        """(name, start, value, type) of the defined symbols whose extent holds ``va``."""
        starts, rows = self._by_addr
        out = []
        i = bisect.bisect_right(starts, va) - 1
        while i >= 0 and va - starts[i] < 0x100000:
            start, size, name, value, typ = rows[i]
            if start <= va < start + size:
                out.append((name, start, value, typ))
            i -= 1
        return out

    @cached_property
    def plt(self) -> dict[int, dict]:
        """PLT stub (ARM start, and its Thumb veneer when present) -> {name, got, start, len}."""
        try:
            return hp.plt_stubs(self.image)
        except hp.AnalysisError:
            return {}

    def plt_entries(self, name: str) -> dict[str, int]:
        """{'arm': stub, 'veneer': stub - 4} for an imported name (veneer only if present)."""
        out = {}
        for va, st in self.plt.items():
            if st["name"] == name:
                out["veneer" if st["len"] == 16 else "arm"] = va
        return out

    @cached_property
    def relocs(self):
        return self.elf.relocations((".rel.dyn",))

    @cached_property
    def got_slots(self) -> dict[str, list[int]]:
        """Imported data name -> GOT word(s) (R_ARM_GLOB_DAT)."""
        out: dict[str, list[int]] = {}
        for r in self.relocs:
            if r.r_type == R_ARM_GLOB_DAT and r.symbol_name:
                out.setdefault(r.symbol_name, []).append(r.r_offset)
        return out

    @cached_property
    def pointer_words(self) -> dict[int, list[int]]:
        """Run-time value -> addresses of the relocated words holding it (R_ARM_RELATIVE: the
        in-place addend; R_ARM_ABS32 against a defined symbol: its value plus the addend)."""
        out: dict[int, list[int]] = {}
        for r in self.relocs:
            if r.r_type == R_ARM_RELATIVE:
                v = self.u32(r.r_offset)
            elif r.r_type == R_ARM_ABS32 and r.symbol_value:
                w = self.u32(r.r_offset)
                v = None if w is None else (w + r.symbol_value) & 0xFFFFFFFF
            else:
                continue
            if v is not None:
                out.setdefault(v, []).append(r.r_offset)
        return out

    @cached_property
    def _reloc_at(self) -> set[int]:
        return {r.r_offset for r in self.relocs}

    # ----------------------------------------------------------- strings

    def find_cstr(self, text: bytes) -> list[int]:
        """Addresses of every NUL-terminated ``text`` (any preceding byte) in loaded bytes."""
        out = []
        pat = text + b"\0"
        for va, fo, n in self.load_spans:
            blob = self.data[fo:fo + n]
            i = blob.find(pat)
            while i >= 0:
                out.append(va + i)
                i = blob.find(pat, i + 1)
        return out

    def unique_string(self, text: bytes) -> int | None:
        hits = self.find_cstr(text)
        return hits[0] if len(hits) == 1 else None

    # ----------------------------------------------------------- RTTI

    def rtti_vtables(self, cls: bytes) -> list[int]:
        """Address points of the primary vtables whose typeinfo is named ``cls``
        (e.g. b'15PAS_MenuListTab'): name string <- typeinfo + 4 <- vtable + 4, offset-to-top 0."""
        words = self.pointer_words
        out = set()
        for s in self.find_cstr(cls):
            for w in words.get(s, []):
                ti = w - 4
                for v in words.get(ti, []):
                    if self.u32(v - 4) == 0 and (v - 4) not in self._reloc_at:
                        out.add(v + 4)
        return sorted(out)

    def rtti_class_at(self, va: int, reach: int = 0x400) -> tuple[bytes, int] | None:
        """(class name, va - address point) of the primary vtable that holds ``va``."""
        words = self.pointer_words
        tis = {}
        for p in range(va & ~3, max(0, va - reach) - 1, -4):
            ti = self.u32(p)
            if ti is None or p not in self._reloc_at or self.u32(p - 4) != 0:
                continue
            if ti not in tis:
                name_ptr = self.u32(ti + 4)
                name = self.cstr(name_ptr, 128) if name_ptr is not None and (ti + 4) in self._reloc_at else None
                tis[ti] = name if name and _CLASS_NAME.match(name) else None
            if tis[ti]:
                if (p + 4) in self.rtti_vtables(tis[ti]):
                    return tis[ti], va - (p + 4)
        return None

    # ----------------------------------------------------------- code

    @cached_property
    def image(self) -> hp.Image:
        return hp.Image(self.data, self.path)

    @cached_property
    def _exidx(self) -> list[int]:
        return self.image.exidx_starts()

    def function_bounds(self, va: int) -> tuple[int, int] | None:
        """[start, end) of the function holding ``va``, from .ARM.exidx."""
        starts = self._exidx
        i = bisect.bisect_right(starts, va) - 1
        if i < 0:
            return None
        end = starts[i + 1] if i + 1 < len(starts) else None
        text_end = max((va0 + n for va0, _, n in self.exec_spans if va0 <= va < va0 + n), default=None)
        if text_end is None:
            return None
        return starts[i], min(end, text_end) if end is not None else text_end

    def pc_add_value(self, va: int, rd: int) -> int | None:
        """Value of ``add rd, pc`` at ``va`` when an LDR literal of rd closely precedes it."""
        for back in range(2, 22, 2):
            a = va - back
            hw = self.read(a, 2)
            if hw is None:
                return None
            h = struct.unpack("<H", hw)[0]
            if (h >> 11) == 0b01001 and ((h >> 8) & 7) == rd:
                lit = self.u32(((a + 4) & ~3) + (h & 0xFF) * 4)
                return None if lit is None else (lit + va + 4) & 0xFFFFFFFF
            if a >= 2:
                w = self.read(a - 2, 4)
                if w:
                    h1, h2 = struct.unpack("<HH", w)
                    if (h1 & 0xFF7F) == 0xF85F and (h2 >> 12) == rd:
                        pc4 = (a - 2 + 4) & ~3
                        lit = self.u32(pc4 + (h2 & 0xFFF) if h1 & 0x80 else pc4 - (h2 & 0xFFF))
                        return None if lit is None else (lit + va + 4) & 0xFFFFFFFF
        return None

    def strings_read_by(self, lo: int, hi: int) -> set[int]:
        """Addresses of C strings the function [lo, hi) loads (LDR literal of an address, or
        LDR literal + ADD rd, pc)."""
        out = set()
        for ins in hp.sweep(self.image, lo, hi):
            v = None
            if ins.kind == "ldr_lit":
                v = ins.value
            elif ins.kind == "add_pc" and ins.size == 2:
                v = self.pc_add_value(ins.va, ins.rd)
            if v is not None:
                s = self.cstr(v, 200)
                if s and len(s) >= 4 and all(32 <= c < 127 for c in s):
                    out.add(v)
        return out

    @cached_property
    def string_refs(self) -> dict[int, list[int]]:
        """Computed address -> code addresses that load it (``add rd, pc`` after an LDR
        literal, every even offset of the executable sections). Built once, on demand."""
        out: dict[int, list[int]] = {}
        rx = re.compile(rb"[\x78-\x7f\xf8-\xff]\x44", re.S)
        for va, fo, n in self.exec_spans:
            for m in rx.finditer(self.data, fo, fo + n):
                o = m.start()
                if (va + o - fo) & 1:
                    continue
                a = va + o - fo
                h = self.data[o] | self.data[o + 1] << 8
                rd = ((h >> 4) & 8) | (h & 7)
                v = self.pc_add_value(a, rd)
                if v is not None:
                    out.setdefault(v, []).append(a)
        return out

    def code_words(self, value: int) -> list[int]:
        """Aligned 32-bit words equal to ``value`` inside the executable sections (the literal
        pools of code that loads absolute addresses)."""
        pat = struct.pack("<I", value & 0xFFFFFFFF)
        out = []
        for va, fo, n in self.exec_spans:
            i = self.data.find(pat, fo, fo + n)
            while i >= 0:
                if (va + i - fo) % 4 == 0:
                    out.append(va + i - fo)
                i = self.data.find(pat, i + 1, fo + n)
        return out

    # ----------------------------------------------------------- cave

    def zero_tail(self, size: int) -> int | None:
        """Start of a ``size``-aligned, ``size``-byte run past the end of the file inside the
        last page of the executable PT_LOAD (zeros at run time), or None."""
        rx = [s for s in self.elf.load_segments() if s.p_flags & 1]
        if not rx or rx[0].p_offset != 0:
            return None
        page_end = (rx[0].p_vaddr + rx[0].p_memsz + 0xFFF) & ~0xFFF
        start = (rx[0].p_vaddr + len(self.data) + size - 1) & ~(size - 1)
        return start if start + size <= page_end else None
