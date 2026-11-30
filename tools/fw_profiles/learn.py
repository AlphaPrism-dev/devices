"""Learn, from the known bodies, what identifies each site: its exported name, a masked byte
signature, string anchors (RTTI class names, unique strings the function reads) and its
distance to neighbouring sites.

The result holds firmware bytes (the signatures), so it is written to the private cache only
(``fw-cache/_learned.json``), never to the repository.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from tools import wifisync_hook_profile as hp
from tools.fw_profiles import catalog as catmod
from tools.fw_profiles.binlib import Lib

LENGTHS = (16, 24, 32, 48, 64, 96)
MAXLEN = LENGTHS[-1]
MAX_ANCHORS = 4
NEIGHBOURS = 8
NEIGHBOUR_REACH = 0x40000


class Body:
    """The cached files of one body, opened on demand."""

    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.id = self.dir.name
        self._libs: dict[str, Lib | None] = {}
        p = self.dir / "identity.json"
        self.identity = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {"id": self.id}
        p = self.dir / "manifest.json"
        self.manifest = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}

    def path(self, name: str) -> Path | None:
        for sub in ("lib", "bin"):
            p = self.dir / "usr" / sub / name
            if p.is_file():
                return p
        return None

    def lib(self, name: str) -> Lib | None:
        if name not in self._libs:
            p = self.path(name)
            try:
                self._libs[name] = Lib(p) if p else None
            except ValueError:
                self._libs[name] = None
        return self._libs[name]


# ------------------------------------------------------------------ names

def name_hint(lib: Lib, kind: str, va: int) -> dict | None:
    """The exported name that places ``va`` in this file, if any."""
    if kind in ("code", "import") and va in lib.plt:
        st = lib.plt[va]
        return {"access": "plt", "names": [st["name"]], "delta": 0, "entry": "veneer" if st["len"] == 16 else "arm"}
    if kind == "data":
        for name, slots in lib.got_slots.items():
            if va in slots:
                return {"access": "got", "names": [name], "delta": 0}
    cover = lib.symbols_covering(va)
    if kind == "code":
        cover = [c for c in cover if c[3] == "func"]
    elif kind in ("data", "vtable"):
        cover = [c for c in cover if c[3] == "object"]
    else:
        return None
    if not cover:
        return None
    start = max(c[1] for c in cover)                 # innermost symbol
    names = sorted(c[0] for c in cover if c[1] == start)
    typ = next(c[3] for c in cover if c[1] == start)
    return {"access": "code" if typ == "func" else "object", "names": names, "delta": va - start}


def name_paths(lib: Lib, names: list[str], delta: int, kind: str) -> dict:
    """Every way a learned name reaches the site in ``lib``:
    {'direct': (value, thumb, 'code'|'object'), 'plt-arm': va, 'plt-veneer': va, 'got': va},
    plus 'symbol' (the alias found) and 'ambiguous' (several addresses for one name)."""
    out: dict = {}
    for name in names:
        vals = {(v & ~1, v & 1, t) for v, _s, t in lib.defined.get(name, [])}
        if len(vals) > 1:
            return {"symbol": name, "ambiguous": sorted(v + delta for v, _, _ in vals)}
        if vals:
            v, thumb, t = vals.pop()
            out.update(symbol=name, direct=(v + delta, bool(thumb), "code" if t == "func" else "object"))
            break
    for name in names:
        if delta == 0 and kind in ("code", "import"):
            for entry, va in lib.plt_entries(name).items():
                out.setdefault("symbol", name)
                out["plt-" + entry] = va
        if delta == 0 and kind == "data" and len(lib.got_slots.get(name, [])) == 1:
            out.setdefault("symbol", name)
            out["got"] = lib.got_slots[name][0]
    return out


def path_values(paths: dict) -> dict[str, int]:
    """Access kind -> even address, for the paths name_paths found."""
    out = {k: v for k, v in paths.items() if k in ("plt-arm", "plt-veneer", "got")}
    if "direct" in paths:
        out[paths["direct"][2]] = paths["direct"][0]
    return out


def resolve_name(lib: Lib, learned: dict, kind: str, body_id: str | None = None) -> dict:
    """Where a learned name puts the site: the access the known port of this body uses, else
    the direct address when this file defines the name, else its PLT stub or GOT word."""
    paths = name_paths(lib, learned["names"], learned["delta"], kind)
    if "ambiguous" in paths:
        return {"result": "ambiguous", "symbol": paths["symbol"], "candidates": paths["ambiguous"]}
    vals = path_values(paths)
    if not vals:
        return {"result": "absent"}
    order = [learned.get("access_by_body", {}).get(body_id)] if body_id else []
    order += ["code", "object", learned.get("plt_entry", "plt-arm"), "plt-arm", "plt-veneer", "got"]
    access = next(a for a in order if a in vals)
    r = {"result": "found", "symbol": paths["symbol"], "value": vals[access], "access": access,
         "paths": {k: hp.hx(v) for k, v in vals.items()}}
    if access in ("code", "object"):
        r["thumb"] = paths["direct"][1]
    return r


# ------------------------------------------------------------------ signatures

def combine(sigs: list[tuple[bytes, bytes]]) -> tuple[bytes, bytes]:
    """One pattern matching every body: a bit stays only where all masks keep it and all
    bodies agree."""
    p0, m0 = sigs[0]
    mask = bytearray(m0)
    for p, m in sigs[1:]:
        for i in range(len(mask)):
            mask[i] &= m[i] & ~(p0[i] ^ p[i]) & 0xFF
    return bytes(p0[i] & mask[i] for i in range(len(mask))), bytes(mask)


def kept(mask: bytes) -> int:
    return sum(1 for b in mask if b == 0xFF)


def sig_scan(lib: Lib, sig: dict, max_len: int = MAXLEN, min_kept: int = 12) -> dict:
    """Grow the signature until it matches one place in ``lib`` (or nothing, or still several
    at the longest length). Lengths in bytes: 16, 24, 32, 48, 64, 96. A single match with fewer
    than ``min_kept`` fixed bytes keeps growing while it still matches there, to gain evidence."""
    pat, msk = bytes.fromhex(sig["pattern"]), bytes.fromhex(sig["mask"])
    code = sig.get("code", True)
    last = None
    for n in LENGTHS:
        if n > min(max_len, len(pat)):
            break
        hits = lib.scan(pat[:n], msk[:n], code)
        if last and len(last["hits"]) == 1 and not hits:
            break                                  # the longer pattern no longer matches: keep the last
        last = {"len": n, "kept": kept(msk[:n]), "hits": hits}
        if not hits or (len(hits) == 1 and last["kept"] >= min_kept):
            break
    if last is None:
        return {"result": "not learned"}
    hits = last.pop("hits")
    if len(hits) == 1:
        return {"result": "unique", "value": hits[0], **last}
    if not hits:
        return {"result": "none", **last}
    return {"result": "ambiguous", "candidates": hits[:8], "count": len(hits), **last}


# ------------------------------------------------------------------ learning

def fnv(data: bytes) -> str:
    return hp.hx(hp.fnv1a32(data))


# How a value is reached when no exported name says otherwise, by site kind.
DEFAULT_ACCESS = {"code": "code", "table": "table", "data": "object", "vtable": "object"}


def learn_site(site: catmod.Site, bodies: dict[str, Body]) -> dict:
    """What identifies ``site`` on the known bodies that have its library."""
    per = {}
    for bid, body in bodies.items():
        lib = body.lib(site.lib) if bid in site.pins else None
        if lib is not None:
            per[bid] = (lib, site.pins[bid], site.pins[bid] & ~1)
    out: dict = {"site": site.id, "from": sorted(per)}
    if not per:
        return out
    out.update(_learn_name(site, per))
    access_by_body = (out["name"] or {}).get("access_by_body", {})
    # Thumb bit by access kind, as the pins carry it.
    out["thumb"] = {access_by_body.get(bid) or DEFAULT_ACCESS.get(site.kind, site.kind): bool(pin & 1)
                    for bid, (_, pin, _) in per.items()}
    if site.kind in ("code", "table"):
        sig = _learn_signature(site, per, access_by_body)
        if sig:
            out["signature"] = sig
    if site.kind in ("vtable", "data"):
        found = [lib.rtti_class_at(va) for lib, _, va in per.values()]
        classes = {(f[0].decode(), f[1]) for f in found if f}
        if len(classes) == 1 and all(found):
            cls, delta = classes.pop()
            out["rtti"] = {"class": cls, "delta": delta}
    if site.kind == "code":
        strings = _learn_strings(per)
        if strings:
            out["strings"] = strings
    if site.patch_len:
        # The bytes a mod overwrites: hashes only.
        out["patch"] = {bid: fnv(lib.read(va, site.patch_len) or b"") for bid, (lib, _, va) in per.items()}
    return out


def _learn_name(site: catmod.Site, per: dict) -> dict:
    """Every name a known body places here, kept only if, on every known body that has it, one
    of its access paths (direct, PLT stub, GOT word) is that body's pin."""
    hints = {bid: name_hint(lib, site.kind, va) for bid, (lib, _, va) in per.items()}
    candidates = []
    for h in hints.values():
        if h and (h["names"], h["delta"]) not in [(c["names"], c["delta"]) for c in candidates]:
            candidates.append(h)
    learned, refused = None, []
    for h in candidates:
        ok, access_by_body = True, {}
        for bid, (lib, _, va) in per.items():
            vals = path_values(name_paths(lib, h["names"], h["delta"], site.kind))
            hit = [a for a, v in vals.items() if v == va]
            if hit:
                access_by_body[bid] = hit[0]
            elif vals:
                ok = False
                refused.append({"name": h["names"][0], "body": bid, "pin": hp.hx(va),
                                "gives": {a: hp.hx(v) for a, v in vals.items()}})
        if ok and learned is None:
            learned = {"names": h["names"], "delta": h["delta"], "access_by_body": access_by_body}
            if h.get("entry"):
                learned["plt_entry"] = "plt-" + h["entry"]
    return {"name_hints": hints, "name": learned, "name_refused": refused}


def _learn_signature(site: catmod.Site, per: dict, access_by_body: dict) -> dict | None:
    """The masked bytes at the pins of the bodies where the site is code (or a table), merged."""
    code = site.kind == "code"
    sigs = {}
    for bid, (lib, _, va) in per.items():
        if access_by_body.get(bid, "code").startswith(("plt", "got")):
            continue
        m = lib.masked(va, MAXLEN, code=code)
        if m:
            sigs[bid] = m
    if not sigs:
        return None
    pat, msk = combine(list(sigs.values()))
    sig = {"pattern": pat.hex(), "mask": msk.hex(), "code": code, "from": sorted(sigs), "kept_96": kept(msk)}
    sig["self_check"] = {bid: _sig_check(per[bid][0], sig, per[bid][2]) for bid in sigs}
    return sig


def _learn_strings(per: dict) -> list[dict]:
    """Unique strings the function holding the site reads on every known body, at the same
    distance from the function start."""
    texts = []
    for lib, _, va in per.values():
        bounds = lib.function_bounds(va)
        got = set()
        for s in lib.strings_read_by(*bounds) if bounds else ():
            t = lib.cstr(s, 200)
            if t and lib.unique_string(t) == s:
                got.add((t.decode("ascii"), va - bounds[0]))
        texts.append(got)
    common = set.intersection(*texts)
    return [{"text": t, "delta": d} for t, d in sorted(common)[:MAX_ANCHORS]]


def _sig_check(lib: Lib, sig: dict, va: int) -> dict:
    r = sig_scan(lib, sig)
    r["right"] = r.get("value") == va or va in r.get("candidates", [])
    return {k: (hp.hx(v) if k == "value" else v) for k, v in r.items() if k != "candidates"}


def learn_neighbours(cat: catmod.Catalog, bodies: dict[str, Body], learned: dict) -> None:
    """For each code site: the other code sites of its library at the same distance on every
    known body (functions of one compile unit keep their order and sizes across builds)."""
    for s in cat.sites:
        if s.kind != "code":
            continue
        have = learned[s.id]["from"]
        if not have:
            continue
        near = []
        for n in cat.sites:
            if n is s or n.kind != "code" or n.lib != s.lib or n.caveat or not all(b in n.pins for b in have):
                continue
            ds = {(s.pins[b] & ~1) - (n.pins[b] & ~1) for b in have}
            if len(ds) == 1 and abs(d := ds.pop()) <= NEIGHBOUR_REACH:
                near.append({"site": n.id, "delta": d})
        near.sort(key=lambda x: abs(x["delta"]))
        learned[s.id]["neighbours"] = near[:NEIGHBOURS]


def learn(cat: catmod.Catalog, bodies: dict[str, Body]) -> dict:
    out = {"schema": "fw-profiles-learned/1", "bodies": sorted(bodies), "sites": {}}
    for s in cat.sites:
        out["sites"][s.id] = learn_site(s, bodies)
    learn_neighbours(cat, bodies, out["sites"])
    out["digest"] = hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest()
    return out


def known_bodies(cat: catmod.Catalog, cache: Path, only: list[str] | None = None) -> dict[str, Body]:
    out = {}
    for kid, meta in cat.known.items():
        if (only is not None and kid not in only) or meta.get("learn") is False:
            continue                                   # a check-only body is never learned from
        d = Path(cache) / kid
        if (d / "usr").is_dir():
            out[kid] = Body(d)
    return out
