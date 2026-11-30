"""Resolve every catalogue site on one body and write its camera profile.

Order of the methods, as the ILCE-6400A port study recommends
(docs/plans/wifisync-multi-body-profiles.md): exported name, then the masked byte signature
learned from the known bodies, then string anchors (RTTI class name of a
vtable, unique strings the function reads). Each site gets a confidence:

    high      two or more methods agree on one address
    medium    one method found one address and nothing contradicts it
    doubtful  the methods disagree, several candidates remain, nothing is found, or a known
              caveat applies: ``needs_human`` is set and no address is chosen

A fourth rule only ever picks among signature candidates: the candidate at the distance the
known bodies keep from at least two neighbouring sites already resolved (same compile unit).

A profile holds names, offsets, lengths and hashes only: no firmware bytes.
"""
from __future__ import annotations

from tools import wifisync_hook_profile as hp
from tools.fw_profiles import catalog as catmod
from tools.fw_profiles import learn as L
from tools.fw_profiles.binlib import Lib

SCHEMA = "fw-camera-profile/1"
MIN_KEPT = 12            # fixed bytes a lone signature hit needs to be trusted
CONFIDENT = ("high", "medium")


def rtti_anchor(lib: Lib, rtti: dict) -> dict:
    """The address point of the one primary vtable whose RTTI class name was learned."""
    points = [a + rtti["delta"] for a in lib.rtti_vtables(rtti["class"].encode())]
    anchor = f"RTTI {rtti['class']}"
    if len(points) == 1:
        return {"result": "unique", "value": points[0], "anchor": anchor}
    return {"result": "ambiguous" if points else "none", "candidates": points, "anchor": anchor}


def cave(lib: Lib, size: int) -> dict:
    start = lib.zero_tail(size)
    if start is None:
        return {"result": "none", "why": f"no {size}-byte zero tail in the last code page"}
    return {"result": "unique", "value": start}


def site_methods(site: catmod.Site, lib: Lib, learned: dict, body_id: str) -> dict:
    """Run each learned method on its own."""
    m: dict = {}
    if learned.get("name"):
        m["name"] = L.resolve_name(lib, learned["name"], site.kind, body_id)
    elif learned.get("name_refused"):
        m["name"] = {"result": "refused", "why": "the known bodies' ports use different functions here"}
    if site.kind in ("code", "table") and learned.get("signature"):
        m["signature"] = L.sig_scan(lib, learned["signature"])
    if learned.get("rtti"):
        m["string"] = rtti_anchor(lib, learned["rtti"])
    elif learned.get("strings"):
        m["string"] = string_anchor(lib, learned["strings"])
    if site.kind == "cave":
        m["cave"] = cave(lib, site.cave_len)
    return m


def string_anchor(lib: Lib, anchors: list[dict]) -> dict:
    """Function start + delta, for the function that reads every learned unique string (each
    string gives the set of functions that load it; the sets are intersected)."""
    sets, used = [], []
    for a in anchors:
        s = lib.unique_string(a["text"].encode())
        if s is None:
            continue
        cands = set()
        for ref in lib.string_refs.get(s, []) + lib.code_words(s):
            b = lib.function_bounds(ref)
            if b:
                cands.add(b[0] + a["delta"])
        if cands:
            sets.append(cands)
            used.append(a["text"])
    if not sets:
        return {"result": "none", "anchor": "strings"}
    values = set.intersection(*sets)
    # The strings themselves stay in the private cache: the profile names them by hash only.
    label = f"{len(used)} unique string(s), FNV-1a " + ", ".join(L.fnv(t.encode()) for t in used)
    if len(values) == 1:
        return {"result": "unique", "value": values.pop(), "anchor": label}
    if values:
        return {"result": "ambiguous", "candidates": sorted(values), "anchor": label}
    return {"result": "none", "anchor": label, "why": "no single function reads all the strings"}


def _doubtful(why: str, found: dict, candidates=()) -> dict:
    return {"found_by": sorted(found), "candidates": sorted(candidates), "value": None,
            "confidence": "doubtful", "needs_human": True, "why": why}


def decide(site: catmod.Site, m: dict) -> dict:
    """Combine the methods into one value, a confidence and the reason."""
    found = {k: r["value"] for k, r in m.items() if r.get("result") in ("found", "unique")}
    name = m.get("name", {})
    if name.get("result") == "found":
        # Another access path of the same symbol (its direct address when the port goes through
        # the PLT or GOT) is the same site, not a disagreement.
        paths = {int(v, 16) for v in name.get("paths", {}).values()}
        for k in list(found):
            if k != "name" and found[k] in paths:
                found[k] = name["value"]
    sig = m.get("signature", {})
    weak_signature = sig.get("result") == "unique" and sig.get("kept", 0) < MIN_KEPT
    values = set(found.values())
    if site.caveat == "ports_disagree":
        return _doubtful("the two existing ports call different functions here; a person must choose",
                         found, values | set(sig.get("candidates", [])))
    if len(values) > 1:
        return _doubtful("methods disagree: " + ", ".join(f"{k} {hp.hx(v)}" for k, v in found.items()),
                         found, values)
    if values:
        value = values.pop()
        strong = [k for k in found if not (k == "signature" and weak_signature)]
        if len(found) >= 2:
            confidence, why = "high", " and ".join(sorted(found)) + " agree"
        elif strong:
            confidence, why = "medium", f"found by {strong[0]} only"
        else:
            return _doubtful(f"only a short signature ({sig.get('kept')} fixed bytes) matches", found, [value])
        return {"found_by": sorted(found), "candidates": [], "value": value, "confidence": confidence,
                "needs_human": False, "why": why}
    candidates = set(sig.get("candidates", [])) | set(m.get("string", {}).get("candidates", []))
    if candidates:
        return _doubtful(f"{len(candidates)} candidates, none chosen", found, candidates)
    return _doubtful("not found by any method", found)


def neighbour_pick(sites: dict, learned: dict) -> None:
    """Choose among signature candidates by the distance the known bodies keep from two or
    more neighbouring sites resolved here with confidence (never invents an address)."""
    for sid, r in sites.items():
        if r.get("confidence") != "doubtful" or r.get("caveat") or len(r.get("candidates", [])) < 2:
            continue
        votes: dict[int, list[str]] = {}
        for n in learned[sid].get("neighbours", []):
            nr = sites.get(n["site"])
            if not nr or nr.get("confidence") not in CONFIDENT or nr.get("picked_by_neighbours"):
                continue
            want = (nr["value"] & ~1) + n["delta"]
            if want in r["candidates"]:
                votes.setdefault(want, []).append(n["site"])
        good = {v: who for v, who in votes.items() if len(who) >= 2}
        if len(good) == 1 and len(votes) == 1:
            v, who = good.popitem()
            r.update(value=v, confidence="medium", needs_human=False, picked_by_neighbours=True,
                     found_by=["signature", "neighbours"],
                     why=f"{len(r['candidates'])} signature candidates; this one sits where the known "
                         f"bodies put it relative to {', '.join(who[:3])}")


def patch_check(site: catmod.Site, lib: Lib, va: int, learned: dict) -> dict:
    """The bytes a mod overwrites (and replays) at the site, compared with the known bodies."""
    raw = lib.read(va, site.patch_len) or b""
    h = L.fnv(raw)
    same = sorted(b for b, x in learned.get("patch", {}).items() if x == h)
    out = {"len": site.patch_len, "fnv1a32": h, "same_as": same}
    if not same and learned.get("patch"):
        out["problem"] = ("the bytes the mod overwrites differ from every known body: its saved copy "
                          "and trampoline must be rebuilt for this body")
    return out


def resolve_body(body: L.Body, cat: catmod.Catalog, learned: dict, wifisync=None) -> dict:
    """The profile of one cached body."""
    sites: dict[str, dict] = {}
    for s in cat.sites:
        lib = body.lib(s.lib)
        ls = learned["sites"].get(s.id, {})
        if lib is None:
            sites[s.id] = {"lib": s.lib, "value": None, "confidence": "missing", "needs_human": True,
                           "why": f"{s.lib} is not in this firmware", "methods": {}}
            continue
        m = site_methods(s, lib, ls, body.id)
        r = decide(s, m)
        r["lib"] = s.lib
        if s.caveat:
            r["caveat"] = s.caveat
        r["methods"] = m
        sites[s.id] = r
    neighbour_pick(sites, learned["sites"])
    for s in cat.sites:
        r = sites[s.id]
        lib = body.lib(s.lib)
        ls = learned["sites"].get(s.id, {})
        if r.get("value") is not None:
            va = r["value"]
            name = r["methods"].get("name") or {}
            access = name.get("access") if "name" in r["found_by"] else None
            access = access or L.DEFAULT_ACCESS.get(s.kind, s.kind)
            # The Thumb bit follows the convention of the known pins for this access kind (some
            # mods keep it in the address, others add it when calling); unseen kinds take it from
            # the symbol.
            thumb = ls.get("thumb", {}).get(access)
            if thumb is None:
                thumb = name.get("thumb", False)
            r["access"] = access
            r["thumb"] = bool(thumb)
            r["value"] = hp.hx(va | (1 if thumb else 0))
            if s.patch_len:
                r["patch"] = patch_check(s, lib, va, ls)
                if r["patch"].get("problem"):
                    r.update(confidence="doubtful", needs_human=True, why=r["why"] + "; " + r["patch"]["problem"])
        if body.id in s.pins:
            r["pin"] = hp.hx(s.pins[body.id])
            r["matches_pin"] = r.get("value") == r["pin"]
            if not r["matches_pin"]:
                pin = s.pins[body.id] & ~1
                r["pin_among_candidates"] = pin in r.get("candidates", [])
                # The pin may be another access path of the same exported name (its PLT stub or
                # GOT word where we give the direct address): the same object.
                paths = (r["methods"].get("name") or {}).get("paths", {})
                r["pin_same_symbol"] = r.get("value") is not None and pin in {int(v, 16) for v in paths.values()}
        r["candidates"] = [hp.hx(c) for c in r.get("candidates", [])]
        r["methods"] = {k: _clean(v) for k, v in r["methods"].items()}
    files = {}
    for name in sorted({s.lib for s in cat.sites} | {"im.elf"}):
        lib = body.lib(name)
        if lib is not None:
            files[name] = {"size": lib.size, "sha256": lib.sha256}
    profile = {
        "schema": SCHEMA,
        "id": body.id,
        "identity": {k: v for k, v in body.identity.items() if k not in ("dir", "source")},
        "files": files,
        "learned_from": learned["bodies"],
        "sites": sites,
    }
    if wifisync is not None:
        profile["wifisync"] = wifisync(body, cat, sites)
    profile["mods"] = mods_summary(cat, profile)
    profile["summary"] = summary(cat, sites)
    return profile


def _clean(r: dict) -> dict:
    """A method's result with its addresses written as hex."""
    out = dict(r)
    if isinstance(out.get("value"), int):
        out["value"] = hp.hx(out["value"])
    if "candidates" in out:
        out["candidates"] = [hp.hx(c) if isinstance(c, int) else c for c in out["candidates"]]
    return out


def is_automatic(r: dict) -> bool:
    return r["confidence"] in CONFIDENT and not r["needs_human"]


def summary(cat: catmod.Catalog, sites: dict) -> dict:
    s39 = [sites[s.id] for s in cat.sites if s.study39]
    return {
        "study39": len(s39),
        "study39_automatic": sum(map(is_automatic, s39)),
        "study39_high": sum(r["confidence"] == "high" for r in s39),
        "study39_doubtful": sum(r["needs_human"] for r in s39),
        "all_sites": len(sites),
        "all_automatic": sum(map(is_automatic, sites.values())),
    }


def mods_summary(cat: catmod.Catalog, profile: dict) -> dict:
    """Per mod: can its values be filled in automatically, and if not, why.
    status 'automatic': every site found with confidence and nothing to write by hand ('camera'
    may still list readings needed on the body); 'human': sites or items need a person ('blocking',
    'manual'); 'not applicable': another platform, or a library the mod hooks is absent."""
    sites = profile["sites"]
    platform = profile["identity"].get("platform")
    out = {}
    for mod, meta in cat.mods.items():
        need = [s for s in cat.sites if mod in s.used_by]
        missing = sorted({s.lib for s in need if sites[s.id]["confidence"] == "missing"})
        blocking = [{"site": s.id, "why": sites[s.id]["why"]} for s in need if sites[s.id]["needs_human"]]
        items = profile["wifisync"]["items"] if mod == "wifisync" and "wifisync" in profile else []
        manual = [{"item": i["name"], "why": i["why"]} for i in items if i["status"] == "manual"]
        camera = [{"item": i["name"], "why": i["why"]} for i in items if i["status"] == "camera"]
        if platform and platform != "ARM 32-bit":
            not_applicable = f"its programs are {platform}, another platform than the bodies this mod targets"
        elif missing:
            not_applicable = "this firmware has no " + ", ".join(missing)
        else:
            not_applicable = None
        out[mod] = {"label": meta["label"], "sites": len(need), "sites_automatic": len(need) - len(blocking),
                    "blocking": blocking, "manual": manual, "camera": camera,
                    "requires": meta.get("requires", []), "not_applicable": not_applicable,
                    "automatic": not not_applicable and not blocking and not manual}
    for r in out.values():
        for req in r["requires"]:
            label = out[req]["label"]
            if out[req]["not_applicable"] and not r["not_applicable"]:
                r["not_applicable"] = f"it needs {label}, which does not apply here"
                r["automatic"] = False
            elif not out[req]["automatic"]:
                r["automatic"] = False
                r["manual"].append({"item": label, "why": f"needs {label}, which is not automatic here"})
    for r in out.values():
        if r["not_applicable"]:
            r["status"] = "not applicable"
        else:
            r["status"] = "automatic" if r["automatic"] else "human"
    return out
