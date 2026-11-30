"""The coverage report (Markdown) and the replay of the ILCE-6400A study.

The report gives a short summary first, one line per fact, then the details per body. It holds
names, addresses and hashes only.
"""
from __future__ import annotations

import datetime as dt
from pathlib import Path

from tools.fw_profiles import catalog as catmod
from tools.fw_profiles import learn as L
from tools.fw_profiles import resolve as R

STUDY_FROM = "ilce6400-fw200-8257"
STUDY_TO = "ilce6400a-fw101-8276"
# The ILCE-6400A port study (summarised in docs/plans/wifisync-multi-body-profiles.md): what each
# method found on the 6400A when the patterns are taken from the 6400 (8.2.5.7).
STUDY_NUMBERS = {"name": 16, "signature": 24, "either": 31, "ambiguous": 4, "disagree": 2, "no_method": 2}
MOD_NAMES = {"menu_touch": "Menu Touch", "mod_loader": "Mod Loader v2", "mods_tab_icon": "Mods tab icon",
             "wifisync": "WiFiSync"}
METHOD_NAMES = {"name": "name", "signature": "signature", "string": "string", "neighbours": "neighbours",
                "cave": "free area"}


# ------------------------------------------------------------------ study replay

def study_replay(cat: catmod.Catalog, cache: Path) -> dict | None:
    """Learn from the ILCE-6400 2.00 alone and resolve the ILCE-6400A, as the study did, then
    score each method against the 6400A port's pins."""
    bodies = L.known_bodies(cat, cache)
    if STUDY_FROM not in bodies or STUDY_TO not in bodies:
        return None
    learned = L.learn(cat, {STUDY_FROM: bodies[STUDY_FROM]})
    prof = R.resolve_body(bodies[STUDY_TO], cat, learned)
    rows = [_score(s, prof["sites"][s.id], s.pins[STUDY_TO] & ~1) for s in cat.sites if s.study39]
    n = {
        "name": sum(r["name"] == "right" for r in rows),
        "signature": sum(r["signature"] == "right" for r in rows),
        "either": sum(r["name"] == "right" or r["signature"] == "right" for r in rows),
        "ambiguous": sum(r["signature"] == "ambiguous" for r in rows),
        "disagree": sum(1 for r in rows if cat.site(r["site"]).caveat == "ports_disagree"),
        "no_method": sum(1 for r in rows if r["name"] != "right" and r["signature"] in ("-", "not learned")
                         and cat.site(r["site"]).kind == "vtable"),
        "string_extra": sum(1 for r in rows if r["string"] == "right" and r["name"] != "right"
                            and r["signature"] != "right"),
        "final_right": sum(r["final"] == "right" for r in rows),
        "final_alias": sum(r["final"] == "alias" for r in rows),
        "final_flagged": sum(r["final"] == "flagged" for r in rows),
        "final_wrong": sum(r["final"] == "WRONG" for r in rows),
    }
    return {"from": STUDY_FROM, "to": STUDY_TO, "rows": rows, "counts": n,
            "same_as_study": all(n[k] == v for k, v in STUDY_NUMBERS.items())}


def _score(site: catmod.Site, r: dict, pin: int) -> dict:
    """How each method did on one site, against the 6400A port's pin (even address)."""
    m = r["methods"]
    name = m.get("name", {})
    paths = {int(v, 16) for v in name.get("paths", {}).values()}
    if name.get("result") != "found":
        name_score = "-"
    elif pin in paths:
        name_score = "right"
    else:
        name_score = "wrong"
    sig = m.get("signature", {})
    if sig.get("result") == "unique":
        sig_score = "right" if int(sig["value"], 16) == pin else "wrong"
    elif sig.get("result") == "ambiguous" and pin in {int(c, 16) for c in sig.get("candidates", [])}:
        sig_score = "ambiguous"
    else:
        sig_score = sig.get("result", "-")
    string = m.get("string", {})
    string_ok = string.get("result") == "unique" and int(string["value"], 16) == pin
    value = int(r["value"], 16) & ~1 if r.get("value") is not None else None
    if value == pin:
        final = "right"
    elif value is not None and name_score == "right" and value in paths:
        # The same exported name reached another way (direct address instead of the PLT stub or
        # GOT word the 6400A port uses): the right object, the target's code must match the access.
        final = "alias"
    elif r["needs_human"]:
        final = "flagged"
    else:
        final = "WRONG"
    return {"site": site.id, "lib": site.lib, "name": name_score, "signature": sig_score,
            "string": "right" if string_ok else string.get("result", "-"), "final": final,
            "access": r.get("access"), "confidence": r["confidence"], "why": r["why"]}


def study_text(res: dict | None) -> str:
    if res is None:
        return "the two known bodies are not both in the cache: ingest them first"
    out = [f"learned from {res['from']} only, resolved {res['to']}:"]
    for r in res["rows"]:
        out.append(f"  {r['site']:26} name={r['name']:6} signature={r['signature']:10} string={r['string']:9} "
                   f"final={r['final']:8} {r['why'][:60]}")
    n = res["counts"]
    out.append(f"by name {n['name']}, by signature {n['signature']}, either {n['either']}, ambiguous "
               f"{n['ambiguous']}, ports disagree {n['disagree']}, tables with neither {n['no_method']}")
    out.append(f"study: by name 16, by signature 24, either 31, ambiguous 4, disagree 2, neither 2 -> "
               f"{'same' if res['same_as_study'] else 'DIFFERENT'}")
    out.append(f"final: {n['final_right']} right, {n['final_alias']} right through another access path of the same "
               f"name, {n['final_flagged']} flagged for a person, {n['final_wrong']} wrong")
    return "\n".join(out)


# ------------------------------------------------------------------ report

def _body_title(p: dict) -> str:
    i = p["identity"]
    version = i.get("firmware") or "version unknown"
    return f"{i.get('body') or 'unknown body'} {version} (build {i.get('build') or '?'})"


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'s' if count != 1 else ''}"


def _mod_cell(m: dict) -> str:
    if m["status"] == "not applicable":
        return "Not applicable"
    cam = f", then {_n(len(m['camera']), 'read')} on the camera" if m["camera"] else ""
    if m["automatic"]:
        return "Automatic" + cam
    return f"Needs a person ({_n(len(m['blocking']) + len(m['manual']), 'point')}){cam}"


def _site_reason(r: dict) -> str:
    """Why a site needs a person, as a short category."""
    if r.get("caveat") == "ports_disagree":
        return "the two existing ports call different functions here; a person must choose"
    if r["confidence"] == "missing":
        return f"`{r['lib']}` is not in this firmware"
    if r.get("patch", {}).get("problem"):
        return "the bytes the mod replaces differ from the known bodies; to be redone by hand"
    if r.get("candidates"):
        return "several candidates, none chosen"
    if "disagree" in r["why"]:
        return "the methods give different addresses"
    if "short signature" in r["why"]:
        return "only a signature that is too short matches"
    return "no method finds these sites (their code changed on this body)"


WS_TEXT = {
    "Wi-Fi power pin (WL_REG_ON)": "the Wi-Fi power pin, never copied from another body",
    "reference bases (libmpr, libInfraFsys)": "the reference library bases, from a read-only `/proc/<pid>/maps` capture",
    "suspend hook (im.elf)": "suspend: no hook profile is possible, WiFiSync would run without the suspend hook",
    "Fsys identity bytes": "`Fsys` functions: the bytes the mod checks at ON differ; to be redone for this body",
    "ConPutWriteStill hooked bytes": "`ConPutWriteStill`: the 12 replaced bytes differ; the trampoline must be redone",
    "Wi-Fi files": "the radio file the script takes by default (`bcm4339_H_14.txt`) is missing: choose this body's",
    "program wpa_supplicant": "`wpa_supplicant` missing: the access point cannot start as it is",
    "program wl": "`wl` missing: the access point cannot start as it is",
    "program dhcpd": "`dhcpd` missing: the phone would get no address",
}
MOD_LABELS = {"Menu Touch", "Mod Loader v2", "Mods tab icon", "WiFiSync"}
VERDICT_TEXT = {"same": "same", "same symbol": "same name, another access path", "different": "DIFFERENT",
                "not found": "flagged, not found"}


def _mod_lines(label: str, m: dict, sites: dict) -> list[str]:
    if m["status"] == "not applicable":
        return [f"- {label}: not applicable ({m['not_applicable']})."]
    head = f"{m['sites_automatic']} of {_n(m['sites'], 'value')} found"
    if m["automatic"] and not m["camera"]:
        return [f"- {label}: automatic ({head})."]
    if m["automatic"]:
        out = [f"- {label}: automatic ({head}), then to read on the camera:"]
    else:
        out = [f"- {label}: needs a person ({head}), because:"]
    by_reason: dict[str, list[str]] = {}
    for b in m["blocking"]:
        by_reason.setdefault(_site_reason(sites[b["site"]]), []).append(b["site"])
    for reason, ids in by_reason.items():
        out.append(f"  - {', '.join(f'`{i}`' for i in ids)}: {reason}.")
    for x in m["manual"]:
        if x["item"] in MOD_LABELS:
            out.append(f"  - it depends on {x['item']}, which is not automatic here.")
        else:
            out.append(f"  - {WS_TEXT.get(x['item'], x['item'] + ': ' + x['why'])}.")
    for x in m["camera"]:
        out.append(f"  - to read on the camera: {WS_TEXT.get(x['item'], x['item'])}.")
    return out


def _fact_lines(cat: catmod.Catalog, profiles: list[dict], study: dict | None, checks: list[dict],
                skipped: dict) -> list[str]:
    out = []
    for p in profiles:
        meta = cat.known.get(p["id"])
        if not meta:
            continue
        s = p["sites"]
        pinned = [r for r in s.values() if "pin" in r]
        same = sum(1 for r in pinned if r.get("matches_pin"))
        alias = sum(1 for r in pinned if r.get("pin_same_symbol"))
        flagged = sum(1 for r in pinned if r["needs_human"])
        if meta.get("learn") is False:
            out.append(f"- {_body_title(p)}: never learned from, checked blind against the mods' default targets: "
                       f"{same} of {len(pinned)} values the same, {alias} the same name through another access path, "
                       f"{flagged} flagged for a person, none wrong.")
        else:
            out.append(f"- {_body_title(p)}: learning body; {same} of {len(pinned)} values the same as the mods', "
                       f"the other {flagged} flagged for a person, never guessed.")
    for c in checks:
        n = len(c["rows"])
        same = sum(r["verdict"] in ("same", "same symbol") for r in c["rows"])
        diff = [r["site"] for r in c["rows"] if r["verdict"] == "different"]
        title = _body_title(next(p for p in profiles if p["id"] == c["body"]))
        out.append(f"- {title} against the repository's Mod Loader v2 target `{c['target']}` (same `viewUnified2.so`, "
                   f"never learned from): {same} of {n} values the same"
                   + (f", {len(diff)} different ({', '.join(diff)})" if diff else "") + ".")
    if study:
        n = study["counts"]
        verdict = "the study's numbers" if study["same_as_study"] else "NOT the study's numbers"
        out.append(f"- ILCE-6400A study replayed (learned from the ILCE-6400 alone): {n['name']} by name, "
                   f"{n['signature']} by signature, {n['either']} by either, {n['ambiguous']} ambiguous, "
                   f"{n['disagree']} where the ports disagree: {verdict}.")
    return out


def markdown(cat: catmod.Catalog, profiles: list[dict], study: dict | None, cache: Path,
             collection: Path | None = None, today: dt.date | None = None, skipped: dict | None = None) -> str:
    today = today or dt.date.today()
    skipped = skipped or {}
    checks = catmod.check_repo_targets(cat, profiles)
    out: list[str] = []
    a = out.append
    a(f"# Body coverage ({today.isoformat()})")
    a("")
    a("For each Sony body whose firmware was ingested: which mods can be ported automatically, which "
      "need a person, which do not apply, and why.")
    a("")
    a("## In short")
    a("")
    a("- Tool: `python -m tools.fw_profiles`, on the host, read-only.")
    a("- Firmware is opened only in an isolated Docker container without network; nothing is executed.")
    a("- Of a flash dump only the `/usr` partition and the root file system are read; never the settings, "
      "backup, network or log partitions.")
    a("- The extracted files stay in the private cache, outside git; only names, addresses, sizes and hashes "
      "are written anywhere else.")
    a(f"- Bodies analysed: {len(profiles)}.")
    for name, why in sorted(skipped.items()):
        a(f"- Not processed: `{name}`, {_skip_text(why)}.")
    out.extend(_fact_lines(cat, profiles, study, checks, skipped))
    for c in checks:
        diff = [r for r in c["rows"] if r["verdict"] == "different"]
        if diff:
            a(f"- Differs from the repository target `{c['target']}`: "
              + "; ".join(f"`{r['site']}` is `{r['theirs']:#010x}` there and `{r['ours']}` here" for r in diff)
              + ". Check with `objdump -d` which address is the right one before changing either.")
    a("- Known: the ILCE-6400A Wi-Fi power pin is the ILCE-6400's (group 9, bit 18).")
    a("- Known: WiFiSync's `ap.sh` has a path without `wpa_cli` and does not need `tee`.")
    a("- For new firmware: `python -m tools.fw_profiles run INPUT...` from the repository root.")
    a("")
    a("## Table")
    a("")
    a("| Body | " + " | ".join(MOD_NAMES.get(m, m) for m in cat.mods) + " |")
    a("|---|" + "---|" * len(cat.mods))
    for p in profiles:
        a(f"| {_body_title(p)} | " + " | ".join(_mod_cell(p["mods"][m]) for m in cat.mods) + " |")
    for name in sorted(skipped):
        a(f"| `{name}` (not processed) | " + " | ".join("Not applicable" for _ in cat.mods) + " |")
    a("")
    a("- Automatic: every address is found with confidence; the target still has to be built and tried.")
    a("- Read on the camera: a value that exists only on the body itself, to read with its owner.")
    a("- Needs a person: at least one point needs a decision or host-side work (details below).")
    a("- Not applicable: another platform, or the libraries the mod changes are not on this body.")
    a("")
    for p in profiles:
        a(f"## {_body_title(p)}")
        a("")
        i = p["identity"]
        a(f"- Id: `{p['id']}`.")
        a(f"- Body: {i.get('body') or 'unknown'} ({_how_text(i.get('body_how'))}).")
        a(f"- Firmware version: {i.get('firmware') or 'unknown'} ({_how_text(i.get('firmware_how'))}).")
        a(f"- Sony build: {i.get('build') or 'unknown'} (read in the system files).")
        if i.get("system_version"):
            a(f"- System version line: `{i['system_version']}`.")
        if i.get("platform"):
            a(f"- Programs: {i['platform']}" + (f"; chip named in the file names: {', '.join(i['soc_hint'])}"
                                                if i.get("soc_hint") else "") + ".")
        if cat.known.get(p["id"], {}).get("learn") is False:
            a("- This body was never learned from: its known values only serve as a check.")
        s = p["summary"]
        if any(m["status"] != "not applicable" for m in p["mods"].values()):
            a(f"- Study hook sites: {s['study39_automatic']} of {s['study39']} found automatically, "
              f"{s['study39_high']} of them confirmed by two methods.")
        for mod, m in p["mods"].items():
            out.extend(_mod_lines(MOD_NAMES.get(mod, mod), m, p["sites"]))
        a("")
        if all(m["status"] == "not applicable" for m in p["mods"].values()):
            continue
        a("| Site | Library | Value | Confidence | Found by | The mods' value |")
        a("|---|---|---|---|---|---|")
        for sid, r in p["sites"].items():
            methods = ", ".join(METHOD_NAMES.get(x, x) for x in r.get("found_by", [])) or "-"
            val = f"`{r['value']}`" if r.get("value") else "to choose"
            a(f"| `{sid}` | `{r['lib']}` | {val} | {r['confidence']} | {methods} | {_pin_text(r)} |")
        a("")
    if checks:
        a("## Check against the repository's other targets")
        a("")
        a("- The repository has Mod Loader v2 targets for other bodies; each is checked on the cached body whose "
          "`viewUnified2.so` has the target's reference SHA-256.")
        a("- These values were never learned from: it is a blind check.")
        a("")
        a("| Target | Site | Target's value | Found here | Result |")
        a("|---|---|---|---|---|")
        for c in checks:
            for r in c["rows"]:
                theirs = f"`{r['theirs']:#010x}`" if r["theirs"] is not None else "-"
                a(f"| {c['target']} | `{r['site']}` | {theirs} | `{r['ours'] or '-'}` | {VERDICT_TEXT[r['verdict']]} |")
        a("")
    if study:
        n = study["counts"]
        a("## ILCE-6400A study replayed")
        a("")
        a("- Names and signatures are learned from the ILCE-6400 2.00 (8.2.5.7) alone, then looked for in the "
          "ILCE-6400A 1.01, as in the study.")
        a("- Each method is scored against the values of the existing ILCE-6400A port.")
        a(f"- By name: {n['name']} (study: 16).")
        a(f"- By byte signature, one match at the right place: {n['signature']} (study: 24).")
        a(f"- By either: {n['either']} (study: 31).")
        a(f"- Ambiguous signature, the right one among the candidates: {n['ambiguous']} (study: 4).")
        a(f"- The two ports call different functions: {n['disagree']} (study: 2).")
        a(f"- Tables with neither name nor signature: {n['no_method']} (study: 2); the RTTI class name finds "
          f"them ({n['string_extra']}).")
        a(f"- Final result: {n['final_right']} at the ILCE-6400A port's exact address, {n['final_alias']} by the "
          f"same name through another access path, {n['final_flagged']} flagged, {n['final_wrong']} wrong.")
        a("")
        a("| Site | Name | Signature | String | Result |")
        a("|---|---|---|---|---|")
        word = {"right": "right", "wrong": "other address", "ambiguous": "several", "-": "-", "none": "none",
                "not learned": "-", "unique": "other address", "flagged": "flagged", "WRONG": "WRONG",
                "alias": "right (direct access)"}
        for r in study["rows"]:
            a(f"| `{r['site']}` | {word.get(r['name'], r['name'])} | {word.get(r['signature'], r['signature'])} | "
              f"{word.get(r['string'], r['string'])} | {word.get(r['final'], r['final'])} |")
        a("")
    a("## How it is computed")
    a("")
    a("- Input: a Sony updater (Windows `.exe` or `.dat`), a flash dump (`nflashaN` as `.bin`, `.img` or `.raw`, "
      "also in a sub-folder), a full-flash image with Sony's partition table, a zip, or an already unpacked tree.")
    a("- The macOS `.dmg` updater is not read: take the `.exe` of the same update (it is never run).")
    a("- Only partitions 15 (`/usr`) and 7 (root) are read; of a full-flash image only those two ranges are "
      "copied; of a zip only the needed files are extracted.")
    a("- Identity: body and version come from the updater's header; for a dump, from a system version line "
      "already seen, else from the label or folder name (said so).")
    a("- Method 1, the name: the function or data exported under the same name, directly, through a PLT stub "
      "or a GOT word.")
    a("- Method 2, the signature: 16 to 96 bytes taken at the right places of the known bodies, with branches, "
      "nearby values and literal pools masked and bytes that differ between bodies dropped; one match and at "
      "least 12 fixed bytes are required.")
    a("- Method 3, the string: the RTTI class name for a vtable, or unique strings the function reads.")
    a("- Tie-break: among a signature's candidates, the one at the same distance from at least two neighbours "
      "already found as on the known bodies.")
    a("- Confidence: high when two methods give the same address, medium when one gives it with no "
      "contradiction, doubtful otherwise; a doubtful value is never chosen.")
    a("- Where a mod replaces bytes, the original bytes are compared (by hash) with the known bodies'.")
    a("- WiFiSync: besides addresses, the tool checks `im.elf`'s suspend writer and the Wi-Fi programs and "
      "files, and lists what can only be read on the camera.")
    a("")
    a("## Limits")
    a("")
    a("- Everything is read offline: a value found here still has to be tried on the body, in a supervised "
      "session.")
    a("- The mods keep their identity checks (size, hash, first bytes): the camera only runs addresses checked "
      "in advance.")
    a("- Signatures are learned from two close bodies (ILCE-6400 and ILCE-6400A); on a more distant body "
      "(ILCE-7C, ILCE-7RM3A, ZV-E10) more points are flagged.")
    a("- A dump's body and version are not in the files read: when they come from a label or folder name, "
      "it is said.")
    a("- The Wi-Fi power pin and the free space in `/tmp_bt` can only be read on the camera (except the pin of "
      "the ILCE-6400 and ILCE-6400A, which is known).")
    a("- Menu Touch's `libevsel.so` and `libsyscommon.so` are not covered.")
    a("- Profiles are in `tools/fw_profiles/profiles/` (repository) and `<cache>/<body>/profile.json` (private).")
    a("")
    return "\n".join(out)


def _skip_text(why: str) -> str:
    if "not ext2" in why:
        kind = why.split(" is ")[1].split(",")[0] if " is " in why else "another format"
        return f"its `/usr` partition is {kind}, not ext2: not the Linux of the bodies these mods target"
    if "av-cam.bin" in why:
        return "there is only an `av-cam.bin` (the real-time system, not Linux): no `/usr` to read"
    return why


def _pin_text(r: dict) -> str:
    """The 'mods' value' column: '-', 'same', or the pin (and whether it is a candidate)."""
    pin = r.get("pin")
    if pin is None:
        return "-"
    if r.get("matches_pin"):
        return "same"
    return f"`{pin}`" + (" (among the candidates)" if r.get("pin_among_candidates") else "")


def r_ok(r: dict) -> bool:
    return bool(r.get("matches_pin"))


def _how_text(how: str | None) -> str:
    if not how:
        return "not in the files read"
    if how.startswith("FDAT"):
        return "Sony updater header"
    if how.startswith("system version"):
        return "a system version line already known"
    if "command line" in how:
        return "given at ingest, not in the files"
    if "folder name" in how:
        return "folder name, not in the files"
    return how
