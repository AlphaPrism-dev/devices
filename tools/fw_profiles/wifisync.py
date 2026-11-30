"""WiFiSync's pieces that are not plain addresses, checked on one body.

Reuses tools/wifisync_hook_profile.py as it is: the suspend-hook analysis of im.elf, the
existing hook (or camera) profiles, the identity bytes the mod checks, the 12 bytes the
capture hook replaces and the Wi-Fi file list of wifisync_ap.sh. Each item has a status:

    ok       the value is known (from the files, or from an existing target)
    manual   host-side work before a target can be built (code or a decision)
    camera   one reading on the body itself is needed (never copied from another body)
    info     nothing to do
"""
from __future__ import annotations

import re
import struct

from tools import wifisync_hook_profile as hp
from tools.fw_profiles import catalog as catmod
from tools.fw_profiles import learn as L

FSYS_SITES = {"open": "WiFiSync.FSYS_OPEN", "read": "WiFiSync.FSYS_READ", "close": "WiFiSync.FSYS_CLOSE",
              "stat": "WiFiSync.FSYS_STAT", "find_first": "WiFiSync.FSYS_FINDFIRST",
              "find_next": "WiFiSync.FSYS_FINDNEXT"}
WL_REG_ON_IDS = "0x00F905ED/0x00F905EE"
# Bodies whose Wi-Fi power pin is known (read on a real camera): the 6400A one was read on a
# 6400A and is the same as the 6400's.
WL_PIN_KNOWN = {"ILCE-6400": "group 9, bit 18 (the existing ILCE-6400 target)",
                "ILCE-6400A": "group 9, bit 18, read on a real ILCE-6400A: the same as the ILCE-6400"}
AP_FIX_BRANCH = "fix/wifisync-ap-no-wpa-cli-no-tee"


def _item(name, status, why, **values):
    return {"name": name, "status": status, "why": why, **values}


def hook_bytes() -> bytes:
    """The 12 bytes at ConPutWriteStill that WiFiSync's capture hook replaces. With camera
    profiles (feat/wifisync-camera-profiles) the package has no --hook record any more and
    tools/wifisync_hook_profile.py holds them as CON_PUT_REPLAY; before, build_wsl.sh's
    --hook record did. Empty when neither is there."""
    replay = getattr(hp, "CON_PUT_REPLAY", b"")
    if replay:
        return replay
    m = re.search(r'--hook "\$HOOK_TARGET:([0-9a-f]+):', hp.BUILD_SCRIPT.read_text(encoding="utf-8"))
    return bytes.fromhex(m.group(1)) if m else b""


def _site_va(sites: dict, sid: str) -> int | None:
    v = sites.get(sid, {}).get("value")
    return None if v is None else int(v, 16) & ~1


def check(body: L.Body, cat: catmod.Catalog, sites: dict) -> dict:
    items = []
    src = hp.MOD_SRC.read_text(encoding="utf-8")
    proto = hp.pinned_prologues(src)
    replaced = hook_bytes()

    # 1. identity of the two libraries the mod checks at ON
    for lib_name, macro in (("libmpr.so", "LIBMPR"), ("libInfraFsys.so", "LIBFSYS")):
        lib = body.lib(lib_name)
        if lib is None:
            items.append(_item(f"{lib_name} identity", "manual", f"{lib_name} is not in this firmware"))
            continue
        items.append(_item(f"{lib_name} identity", "ok", "length and FNV-1a of the first 4096 bytes",
                           define_len=f"{macro}_LEN", size=lib.size,
                           define_fnv=f"{macro}_FNV4096", fnv4096=hp.hx(hp.fnv1a32(lib.data[:4096]))))

    # 2. ConPutWriteStill: the 12 hooked bytes and the literal word the replayed ldr reads
    mpr = body.lib("libmpr.so")
    va = _site_va(sites, "WiFiSync.CON_PUT")
    if not replaced:
        items.append(_item("ConPutWriteStill hooked bytes", "manual",
                           "the 12 bytes the capture hook replaces are not known to this repository"))
    elif mpr is not None and va is not None:
        head = mpr.read(va, len(replaced)) or b""
        word = mpr.u32(va + 0x10C)
        lit = None if word is None else hp.hx(word)
        ok = head == replaced
        items.append(_item("ConPutWriteStill hooked bytes", "ok" if ok else "manual",
                           "the 12 bytes the capture hook replaces are the expected ones" if ok else
                           "the 12 bytes at ConPutWriteStill differ from the ones the capture hook "
                           "replays: the trampoline must be rebuilt", fnv1a32=L.fnv(head)))
        items.append(_item("ConPutWriteStill literal word (+0x10C)", "ok" if lit else "manual",
                           "the word the replayed 'ldr r1, [pc, #...]' reads", value=lit))
    else:
        items.append(_item("ConPutWriteStill", "manual", "ConPutWriteStill was not found with confidence"))

    # 3. Fsys entries: the identity bytes fsys_resolve() checks
    fsys = body.lib("libInfraFsys.so")
    bad = []
    for key, sid in FSYS_SITES.items():
        a = _site_va(sites, sid)
        want = proto.get(key, b"")
        if fsys is None or a is None or (fsys.read(a, len(want)) or b"") != want:
            bad.append(key)
    items.append(_item("Fsys identity bytes", "ok" if not bad else "manual",
                       "the six Fsys entries start with the bytes wifisync_mod.c checks" if not bad else
                       f"not as wifisync_mod.c expects at: {', '.join(bad)}"))

    # 4. the suspend hook in im.elf (tools/wifisync_hook_profile.py)
    im = body.path("im.elf")
    if im is None:
        items.append(_item("suspend hook (im.elf)", "manual", "im.elf is not in this firmware"))
    else:
        try:
            img = hp.Image.from_file(im)
            existing = [r["id"] for r in hp.check_existing(img) if r["match"]]
            prof = hp.analyze(img, body.id[:48], body.id, []).profile
            ranges = {r["name"]: {"addr": r["addr"], "len": r["len"], "fnv1a32": r["fnv1a32"]} for r in prof["ranges"]}
            items.append(_item("suspend hook (im.elf)", "ok",
                               "one function writes /sys/power/state through open/close PLT stubs" +
                               (f"; existing hook profile {existing[0]} fits" if existing else
                                "; a new hook profile is needed (wifisync_hook_profile.py analyze)"),
                               existing_profile=existing[0] if existing else None, ranges=ranges,
                               got=prof["got"], log_id=prof["log_id"]))
        except (hp.AnalysisError, ValueError, struct.error, IndexError) as exc:
            reason = str(exc).replace(str(im), "im.elf")       # no local path in a profile
            items.append(_item("suspend hook (im.elf)", "manual",
                               f"no hook profile possible ({reason}); WiFiSync can still run without its "
                               "suspend hook (docs/WIFISYNC_PORTING.md)"))

    # 5. the programs and files the AP script uses
    pres: dict[str, bool] = {}
    for prefix, key in (("/usr/", "usr_presence"), ("/", "root_presence")):
        for k, v in (body.manifest.get(key) or {}).items():
            pres[prefix + k] = pres.get(prefix + k, False) or bool(v)
    def where(tool):
        return [p for p, v in pres.items() if v and p.endswith("/" + tool)]
    for tool in ("wpa_supplicant", "wl", "dhcpd"):
        found = where(tool)
        items.append(_item(f"program {tool}", "ok" if found else "manual",
                           f"found at {found[0]}" if found else f"{tool} is missing: the AP cannot start as written"))
    found = where("wpa_cli")
    items.append(_item("program wpa_cli", "ok" if found else "info",
                       f"found at {found[0]}" if found else
                       f"wpa_cli is missing; the AP script of branch {AP_FIX_BRANCH} checks the access point "
                       "without it"))
    usr = body.dir / "usr"
    files = hp.wifi_files(usr)
    missing = [k for k, v in files.items() if v is None]
    items.append(_item("Wi-Fi files", "ok" if not missing else "manual",
                       f"{len(files) - len(missing)} of {len(files)} files of wifisync_ap.sh present" +
                       (f"; missing {', '.join(missing)}" if missing else "")))
    if not where("tee") and pres:
        items.append(_item("program tee", "info", f"tee is absent, as on the known bodies; the AP script of "
                           f"branch {AP_FIX_BRANCH} tunes the network buffers without it"))

    # 6. what only the body itself can tell
    known = cat.known.get(body.id)
    pin = WL_PIN_KNOWN.get(body.identity.get("body") or "")
    items.append(_item("Wi-Fi power pin (WL_REG_ON)", "ok" if pin else "camera",
                       pin or f"read on this body (Backup IDs {WL_REG_ON_IDS}, unit configuration); never "
                       "copied from another body"))
    items.append(_item("reference bases (libmpr, libInfraFsys)", "ok" if known else "camera",
                       f"from {known['layout']}" if known else
                       "one read-only /proc/<im.elf>/maps capture of this body"))
    return {"items": items}
