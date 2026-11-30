"""Camera profiles for any Sony body: python -m tools.fw_profiles COMMAND

    setup   --fwtool DIR            build the isolated image (fwtool.py + its two packages)
    ingest  INPUT... [--label [NAME=]B:FW]  extract the files the mods need into the private cache
    learn                           learn names, signatures and anchors from the known bodies
    resolve [ID...]                 write each cached body's profile (all bodies by default)
    report  [--out FILE]            write the coverage report (Markdown)
    run     INPUT...                ingest, learn, resolve and report in one go
    pins                            check the catalogue's pins against the mods' sources
    study                           replay the 6400A study: learn from ILCE-6400 2.00 only

Inputs are untrusted: raw images are only opened in ``docker run --network none`` with the
input mounted read-only; nothing from them is executed. The private cache (--cache, else
FW_PROFILES_CACHE, else .cache/fw-cache in the repository, which git ignores) never goes into
git. Profiles hold names, offsets, lengths and hashes only.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tools.fw_profiles import catalog as catmod
from tools.fw_profiles import ingest as ig
from tools.fw_profiles import learn as L
from tools.fw_profiles import report as rep
from tools.fw_profiles import resolve as R
from tools.fw_profiles import wifisync as ws

PROFILE_DIR = Path(__file__).with_name("profiles")


def default_report(cache: Path) -> Path:
    """coverage.md in the private cache, unless --out (report) or --report (run) says otherwise."""
    return cache / "coverage.md"


def cached_bodies(cache: Path, ids: list[str] | None = None) -> list[L.Body]:
    if not cache.is_dir():
        return []
    return [L.Body(d) for d in sorted(cache.iterdir())
            if not d.name.startswith("_") and (d / "usr").is_dir() and (not ids or d.name in ids)]


def is_single_input(d: Path) -> bool:
    """A folder that is one firmware: named after a body (ILCE-7C, ZV-E10...), an unpacked
    updater, a dump set, or extracted files."""
    return bool(ig.BODY_NAME.match(d.name)) or (d / "firmware.tar_unpacked").is_dir() or \
        any(d.glob("nflasha*")) or (d / "lib" / "libObj.so").is_file() or \
        (d / "im.elf").is_file() or (d / "libObj.so").is_file()


def expand(path: Path, depth: int = 2) -> list[Path]:
    """One input, or each entry of a collection folder (and of its sub-folders that are
    collections too)."""
    if not path.is_dir() or is_single_input(path) or depth == 0:
        return [path]
    return [x for c in sorted(path.iterdir()) if not c.name.startswith((".", "_")) for x in expand(c, depth - 1)]


def label_for(path: Path, labels: list[str]) -> str | None:
    """The --label that applies to one input: 'NAME=BODY:FW' for the input named NAME, or a
    bare 'BODY:FW' for every input."""
    for lab in labels:
        name, sep, value = lab.partition("=")
        if not sep:
            return lab
        if name == path.name:
            return value
    return None


def do_learn(cat, cache: Path, only: list[str] | None = None, write: bool = True) -> dict:
    bodies = L.known_bodies(cat, cache, only)
    if not bodies:
        raise SystemExit(f"no known body in {cache}: ingest the ILCE-6400 2.00 updater tree and the "
                         "ILCE-6400A 1.01 dump first")
    learned = L.learn(cat, bodies)
    if write:
        (cache / "_learned.json").write_text(json.dumps(learned) + "\n", encoding="utf-8")
    return learned


def load_learned(cat, cache: Path) -> dict:
    p = cache / "_learned.json"
    if not p.is_file():
        return do_learn(cat, cache)
    return json.loads(p.read_text(encoding="utf-8"))


def do_resolve(cat, cache: Path, learned: dict, ids=None, publish: bool = True) -> list[dict]:
    profiles = []
    for body in cached_bodies(cache, ids):
        prof = R.resolve_body(body, cat, learned, ws.check)
        text = json.dumps(prof, indent=1) + "\n"
        (body.dir / "profile.json").write_text(text, encoding="utf-8")
        if publish:
            PROFILE_DIR.mkdir(exist_ok=True)
            (PROFILE_DIR / f"{body.id}.json").write_text(text, encoding="utf-8")
        s = prof["summary"]
        print(f"{body.id}: {s['study39_automatic']}/{s['study39']} study sites automatic "
              f"({s['study39_high']} high), {s['study39_doubtful']} need a person; "
              f"all sites {s['all_automatic']}/{s['all_sites']}")
        profiles.append(prof)
    return profiles


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m tools.fw_profiles", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--cache", type=Path, default=None, help="private cache (default: FW_PROFILES_CACHE, else .cache/fw-cache in the repository)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("setup")
    p.add_argument("--fwtool", type=Path, required=True, help="a clone of ma1co/fwtool.py at commit cdba742")
    for name in ("ingest", "run"):
        p = sub.add_parser(name)
        p.add_argument("inputs", nargs="+", type=Path,
                       help="updater (.exe/.dat), dump folder, zip, or a folder of them (each entry is one input)")
        p.add_argument("--label", action="append", default=[],
                       help="[NAME=]BODY:FIRMWARE for a dump whose files do not name the body (repeatable; "
                            "otherwise a folder named after the body, e.g. ILCE-7C, gives it)")
        p.add_argument("--image", help="docker image (default fw-profiles:24.04, else wifisync-build:24.04)")
        if name == "run":
            p.add_argument("--report", type=Path)
            p.add_argument("--no-publish", action="store_true", help="do not copy profiles into the repository")
    sub.add_parser("learn")
    p = sub.add_parser("resolve")
    p.add_argument("ids", nargs="*")
    p.add_argument("--no-publish", action="store_true")
    p = sub.add_parser("report")
    p.add_argument("--out", type=Path)
    sub.add_parser("pins")
    sub.add_parser("study")
    a = ap.parse_args(argv)
    cat = catmod.load()
    cache = a.cache or ig.default_cache()

    if a.cmd == "setup":
        try:
            print(f"built {ig.setup(a.fwtool)}")
        except ig.IngestError as exc:
            print(f"setup failed: {exc}")
            return 2
        return 0
    if a.cmd == "pins":
        res = catmod.check_pins(cat)
        bad = [r for r in res if r["ok"] is False]
        for r in res:
            mark = {True: "ok   ", None: "STUDY", False: "FAIL "}[r["ok"]]
            print(f"{mark} {r['site']:26} {r['body']:22} {r['source']}")
        print(f"{sum(1 for r in res if r['ok'])} pins match their source, {len(bad)} differ, "
              f"{sum(1 for r in res if r['ok'] is None)} come from the 6400A study")
        return 1 if bad else 0
    if a.cmd == "study":
        res = rep.study_replay(cat, cache)
        print(rep.study_text(res))
        return 0

    cache.mkdir(parents=True, exist_ok=True)
    if a.cmd in ("ingest", "run"):
        inputs = [p for i in a.inputs for p in expand(i)]
        if not inputs:
            print(f"nothing to ingest: {', '.join(str(i) for i in a.inputs)} is empty")
        failed = 0
        skipped_file = cache / "_skipped.json"
        skipped = json.loads(skipped_file.read_text(encoding="utf-8")) if skipped_file.is_file() else {}
        for i in inputs:
            try:
                ident = ig.ingest(i, cache, a.image, label_for(i, a.label), cat)
                skipped.pop(i.name, None)
                doubts = f" (doubts: {'; '.join(ident['doubts'])})" if ident["doubts"] else ""
                print(f"{i.name}: {ident['id']} <- {ident['body']} {ident['firmware']} build {ident['build']}{doubts}")
            except ig.IngestError as exc:
                failed += 1
                skipped[i.name] = str(exc).removeprefix(f"{i.name}: ")
                print(f"{i.name}: NOT INGESTED: {exc}")
        skipped_file.write_text(json.dumps(skipped, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        if a.cmd == "ingest":
            return 1 if failed else 0
    learned = None
    if a.cmd in ("learn", "run"):
        learned = do_learn(cat, cache)
        print(f"learned from {', '.join(learned['bodies'])}")
        if a.cmd == "learn":
            return 0
    if a.cmd in ("resolve", "run"):
        learned = learned or load_learned(cat, cache)
        do_resolve(cat, cache, learned, getattr(a, "ids", None), not a.no_publish)
        if a.cmd == "resolve":
            return 0
    if a.cmd in ("report", "run"):
        out = a.report if a.cmd == "run" else a.out
        out = out or default_report(cache)
        profiles = [json.loads((b.dir / "profile.json").read_text(encoding="utf-8"))
                    for b in cached_bodies(cache) if (b.dir / "profile.json").is_file()]
        study = rep.study_replay(cat, cache) if set(cat.known) <= {p["id"] for p in profiles} else None
        skipped_file = cache / "_skipped.json"
        skipped = json.loads(skipped_file.read_text(encoding="utf-8")) if skipped_file.is_file() else {}
        out.write_text(rep.markdown(cat, profiles, study, cache, skipped=skipped), encoding="utf-8")
        print(f"report written: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
