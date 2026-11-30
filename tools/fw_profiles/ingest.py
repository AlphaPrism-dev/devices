"""Host side of the ingest step: run inbox.py in an isolated container, then name the body.

The raw input (updater, dump, zip) is only ever opened inside
``docker run --rm --network none`` with the input mounted read-only. The files the mods need
land in a private cache outside git, ``photo/ref/fw-cache/<body>-fw<fw>-<build>/``:

    usr/bin/im.elf, usr/lib/*.so, usr/<Wi-Fi files>   the extracted files (private, never committed)
    root/version.txt                                   the system build line
    manifest.json                                      what the container did
    identity.json                                      body, firmware, build and how each was found
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

from tools import wifisync_hook_profile as hp
from tools.fw_profiles import catalog as catmod
from tools.fw_profiles.binlib import Lib, version_key

HERE = Path(__file__).resolve().parent
BASE_IMAGE = "wifisync-build:24.04"
IMAGE = "fw-profiles:24.04"
FWTOOL_COMMIT = "cdba742b73eed5981480c326aeb30033aabf0223"
DOCKERFILE = f"""FROM {BASE_IMAGE}
RUN python3 -m pip install --no-cache-dir --break-system-packages pycryptodomex==3.20.0 PyYAML==6.0.1
COPY fwtool /opt/fwtool
"""


class IngestError(Exception):
    pass


def default_cache() -> Path:
    """FW_PROFILES_CACHE, else ``ref/fw-cache`` next to the first parent folder holding ``ref``."""
    env = os.environ.get("FW_PROFILES_CACHE")
    if env:
        return Path(env)
    for p in Path(__file__).resolve().parents:
        if (p / "ref").is_dir() and (p / "bionz-x-research").exists():
            return p / "ref" / "fw-cache"
    return catmod.ROOT / ".cache" / "fw-cache"


def wifi_files() -> list[str]:
    """The /usr files WiFiSync's AP script names (same list as hp.wifi_files)."""
    text = hp.AP_SCRIPT.read_text(encoding="utf-8")
    rel = sorted({m for m in re.findall(r"/usr/([A-Za-z0-9_./-]+)", text) if not m.endswith("/")})
    return rel + [hp.NVRAM_DEFAULT]


def _docker(*args: str, timeout: int = 7200, **kw) -> subprocess.CompletedProcess:
    if not shutil.which("docker"):
        raise IngestError("docker is not installed or not on PATH")
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, check=False, **kw)


def have_image(name: str) -> bool:
    return _docker("image", "inspect", name, timeout=60).returncode == 0


def setup(fwtool_dir: Path) -> str:
    """Build fw-profiles:24.04: the WiFiSync build image plus fwtool.py (pinned commit) and the
    two Python packages it needs. The only step that uses the network; it reads no firmware."""
    head = subprocess.run(["git", "-C", str(fwtool_dir), "rev-parse", "HEAD"], capture_output=True,
                          text=True, check=False).stdout.strip()
    if head != FWTOOL_COMMIT:
        raise IngestError(f"{fwtool_dir}: fwtool.py must be at commit {FWTOOL_COMMIT[:7]} (found {head or 'no git'}): "
                          f"git clone https://github.com/ma1co/fwtool.py && git -C fwtool.py checkout {FWTOOL_COMMIT[:7]}")
    if not have_image(BASE_IMAGE):
        raise IngestError(f"{BASE_IMAGE} is missing: build it first (mods/wifisync, docs/WIFISYNC_MOD.md)")
    with tempfile.TemporaryDirectory() as tmp:
        ctx = Path(tmp)
        shutil.copytree(fwtool_dir, ctx / "fwtool", ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
        (ctx / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
        p = _docker("build", "-t", IMAGE, str(ctx), timeout=1800)
    if p.returncode != 0:
        raise IngestError("docker build failed:\n" + p.stderr[-2000:])
    return IMAGE


def run_container(src: Path, out: Path, work: Path, cat: catmod.Catalog, image: str) -> dict:
    files = cat.files
    want_usr = files["usr"] + wifi_files()
    args = ["run", "--rm", "--network", "none",
            "--mount", f"type=bind,src={src},dst=/in/{src.name},readonly",
            "--mount", f"type=bind,src={out},dst=/out",
            "--mount", f"type=bind,src={work},dst=/work",
            "--mount", f"type=bind,src={HERE},dst=/tool,readonly",
            image, "python3", "-I", "/tool/inbox.py", "--input", f"/in/{src.name}",
            "--out", "/out", "--work", "/work",
            "--want-usr", ",".join(want_usr), "--want-root", ",".join(files["root"]),
            "--presence-usr", ",".join(files["usr_presence"]),
            "--presence-root", ",".join(files["root_presence"])]
    p = _docker(*args)
    man = out / "manifest.json"
    if not man.is_file():
        raise IngestError(f"the container wrote no manifest (exit {p.returncode}):\n{p.stderr[-1500:]}")
    return json.loads(man.read_text(encoding="utf-8"))


# ------------------------------------------------------------------ identity

def _slug(body: str) -> str:
    return re.sub(r"[^a-z0-9]", "", body.lower())


def known_versions(cache: Path, cat: catmod.Catalog) -> dict[str, dict]:
    out = {}
    for kid, k in cat.known.items():
        if k.get("system_version"):
            out[k["system_version"]] = {"body": k["body"], "firmware": k["firmware"], "source": f"catalog ({kid})"}
    p = cache / "_known_versions.json"
    if p.is_file():
        for sv, v in json.loads(p.read_text(encoding="utf-8")).items():
            out.setdefault(sv, v)
    return out


BODY_NAME = re.compile(r"^(ILCE|ILCA|ZV|DSC|NEX|SLT|PXW|FDR|HDR|ILME)-[A-Z0-9]+$")
FW_IN_NAME = re.compile(r"(?<![\d.])(\d\.\d\d)(?![\d.])")
CE_LINUX = re.compile(rb"Sony CE Linux (\d+\.\d+\.\d+\.\d+)")
MACHINES = {40: "ARM", 183: "AArch64", 3: "x86", 62: "x86-64"}
SOC_NAME = re.compile(r"cxd\d{5}", re.I)


def soc_hints(src: Path, depth: int = 4) -> list[str]:
    """Sony chip names (CXD90045...) that appear in the input's file names (names only)."""
    found = set(m.group(0).upper() for m in SOC_NAME.finditer(src.name))
    if src.is_dir():
        for top, dirs, files in os.walk(src):
            if len(Path(top).relative_to(src).parts) >= depth:
                dirs[:] = []
            found.update(m.group(0).upper() for n in dirs + files for m in SOC_NAME.finditer(n))
    return sorted(found)


def elf_platform(path: Path) -> str | None:
    """'ARM 32-bit', 'AArch64 64-bit', ... from the ELF header of an extracted file."""
    head = path.read_bytes()[:20] if path.is_file() else b""
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return None
    machine = int.from_bytes(head[18:20], "little" if head[5] == 1 else "big")
    return f"{MACHINES.get(machine, f'machine {machine}')} {32 if head[4] == 1 else 64}-bit"


def folder_hints(manifest: dict) -> tuple[str | None, str | None]:
    """Body and firmware version from the names of the input folder and the sub-folder the
    dump was found in (for example 'ILCE-7C' and 'Sony A7C 2.00 dump')."""
    parts = [manifest.get("input") or "", *Path(manifest.get("found_in") or "").parts]
    body = next((x for x in parts if BODY_NAME.match(x)), None)
    fw = next((m.group(1) for x in parts for m in [FW_IN_NAME.search(x)] if m), None)
    return body, fw


def identify(staging: Path, manifest: dict, cache: Path, cat: catmod.Catalog,
             hint: str | None = None) -> dict:
    """Body, firmware and build of the extracted files, each with where it came from."""
    builds = set()
    for rel in ("bin/im.elf", "lib/libObj.so", "lib/libmpr.so", "lib/viewUnified2.so"):
        p = staging / "usr" / rel
        if p.is_file():
            try:
                builds.update(Lib(p).build_ids())
            except (ValueError, OSError):            # not an ARM ELF32: read the version text
                builds.update(m.decode() for m in CE_LINUX.findall(p.read_bytes()))
    build = max(builds, key=version_key, default=None)
    sv_file = staging / "root" / "version.txt"
    sv_words = sv_file.read_text(encoding="ascii", errors="replace").split() if sv_file.is_file() else []
    sysver = sv_words[0] if sv_words else None
    ident = {"build": build, "build_how": "newest 'Sony CE Linux' version in the .comment of im.elf and the libraries",
             "system_version": sysver, "body": None, "firmware": None, "body_how": None, "firmware_how": None,
             "platform": elf_platform(staging / "usr" / "bin" / "im.elf") or
             elf_platform(staging / "usr" / "lib" / "libObj.so"), "doubts": []}
    fdat = manifest.get("fdat") or {}
    devices = manifest.get("devices") or []
    if fdat.get("version"):
        ident["firmware"], ident["firmware_how"] = fdat["version"], "FDAT header of the Sony updater"
    if devices:
        ident["body"] = devices[0]
        ident["body_how"] = f"FDAT model {fdat.get('model')} in fwtool's devices.yml"
        if len(devices) > 1:
            ident["doubts"].append(f"model code {fdat.get('model')} is shared by {', '.join(devices)}")
    kv = known_versions(cache, cat).get(sysver or "")
    if kv:
        if ident["body"] is None:
            ident["body"], ident["body_how"] = kv["body"], f"system version {sysver} known from {kv['source']}"
        elif ident["body"] != kv["body"]:
            ident["doubts"].append(f"system version {sysver} was seen on {kv['body']}")
        if ident["firmware"] is None:
            ident["firmware"], ident["firmware_how"] = kv["firmware"], f"system version {sysver} known from {kv['source']}"
    hints = []
    if hint:
        body, _, fw = hint.partition(":")
        hints.append((body, fw, "given on the command line (not found in the files)"))
    hints.append((*folder_hints(manifest), "from the folder name (not found in the files)"))
    for body, fw, how in hints:
        if ident["body"] is None and body:
            ident["body"], ident["body_how"] = body, how
        if ident["firmware"] is None and fw:
            ident["firmware"], ident["firmware_how"] = fw, how
    if ident["platform"] and ident["platform"] != "ARM 32-bit":
        ident["doubts"].append(f"its programs are {ident['platform']}, not ARM 32-bit like the bodies these "
                               "mods target: another platform")
    if ident["body"] is None:
        ident["doubts"].append("body not named by the files: a dump carries its model only in Backup.bin, "
                               "which is never read; pass --label BODY:FIRMWARE")
    if ident["build"] is None:
        ident["doubts"].append("no Sony CE Linux build found in .comment")
    if ident["body"]:
        body_part = _slug(ident["body"])
    else:
        body_part = "unknown" + (sysver.split("_")[0] if sysver else "")
    fw_part = "fw" + (ident["firmware"].replace(".", "") if ident["firmware"] else "unknown")
    build_part = ident["build"].replace(".", "") if ident["build"] else "nobuild"
    ident["id"] = f"{body_part}-{fw_part}-{build_part}"
    return ident


def remember_version(cache: Path, ident: dict, manifest: dict) -> None:
    """An updater names its body: keep system version -> body for later dumps of that build."""
    if manifest.get("format") != "updater" or not (ident.get("system_version") and ident.get("body")):
        return
    p = cache / "_known_versions.json"
    data = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
    data.setdefault(ident["system_version"], {"body": ident["body"], "firmware": ident["firmware"],
                                              "source": f"updater {manifest.get('input')}"})
    p.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def _file_hashes(manifest: dict) -> dict[str, str | None]:
    return {k: (v or {}).get("sha256") for k, v in (manifest.get("usr_files") or {}).items()}


def ingest(src: Path, cache: Path | None = None, image: str | None = None, hint: str | None = None,
           cat: catmod.Catalog | None = None) -> dict:
    """Extract one input into the cache; returns its identity (with 'dir')."""
    cat = cat or catmod.load()
    cache = Path(cache or default_cache())
    src = Path(src).resolve()
    if not src.exists():
        raise IngestError(f"{src}: not found")
    if image is None:
        image = IMAGE if have_image(IMAGE) else BASE_IMAGE
    staging_root = cache / f"_staging-{uuid.uuid4().hex[:12]}"
    out, work = staging_root / "out", staging_root / "work"
    out.mkdir(parents=True)
    work.mkdir()
    try:
        manifest = run_container(src, out, work, cat, image)
        if manifest.get("error"):
            hint_setup = " (run: python -m tools.fw_profiles setup)" if "setup" in manifest["error"] else ""
            raise IngestError(f"{src.name}: {manifest['error']}{hint_setup}")
        usr_files = manifest.get("usr_files") or {}
        if not (usr_files.get("bin/im.elf") or usr_files.get("lib/libObj.so")):
            raise IngestError(f"{src.name}: neither im.elf nor libObj.so could be extracted")
        ident = identify(out, manifest, cache, cat, hint)
        ident["source"] = str(src)
        ident["soc_hint"] = soc_hints(src)
        dest = cache / ident["id"]
        if dest.exists():
            old_manifest = dest / "manifest.json"
            old = json.loads(old_manifest.read_text(encoding="utf-8")) if old_manifest.is_file() else {}
            if _file_hashes(old) != _file_hashes(manifest):
                ident["id"] += "-" + uuid.uuid4().hex[:4]
                ident["doubts"].append("another input with the same name but different files is already cached")
                dest = cache / ident["id"]
            else:
                shutil.rmtree(dest)
        shutil.move(str(out), str(dest))
        (dest / "identity.json").write_text(json.dumps(ident, indent=1) + "\n", encoding="utf-8")
        remember_version(cache, ident, manifest)
        ident["dir"] = str(dest)
        return ident
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)
