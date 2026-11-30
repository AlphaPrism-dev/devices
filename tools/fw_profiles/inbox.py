"""Container side of the ingest step: recognise one firmware input, copy out only the files
the mods need, and describe what was done in /out/manifest.json.

Runs inside ``docker run --rm --network none`` with the input mounted read-only. Standard
library only (Python 3.12), plus ``debugfs -c`` (read-only ext2) and, for Sony updaters,
fwtool.py (ma1co, pinned commit) baked into the image by ``python -m tools.fw_profiles setup``.
Nothing in the input is executed. Of a flash dump, only the /usr partition (nflasha15) and the
root file system (nflasha7) are ever read: the settings, backup, network and log partitions
hold the owner's private data and are never opened. From a zip only the needed members are
extracted.

Formats: an unpacked updater tree (firmware.tar_unpacked/...), a flash dump set
(nflashaN.bin, .img or .raw, possibly in a sub-folder), a full-flash image with Sony's SDM
partition table, a single /usr ext2 image, a zip of any of these, a Windows updater .exe, a
.dat (UFU) or .fdat container, a firmware.tar, or a folder of already extracted files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

UFU_MAGIC = b"\x89UFU\r\n\x1a\n"
SDM_MAGIC = b"82461.00"                    # Sony SDM partition table (magic, version) at offset 0
EXT2_MAGIC_OFF = 0x438
USR_PARTITION, ROOT_PARTITION = "nflasha15", "nflasha7"      # the only partitions ever read
USR_NUMBER, ROOT_NUMBER = 15, 7
DUMP_NAME = re.compile(r"nflasha([0-9]+)\.(bin|img|raw)", re.I)
FS_MAGICS = ((0, b"hsqs", "squashfs"), (0, b"\x45\x3d\xcd\x28", "cramfs"), (0, b"UBI#", "UBI"),
             (0x400, b"\x10\x20\xf5\xf2", "F2FS"), (0, b"\x7fELF", "an ELF file"))
TREE = Path("firmware.tar_unpacked/0700_part_image/dev")
FWTOOL = Path(os.environ.get("FWTOOL_DIR", "/opt/fwtool"))


VERBOSE = False


class Unsupported(Exception):
    pass


def log(steps: list, text: str) -> None:
    steps.append(text)
    if VERBOSE:
        print(text, flush=True)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def head(path: Path, n: int = 0x440) -> bytes:
    with open(path, "rb") as f:
        return f.read(n)


def is_ext2(path: Path) -> bool:
    b = head(path)
    return len(b) >= EXT2_MAGIC_OFF + 2 and b[EXT2_MAGIC_OFF:EXT2_MAGIC_OFF + 2] == b"\x53\xef"


def is_dmg(path: Path) -> bool:
    size = path.stat().st_size
    if size < 512:
        return False
    with open(path, "rb") as f:
        f.seek(size - 512)
        return f.read(4) == b"koly"


# ------------------------------------------------------------ ext2 (debugfs)

def debugfs(image: Path, request: str) -> subprocess.CompletedProcess:
    # -c opens the image read-only (catastrophic mode); there is no -w anywhere.
    return subprocess.run(["debugfs", "-c", "-R", request, str(image)], capture_output=True, text=True,
                          timeout=600, check=False)


def ext2_has(image: Path, inner: str, links: bool = False) -> bool:
    p = debugfs(image, f'stat "{inner}"')
    return "Inode:" in p.stdout and ("Type: regular" in p.stdout or links and "Type: symlink" in p.stdout)


def ext2_dump(image: Path, inner: str, dest: Path) -> bool:
    dest.parent.mkdir(parents=True, exist_ok=True)
    debugfs(image, f'dump "{inner}" "{dest}"')
    return dest.is_file() and dest.stat().st_size > 0


# ------------------------------------------------------------ sources

class Source:
    """Where /usr and / come from: two directories, or two ext2 images."""

    def __init__(self, usr, root, kind: str):
        self.usr, self.root, self.kind = usr, root, kind

    def _has(self, base, rel: str) -> bool:
        if base is None:
            return False
        if isinstance(base, Path) and base.is_dir():
            p = base / rel
            return p.is_file() or p.is_symlink()
        return ext2_has(base, "/" + rel, links=True)

    def _copy(self, base, rel: str, dest: Path) -> bool:
        if base is None:
            return False
        if base.is_dir():
            p = base / rel
            if not p.is_file():
                return False
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, dest)
            return True
        return ext2_dump(base, "/" + rel, dest)

    def fetch(self, out: Path, want_usr, want_root, presence_usr, presence_root) -> dict:
        m = {"usr_files": {}, "root_files": {}, "usr_presence": {}, "root_presence": {}}
        for part, base, want, pres in (("usr", self.usr, want_usr, presence_usr),
                                       ("root", self.root, want_root, presence_root)):
            for rel in want:
                dest = out / part / rel
                if self._copy(base, rel, dest):
                    m[f"{part}_files"][rel] = {"size": dest.stat().st_size, "sha256": sha256(dest)}
                else:
                    m[f"{part}_files"][rel] = None
            for rel in pres:
                m[f"{part}_presence"][rel] = self._has(base, rel)
        return m


def fs_kind(path: Path, offset: int = 0) -> str:
    """'ext2', or what else the partition at ``offset`` holds (header bytes only)."""
    with open(path, "rb") as f:
        f.seek(offset)
        b = f.read(0x440)
    if b[EXT2_MAGIC_OFF:EXT2_MAGIC_OFF + 2] == b"\x53\xef":
        return "ext2"
    for off, magic, name in FS_MAGICS:
        if b[off:off + len(magic)] == magic:
            return name
    return "an unknown format" if b.strip(b"\0\xff") else "empty"


def dump_parts(folder: Path) -> dict[int, Path]:
    """Partition number -> file, for nflashaN.bin/.img/.raw in a folder (no other name)."""
    out = {}
    for p in folder.iterdir():
        m = DUMP_NAME.fullmatch(p.name)
        if m and p.is_file():
            out[int(m.group(1))] = p
    return out


def dump_set(folder: Path, steps: list) -> Source:
    """A folder of partition images: only nflasha15 (/usr) and nflasha7 (root) are read."""
    parts = dump_parts(folder)
    usr, root = parts.get(USR_NUMBER), parts.get(ROOT_NUMBER)
    if usr is None:
        raise Unsupported("this dump has no nflasha15 (/usr) partition")
    kind = fs_kind(usr)
    if kind != "ext2":
        raise Unsupported(f"its nflasha15 (/usr) is {kind}, not ext2: not the Linux /usr of the bodies "
                          "these mods target")
    if not ext2_has(usr, "/lib/libObj.so") and not ext2_has(usr, "/bin/im.elf"):
        raise Unsupported("its nflasha15 is ext2 but holds neither /lib/libObj.so nor /bin/im.elf")
    if root is not None and not (is_ext2(root) and ext2_has(root, "/version.txt")):
        root = None
    log(steps, f"dump set: /usr from {usr.name}, root from {root.name if root else 'none found'}"
               f" ({len(parts)} partition files; no other partition opened)")
    return Source(usr, root, "dump")


def sdm_partitions(path: Path) -> dict[int, tuple[int, int]]:
    """Partition number -> (start, size) from the SDM table at the start of a full-flash image
    (fwtool's sony/flash.py layout: 32-byte header, then 16-byte little-endian entries)."""
    b = head(path, 32 + 64 * 16)
    if b[:8] != SDM_MAGIC:
        return {}
    n = int.from_bytes(b[8:12], "little")
    out = {}
    for i in range(min(n, 64)):
        e = b[32 + 16 * i:48 + 16 * i]
        start, size, _type, flag = (int.from_bytes(e[k:k + 4], "little") for k in (0, 4, 8, 12))
        if flag & 1 and size:
            out[i + 1] = (start, size)
    return out


def full_flash(path: Path, work: Path, steps: list) -> Source:
    """A full-flash image: copy out partitions 15 and 7 only, then read them as a dump set."""
    table = sdm_partitions(path)
    if USR_NUMBER not in table:
        raise Unsupported("its SDM partition table has no partition 15 (/usr)")
    start, size = table[USR_NUMBER]
    kind = fs_kind(path, start)
    if kind != "ext2":
        raise Unsupported(f"its partition 15 (/usr) is {kind}, not ext2: not the Linux /usr of the bodies "
                          "these mods target")
    dest = work / "sdm"
    dest.mkdir(parents=True, exist_ok=True)
    with open(path, "rb") as src:
        for number in (USR_NUMBER, ROOT_NUMBER):
            if number not in table:
                continue
            start, size = table[number]
            src.seek(start)
            with open(dest / f"nflasha{number}.bin", "wb") as dst:
                left = size
                while left:
                    chunk = src.read(min(left, 1 << 22))
                    if not chunk:
                        break
                    dst.write(chunk)
                    left -= len(chunk)
    log(steps, f"full-flash image {path.name}: SDM table of {len(table)} partitions; copied out 15 and 7 only")
    return dump_set(dest, steps)


def find_dump_dir(folder: Path, depth: int = 3) -> Path | None:
    """The first folder (this one or below) that holds an nflasha15 file."""
    if USR_NUMBER in dump_parts(folder):
        return folder
    if depth == 0:
        return None
    for sub in sorted(p for p in folder.iterdir() if p.is_dir() and not p.name.startswith(".")):
        found = find_dump_dir(sub, depth - 1)
        if found:
            return found
    return None


def updater_tree(folder: Path, steps: list) -> Source:
    dev = folder / TREE
    usr = dev / f"{USR_PARTITION}_unpacked"
    root = dev / f"{ROOT_PARTITION}_unpacked"
    if not usr.is_dir():
        usr = dev / USR_PARTITION if (dev / USR_PARTITION).is_file() else None
        root = dev / ROOT_PARTITION if (dev / ROOT_PARTITION).is_file() else None
    if usr is None:
        raise Unsupported(f"{TREE} holds no /usr partition")
    log(steps, f"unpacked updater tree: /usr from {usr.relative_to(folder)}")
    return Source(usr, root if root and root.exists() else None, "updater")


def firmware_tar(tar_path: Path, work: Path, steps: list) -> Source:
    want = {f"0700_part_image/dev/{USR_PARTITION}", f"0700_part_image/dev/{ROOT_PARTITION}"}
    dest = work / "tar"
    with tarfile.open(tar_path) as tf:
        members = [m for m in tf.getmembers() if m.name.lstrip("./") in want and m.isfile()]
        for m in members:
            m.name = Path(m.name.lstrip("./")).name
            tf.extract(m, dest, filter="data")
    usr, root = dest / USR_PARTITION, dest / ROOT_PARTITION
    if not usr.is_file():
        raise Unsupported("firmware.tar has no 0700_part_image/dev/nflasha15")
    log(steps, "firmware.tar: extracted the nflasha15 (/usr) and nflasha7 (root) images only")
    return Source(usr, root if root.is_file() else None, "updater")


def carve_dat(exe: Path, dest: Path) -> bool:
    """Copy the UFU/DAT container out of a Windows updater (as tools/research/unpack_firmware.py
    does): the 8-byte magic, then big-endian (size, type) chunks up to the DEND chunk. The end
    is found by walking the chunk sizes, never by searching for 'DEND'."""
    data = exe.read_bytes()
    start = data.find(UFU_MAGIC)
    if start < 0:
        return False
    off = start + len(UFU_MAGIC)
    while True:
        if off + 8 > len(data):
            return False
        size, kind = int.from_bytes(data[off:off + 4], "big"), data[off + 4:off + 8]
        off += 8 + size
        if off > len(data):
            return False
        if kind == b"DEND":
            break
    dest.write_bytes(data[start:off])
    return True


def fwtool_unpack(path: Path, work: Path, steps: list) -> tuple[Source, dict]:
    if not (FWTOOL / "fwtool.py").is_file():
        raise Unsupported("this input needs fwtool.py: run 'python -m tools.fw_profiles setup' first")
    if head(path, 2) == b"MZ":
        dat = work / "firmware.dat"
        if carve_dat(path, dat):
            log(steps, f"{path.name}: UFU/DAT container copied out of the Windows updater (not run)")
            path = dat
    out = work / "fwtool"
    # -E -s, not -I: fwtool imports its own package from its folder (pinned, baked into the image).
    p = subprocess.run([sys.executable, "-E", "-s", str(FWTOOL / "fwtool.py"), "unpack", "-f", str(path), "-o", str(out)],
                       capture_output=True, text=True, timeout=3600, check=False, cwd=str(FWTOOL))
    if p.returncode != 0:
        raise Unsupported("fwtool could not unpack it: " + (p.stderr.strip().splitlines() or ["?"])[-1])
    log(steps, f"fwtool.py unpack: {path.name}")
    conf = (out / "config.yaml").read_text(encoding="utf-8") if (out / "config.yaml").is_file() else ""
    fdat = {}
    m = re.search(r"fdat:\s*\n((?:\s+.*\n?)*)", conf)
    if m:
        for k in ("model", "region", "version", "isAccessory"):
            v = re.search(rf"^\s+{k}:\s*'?([^'\n]+)'?\s*$", m.group(1), re.M)
            if v:
                fdat[k] = v.group(1).strip()
    crypter = re.search(r"crypterName:\s*(\S+)", conf)
    info = {"fdat": fdat, "crypter": crypter.group(1) if crypter else None,
            "devices": model_names(fdat.get("model"))}
    if not (out / "firmware.tar").is_file():
        raise Unsupported("the updater holds no firmware.tar (not a CXD90045-style body)")
    return firmware_tar(out / "firmware.tar", work, steps), info


def model_names(model: str | None) -> list[str]:
    """Body names fwtool's devices.yml gives for an FDAT model code."""
    if not model or not (FWTOOL / "devices.yml").is_file():
        return []
    try:
        code = int(model, 0)
    except ValueError:
        return []
    names, current = [], None
    for line in (FWTOOL / "devices.yml").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith(" ") and line.endswith(":"):
            current = line[:-1].strip()
        m = re.match(r"\s+model:\s*(0x[0-9A-Fa-f]+|\d+)", line)
        if m and current and int(m.group(1), 0) == code:
            names.append(current)
    return names


def classify(path: Path, work: Path, steps: list, depth: int = 0) -> tuple[Source, dict]:
    if depth > 3:
        raise Unsupported("nested too deep")
    if path.is_dir():
        if (path / TREE).is_dir():
            info = {}
            conf = path / "config.yaml"
            if conf.is_file():
                text = conf.read_text(encoding="utf-8")
                m = re.search(r"model:\s*(0x[0-9A-Fa-f]+)", text)
                v = re.search(r"version:\s*'?([0-9.]+)'?", text)
                info = {"fdat": {"model": m.group(1) if m else None, "version": v.group(1) if v else None},
                        "devices": model_names(m.group(1) if m else None)}
            return updater_tree(path, steps), info
        names = {p.name for p in path.iterdir()}
        dump_dir = find_dump_dir(path)
        if dump_dir is not None:
            if dump_dir != path:
                log(steps, f"dump found in {dump_dir.relative_to(path)}")
            return dump_set(dump_dir, steps), {"found_in": str(dump_dir.relative_to(path))}
        if {"im.elf", "libObj.so"} & names or (path / "lib" / "libObj.so").is_file():
            usr = path
            if not (path / "lib").is_dir():
                usr = work / "loose"
                for n in names:
                    if (path / n).is_file():
                        sub = "bin" if n == "im.elf" else "lib"
                        (usr / sub).mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(path / n, usr / sub / n)
            log(steps, "folder of already extracted files (no root file system: identity is weaker)")
            return Source(usr, None, "loose"), {}
        inner = [p for p in sorted(path.iterdir()) if not p.name.startswith(".")]
        if len(inner) == 1:
            return classify(inner[0], work, steps, depth + 1)
        # A body folder: a full-flash image or an updater among its files (zips are left
        # alone: in a body folder they are SD card copies or archives of other data).
        files = [p for p in inner if p.is_file()]
        for p in files:
            if head(p, 8) == SDM_MAGIC and p.stat().st_size > (64 << 20):
                return full_flash(p, work, steps), {"found_in": p.name}
        for p in files:
            if p.suffix.lower() in (".exe", ".dat", ".fdat"):
                return fwtool_unpack(p, work, steps)
        if any(p.name.lower() == "av-cam.bin" for p in files):
            raise Unsupported("only an av-cam.bin (the real-time image, not Linux) and other files: "
                              "no Linux /usr partition to read")
        raise Unsupported(f"folder with {len(inner)} entries and no dump, full-flash image or updater")
    if not path.is_file():
        raise Unsupported("not a file or folder")
    b = head(path)
    low = path.name.lower()
    if b[:4] == b"PK\x03\x04":
        dest = work / f"zip{depth}"
        with zipfile.ZipFile(path) as z:
            names = [n for n in z.namelist() if not n.endswith("/")]
            pick = [n for n in names if (m := DUMP_NAME.fullmatch(Path(n).name))
                    and int(m.group(1)) in (USR_NUMBER, ROOT_NUMBER)]
            if not pick:
                pick = [n for n in names if Path(n).suffix.lower() in (".exe", ".dat", ".fdat", ".tar")]
            if not pick and any(Path(n).name in ("im.elf", "libObj.so") for n in names):
                pick = [n for n in names if Path(n).name.endswith((".so", ".elf"))]
            if not pick:
                raise Unsupported("zip without a dump, an updater or extracted libraries")
            dest.mkdir(parents=True, exist_ok=True)
            for n in pick:
                target = dest / Path(n).name
                with z.open(n) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        log(steps, f"zip: extracted only {', '.join(Path(n).name for n in pick)}")
        inner = sorted(dest.iterdir())
        return classify(inner[0] if len(inner) == 1 and not DUMP_NAME.fullmatch(inner[0].name) else dest,
                        work, steps, depth + 1)
    if b[:8] == SDM_MAGIC:
        return full_flash(path, work, steps), {}
    if is_dmg(path) or low.endswith(".dmg"):
        raise Unsupported("macOS .dmg updater: its contents are compressed in an Apple disk image this "
                          "pipeline does not open; download the Windows .exe of the same update instead "
                          "(it is never run, only read)")
    if b[:2] == b"MZ" or b[:8] == UFU_MAGIC or low.endswith((".exe", ".dat", ".fdat")):
        return fwtool_unpack(path, work, steps)
    if b[257:262] == b"ustar":
        return firmware_tar(path, work, steps), {}
    if is_ext2(path):
        if ext2_has(path, "/lib/libObj.so"):
            log(steps, f"single /usr ext2 image: {path.name}")
            return Source(path, None, "dump"), {}
    raise Unsupported("unrecognised file (not an updater, a dump, a zip or an ext2 /usr image)")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--want-usr", default="")
    ap.add_argument("--want-root", default="")
    ap.add_argument("--presence-usr", default="")
    ap.add_argument("--presence-root", default="")
    a = ap.parse_args(argv)
    global VERBOSE
    VERBOSE = True
    split = lambda s: [x for x in s.split(",") if x]          # noqa: E731
    steps: list[str] = []
    manifest = {"input": a.input.name, "steps": steps}
    try:
        src, info = classify(a.input, a.work, steps)
        manifest.update(info)
        manifest["format"] = src.kind
        manifest.update(src.fetch(a.out, split(a.want_usr), split(a.want_root),
                                  split(a.presence_usr), split(a.presence_root)))
        ok = 0
    except Unsupported as exc:
        manifest["error"] = str(exc)
        ok = 3
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return ok


if __name__ == "__main__":
    raise SystemExit(main())
