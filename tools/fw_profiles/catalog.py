"""The site catalogue (catalog.json) and the check of its pins against the mods' sources.

A pin is the offset a known body's mod build uses for a site, relative to its library. The
catalogue copies them so the resolver can be scored; ``check_pins`` re-reads every one from the
file that defines it (a C ``#define`` under the target's ``#ifdef``, a build script variable, a
value in a JSON file such as a WiFiSync camera profile, or the reference /proc/maps layout for
the library base), so the copy cannot drift silently. A source may name an ``or`` source, read
when the first gives nothing (WiFiSync's per-target #defines became camera profiles).
"""
from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CATALOG = Path(__file__).with_name("catalog.json")


@dataclass
class Site:
    id: str
    group: str
    lib: str
    kind: str                     # code | import | data | vtable | table | cave
    pins: dict[str, int]          # known body id -> offset (bit 0 = Thumb entry)
    used_by: list[str]
    study39: bool = False
    patch_len: int = 0
    cave_len: int = 0
    caveat: str | None = None
    note: str | None = None
    pin_sources: dict = field(default_factory=dict)
    pin_sources_extra: list = field(default_factory=list)


@dataclass
class Catalog:
    known: dict[str, dict]
    files: dict[str, list[str]]
    mods: dict[str, dict]
    sites: list[Site]
    repo_targets: list[dict] = field(default_factory=list)

    def site(self, sid: str) -> Site:
        return next(s for s in self.sites if s.id == sid)

    def libs(self) -> list[str]:
        return sorted({s.lib for s in self.sites})


def load(path: Path = CATALOG) -> Catalog:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    sites = []
    for s in raw["sites"]:
        sites.append(Site(id=s["id"], group=s["group"], lib=s["lib"], kind=s["kind"],
                          pins={k: int(v, 16) for k, v in s["pins"].items()}, used_by=s["used_by"],
                          study39=s.get("study39", False), patch_len=s.get("patch_len", 0),
                          cave_len=s.get("cave_len", 0), caveat=s.get("caveat"), note=s.get("note"),
                          pin_sources=s.get("pin_sources", {}),
                          pin_sources_extra=s.get("pin_sources_extra", [])))
    return Catalog(raw["known_bodies"], raw["files"], raw["mods"], sites, raw.get("repo_targets", []))


# ------------------------------------------------------------- source pins

_DIRECTIVE = re.compile(r"^\s*#\s*(ifdef|ifndef|if|elif|else|endif|define)\b(.*)$")
_DEFINED = re.compile(r"defined\s*\(\s*(\w+)\s*\)")


def _eval_expr(text: str, env: dict[str, int]) -> int | None:
    """Value of a C integer expression made of literals, known macros, + - | and parentheses."""
    text = re.sub(r"/\*.*?\*/|//.*$", "", text).strip()
    text = re.sub(r"\b(0[xX][0-9A-Fa-f]+|\d+)[uUlL]*\b", r"\1", text)
    text = re.sub(r"\(\s*uint32_t\s*\)", "", text)
    if not text:
        return None
    try:
        tree = ast.parse(text, mode="eval")
    except SyntaxError:
        return None

    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.Name):
            if node.id not in env:
                raise KeyError(node.id)
            return env[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.BitOr)):
            a, b = ev(node.left), ev(node.right)
            return {ast.Add: a + b, ast.Sub: a - b, ast.BitOr: a | b}[type(node.op)] & 0xFFFFFFFF
        raise ValueError(ast.dump(node))
    try:
        return ev(tree)
    except (KeyError, ValueError):
        return None


def c_defines(path: Path, defined: set[str]) -> dict[str, int]:
    """The integer macros of a C file as the preprocessor sees them with ``defined`` set.
    Handles #ifdef/#ifndef/#if defined(..) || defined(..)/#elif/#else/#endif, which is all
    the mods' address headers use; anything else in a condition counts as false."""
    env: dict[str, int] = {}
    stack: list[tuple[bool, bool]] = []          # (this branch active, some branch taken)

    def active() -> bool:
        return all(a for a, _ in stack)

    def cond(expr: str) -> bool:
        expr = _DEFINED.sub(lambda m: "1" if m.group(1) in defined else "0", expr)
        expr = expr.replace("||", " or ").replace("&&", " and ").replace("!", " not ")
        expr = re.sub(r"\b[A-Za-z_]\w*\b", lambda m: m.group(0) if m.group(0) in ("or", "and", "not")
                      else "0", expr)
        try:
            return bool(eval(compile(ast.parse(expr.strip() or "0", mode="eval"), "<cond>", "eval"),
                             {"__builtins__": {}}))
        except SyntaxError:
            return False

    for line in Path(path).read_text(encoding="utf-8").splitlines():
        m = _DIRECTIVE.match(line)
        if not m:
            continue
        kw, rest = m.group(1), m.group(2).strip()
        if kw in ("ifdef", "ifndef"):
            name = rest.split()[0]
            on = (name in defined or name in env) if kw == "ifdef" else not (name in defined or name in env)
            stack.append((on, on))
        elif kw == "if":
            on = cond(rest)
            stack.append((on, on))
        elif kw == "elif":
            _, taken = stack.pop()
            on = not taken and cond(rest)
            stack.append((on, taken or on))
        elif kw == "else":
            _, taken = stack.pop()
            stack.append((not taken, True))
        elif kw == "endif":
            stack.pop()
        elif kw == "define" and active():
            parts = rest.split(None, 1)
            if len(parts) == 2 and "(" not in parts[0]:
                v = _eval_expr(parts[1], env)
                if v is not None:
                    env[parts[0]] = v
    return env


def shell_var(path: Path, var: str, target: str) -> int | None:
    """``VAR=0x...`` inside the ``[[ "$TARGET" == "target" ]]`` branch of a build script."""
    text = Path(path).read_text(encoding="utf-8")
    m = re.search(r'\[\[\s*"\$TARGET"\s*==\s*"' + re.escape(target) + r'"\s*\]\];\s*then(.*?)(?=\n\s*(?:elif|else|fi)\b)',
                  text, re.S)
    if not m:
        return None
    v = re.search(r"^\s*" + re.escape(var) + r"=(0x[0-9A-Fa-f]+)\s*$", m.group(1), re.M)
    return int(v.group(1), 16) if v else None


def layout_bases(path: Path) -> dict[str, int]:
    """Library -> base of its first r-xp mapping at file offset 0, in a reference layout."""
    out: dict[str, int] = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[1] == "r-xp" and parts[2] == "00000000":
            out.setdefault(parts[5].rsplit("/", 1)[-1], int(parts[0].split("-")[0], 16))
    return out


def source_value(spec: dict, lib: str, layout: Path | None, root: Path = ROOT) -> int | None:
    """The offset a pin source gives, or None when it cannot be read."""
    if "study" in spec:
        return None
    path = root / spec["file"]
    if "json" in spec:
        v = None
        if path.is_file():
            node = json.loads(path.read_text(encoding="utf-8"))
            for key in spec["json"]:
                node = node.get(key) if isinstance(node, dict) else None
            v = int(node, 16) if isinstance(node, str) else None
        if v is None and "or" in spec:
            return source_value(spec["or"], lib, layout, root)
        return v
    if "shell_var" in spec:
        v = shell_var(path, spec["shell_var"], spec["target"])
    else:
        env = c_defines(path, set(spec.get("defines", [])))
        v = env.get(spec["macro"])
        if v is not None and spec.get("minus_macro"):
            base = env.get(spec["minus_macro"])
            v = None if base is None else (v - base) & 0xFFFFFFFF
    if v is not None and spec.get("minus_layout_base"):
        base = layout_bases(root / layout).get(lib) if layout else None
        v = None if base is None else (v - base) & 0xFFFFFFFF
    if v is None and "or" in spec:
        return source_value(spec["or"], lib, layout, root)
    return v


def check_pins(cat: Catalog, root: Path = ROOT) -> list[dict]:
    """Every pin that has a source in the repository, re-read from it."""
    out = []
    for s in cat.sites:
        checks = [(body, spec, False) for body, spec in s.pin_sources.items()]
        checks += [(spec["body"], spec, spec.get("thumb_entry", False)) for spec in s.pin_sources_extra]
        for body, spec, thumb_entry in checks:
            if "study" in spec:
                out.append({"site": s.id, "body": body, "source": spec["study"], "ok": None})
                continue
            layout = cat.known[body].get("layout")
            got = source_value(spec, s.lib, Path(layout) if layout else None, root)
            want = s.pins[body] | (1 if thumb_entry else 0)
            out.append({"site": s.id, "body": body, "source": f"{spec['file']}:{spec.get('macro') or spec.get('shell_var')}",
                        "ok": got == want, "got": got, "want": want})
    return out


def target_identity(target: dict, root: Path = ROOT) -> str | None:
    """The SHA-256 a repository target names for its reference library (a constant in its
    layout file), so a body is compared with a target only when it has that very file."""
    ident = target["identity"]
    m = re.search(rf"^{ident['constant']}\s*=\s*'([0-9a-f]{{64}})'", (root / ident["file"]).read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else None


def check_repo_targets(cat: Catalog, profiles: list[dict], root: Path = ROOT) -> list[dict]:
    """Our values against the repository's other build targets, for each body that holds the
    target's reference library. 'same', 'same symbol' (another access path of the name),
    'different', or 'not found' (the profile flags the site for a person)."""
    out = []
    for t in cat.repo_targets:
        sha = target_identity(t, root)
        for prof in profiles:
            if not sha or prof["files"].get(t["lib"], {}).get("sha256") != sha:
                continue
            rows = []
            for spec in t["pins"]:
                theirs = source_value(spec, "", None, root)
                r = prof["sites"][spec["site"]]
                ours = int(r["value"], 16) if r.get("value") else None
                paths = {int(v, 16) for v in (r["methods"].get("name") or {}).get("paths", {}).values()}
                if ours is None:
                    verdict = "not found"
                elif ours == theirs:
                    verdict = "same"
                elif theirs is not None and (theirs & ~1) in paths:
                    verdict = "same symbol"
                else:
                    verdict = "different"
                rows.append({"site": spec["site"], "theirs": theirs, "ours": r.get("value"), "verdict": verdict,
                             "source": f"{spec['file']}:{spec['macro']}"})
            out.append({"target": t["name"], "body": prof["id"], "rows": rows})
    return out
