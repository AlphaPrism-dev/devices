"""The coverage report (photo/docs/COUVERTURE-BOITIERS.md) and the replay of the 6400A study.

The report is for the project owner: a French summary first, one line per fact, then the
details per body. It holds names, addresses and hashes only.
"""
from __future__ import annotations

import datetime as dt
from pathlib import Path

from tools.fw_profiles import catalog as catmod
from tools.fw_profiles import learn as L
from tools.fw_profiles import resolve as R

STUDY_FROM = "ilce6400-fw200-8257"
STUDY_TO = "ilce6400a-fw101-8276"
# photo/docs/PORTABILITE-6400A.md, section 3: what each method found on the 6400A when the
# patterns are taken from the 6400 (8.2.5.7).
STUDY_NUMBERS = {"name": 16, "signature": 24, "either": 31, "ambiguous": 4, "disagree": 2, "no_method": 2}
MOD_FR = {"menu_touch": "Menu Touch", "mod_loader": "Mod Loader v2", "mods_tab_icon": "Icône de l'onglet Mods",
          "wifisync": "WiFiSync"}
CONF_FR = {"high": "sûre", "medium": "probable", "doubtful": "douteuse", "missing": "absente"}
METHOD_FR = {"name": "nom", "signature": "motif", "string": "texte", "neighbours": "voisins", "cave": "zone libre"}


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
    return f"{i.get('body') or 'boîtier inconnu'} {i.get('firmware') or '?'} (build {i.get('build') or '?'})"


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'s' if count > 1 else ''}"


def _mod_cell(m: dict) -> str:
    cam = f", puis {_n(len(m['camera']), 'lecture')} sur la caméra" if m["camera"] else ""
    if m["automatic"]:
        return "Automatique" + cam
    return f"À la main ({_n(len(m['blocking']) + len(m['manual']), 'point')}){cam}"


def _reason_fr(sid: str, r: dict) -> str:
    if r.get("caveat") == "ports_disagree":
        return f"`{sid}` : les deux portages existants appellent des fonctions différentes, une personne doit choisir"
    if r["confidence"] == "missing":
        return f"`{sid}` : la bibliothèque `{r['lib']}` n'est pas dans ce firmware"
    if r.get("patch", {}).get("problem"):
        return f"`{sid}` : les octets remplacés par le mod diffèrent des boîtiers connus, à refaire à la main"
    if r.get("candidates"):
        return f"`{sid}` : {len(r['candidates'])} candidats, aucun choisi"
    if "disagree" in r["why"]:
        return f"`{sid}` : les méthodes donnent des adresses différentes"
    if "short signature" in r["why"]:
        return f"`{sid}` : seul un motif trop court correspond"
    return f"`{sid}` : introuvable par nom, motif ou texte"


WS_FR = {
    "program wpa_cli": "`wpa_cli` absent : remplacer la vérification du point d'accès par une autre (par exemple `wl`)",
    "Wi-Fi power pin (WL_REG_ON)": "broche d'alimentation Wi-Fi : à lire sur ce boîtier, jamais recopiée d'un autre",
    "reference bases (libmpr, libInfraFsys)": "bases de référence : une capture `/proc/maps` en lecture seule sur ce boîtier",
    "suspend hook (im.elf)": "mise en veille : pas de profil d'accroche possible, WiFiSync tournerait sans",
    "Fsys identity bytes": "fonctions `Fsys` : les octets de contrôle diffèrent",
    "ConPutWriteStill hooked bytes": "`ConPutWriteStill` : les 12 octets remplacés diffèrent, le trampoline est à refaire",
    "Wi-Fi files": "fichiers Wi-Fi du script : certains manquent",
}


def markdown(cat: catmod.Catalog, profiles: list[dict], study: dict | None, cache: Path,
             collection: Path | None = None, today: dt.date | None = None) -> str:
    today = today or dt.date.today()
    known = [p for p in profiles if p["id"] in cat.known]
    new = [p for p in profiles if p["id"] not in cat.known]
    L_ = []
    a = L_.append
    a(f"# Couverture des boîtiers ({today.strftime('%d/%m/%Y')})")
    a("")
    a("Pour chaque boîtier Sony dont on a le firmware : quels mods peuvent être portés automatiquement, "
      "lesquels demandent du travail à la main, et pourquoi.")
    a("")
    a("## En bref")
    a("")
    a("- Outil : `python -m tools.fw_profiles`, sur le Mac, en lecture seule (branche `tools/fw-profiles`).")
    a("- Les firmwares sont ouverts seulement dans un conteneur Docker isolé, sans réseau ; rien n'est exécuté.")
    a("- Les fichiers extraits restent dans `ref/fw-cache/`, hors git ; seuls des noms, des adresses et des empreintes sont écrits ailleurs.")
    a("- Aucune donnée personnelle n'est lue : ni `Backup.bin`, ni réglages Wi-Fi, ni numéro de série.")
    a(f"- Boîtiers analysés : {len(profiles)} ({', '.join(_body_title(p) for p in profiles) or 'aucun'}).")
    for p in known:
        s = p["sites"]
        pinned = [sid for sid, r in s.items() if "pin" in r]
        same = [sid for sid in pinned if r_ok(s[sid])]
        flagged = [sid for sid in pinned if not r_ok(s[sid])]
        a(f"- {_body_title(p)} : {len(same)} valeurs sur {len(pinned)} retrouvées à l'identique de nos mods ; "
          f"les {len(flagged)} autres sont signalées à une personne, jamais devinées.")
    if study:
        n = study["counts"]
        verdict = "mêmes chiffres que l'étude" if study["same_as_study"] else "chiffres différents de l'étude"
        wrong = "aucun n'est faux" if not n["final_wrong"] else f"{n['final_wrong']} sont faux"
        a(f"- Étude 6400A rejouée (motifs appris sur le 6400 seul) : {n['name']} points par nom, {n['signature']} par motif, "
          f"{n['either']} par l'un ou l'autre, {n['ambiguous']} ambigus, {n['disagree']} désaccords : {verdict}.")
        a(f"- Avec les deux règles ajoutées (texte RTTI des tables, distance aux voisins), {n['final_right'] + n['final_alias']} "
          f"points sur 39 sont trouvés au bon endroit, {n['final_flagged']} sont signalés à une personne, {wrong}.")
        if n["final_alias"]:
            a(f"- Parmi eux, {n['final_alias']} sont atteints par le même nom mais par un autre chemin (accès direct au lieu "
              "du relais PLT ou GOT du portage 6400A) : le code de la cible doit suivre ce chemin.")
    if new:
        a(f"- Nouveaux boîtiers : {len(new)} ; détail plus bas.")
    else:
        a("- Aucun nouveau boîtier pour l'instant : le dossier `ref/fw-collection/` était vide au moment du calcul.")
    a("- Commande à lancer quand de nouveaux firmwares sont dans `ref/fw-collection/` : "
      "`python -m tools.fw_profiles run ../ref/fw-collection` (depuis `bionz-x-research/`).")
    a("")
    a("## Tableau")
    a("")
    a("| Boîtier | " + " | ".join(MOD_FR[m] for m in cat.mods) + " |")
    a("|---|" + "---|" * len(cat.mods))
    for p in profiles:
        a(f"| {_body_title(p)} | " + " | ".join(_mod_cell(p["mods"][m]) for m in cat.mods) + " |")
    a("")
    a("- Automatique : toutes les adresses sont trouvées avec assurance ; il reste à construire la cible et à l'essayer.")
    a("- Lecture sur la caméra : une valeur qui n'existe que sur le boîtier lui-même, à lire avec son propriétaire.")
    a("- À la main : au moins un point demande une décision ou un travail sur le Mac (détail ci-dessous).")
    a("")
    for p in profiles:
        a(f"## {_body_title(p)}")
        a("")
        i = p["identity"]
        a(f"- Identifiant : `{p['id']}`.")
        a(f"- Modèle : {i.get('body') or 'inconnu'} ({_how_fr(i.get('body_how'))}).")
        a(f"- Version : {i.get('firmware') or 'inconnue'} ({_how_fr(i.get('firmware_how'))}).")
        a(f"- Build Sony : {i.get('build') or 'inconnu'} (lu dans les fichiers du système).")
        if i.get("system_version"):
            a(f"- Ligne de version du système : `{i['system_version']}`.")
        for d in i.get("doubts", []):
            a(f"- Doute sur l'identité : {d}.")
        s = p["summary"]
        a(f"- Points d'accroche de l'étude : {s['study39_automatic']} sur {s['study39']} trouvés automatiquement, "
          f"dont {s['study39_high']} confirmés par deux méthodes.")
        for mod, m in p["mods"].items():
            label = MOD_FR[mod]
            if m["automatic"] and not m["camera"]:
                a(f"- {label} : automatique ({_n(m['sites_automatic'], 'valeur')} sur {m['sites']}).")
                continue
            if m["automatic"]:
                a(f"- {label} : automatique ({_n(m['sites_automatic'], 'valeur')} sur {m['sites']}), puis à lire sur la caméra :")
            else:
                a(f"- {label} : à la main ({_n(m['sites_automatic'], 'valeur')} sur {m['sites']} trouvées), parce que :")
            for b in m["blocking"]:
                a(f"  - {_reason_fr(b['site'], p['sites'][b['site']])}.")
            for x in m["manual"]:
                a(f"  - {WS_FR.get(x['item'], x['item'] + ' : ' + x['why'])}.")
            for x in m["camera"]:
                a(f"  - à lire sur la caméra : {WS_FR.get(x['item'], x['item'])}.")
        a("")
        a("| Point | Bibliothèque | Valeur | Confiance | Trouvé par | Valeur de nos mods |")
        a("|---|---|---|---|---|---|")
        for sid, r in p["sites"].items():
            methods = ", ".join(METHOD_FR.get(x, x) for x in r.get("found_by", [])) or "-"
            pin_txt = _pin_text(r)
            val = f"`{r['value']}`" if r.get("value") else "à choisir"
            a(f"| `{sid}` | `{r['lib']}` | {val} | {CONF_FR[r['confidence']]} | {methods} | {pin_txt} |")
        a("")
    if study:
        a("## Étude 6400A rejouée")
        a("")
        a("- Les motifs et les noms sont appris sur le seul ILCE-6400 2.00, puis cherchés dans l'ILCE-6400A 1.01, comme dans l'étude.")
        a("- Chaque méthode est jugée contre les valeurs du portage 6400A existant.")
        n = study["counts"]
        a(f"- Par nom : {n['name']} (étude : 16).")
        a(f"- Par motif d'octets, une seule correspondance au bon endroit : {n['signature']} (étude : 24).")
        a(f"- Par l'un ou l'autre : {n['either']} (étude : 31).")
        a(f"- Motif ambigu, le bon parmi les candidats : {n['ambiguous']} (étude : 4).")
        a(f"- Les deux portages appellent des fonctions différentes : {n['disagree']} (étude : 2).")
        a(f"- Tables sans nom ni motif : {n['no_method']} (étude : 2) ; le texte RTTI de leur classe les retrouve ({n['string_extra']}).")
        a(f"- Résultat final de l'outil : {n['final_right']} à l'adresse exacte du portage 6400A, {n['final_alias']} par le même nom "
          f"avec un autre chemin d'accès, {n['final_flagged']} signalés, {n['final_wrong']} faux.")
        a("")
        a("| Point | Nom | Motif | Texte | Résultat |")
        a("|---|---|---|---|---|")
        word = {"right": "bon", "wrong": "autre adresse", "ambiguous": "plusieurs", "-": "-", "none": "aucun",
                "not learned": "-", "unique": "autre adresse", "flagged": "signalé", "WRONG": "FAUX",
                "alias": "bon (accès direct)"}
        for r in study["rows"]:
            a(f"| `{r['site']}` | {word.get(r['name'], r['name'])} | {word.get(r['signature'], r['signature'])} | "
              f"{word.get(r['string'], r['string'])} | {word.get(r['final'], r['final'])} |")
        a("")
    a("## Comment c'est calculé")
    a("")
    a("- Entrée : un updater Sony (`.exe` Windows ou `.dat`), une copie de mémoire (`nflashaN.bin`), un zip, ou un arbre déjà dépaqueté.")
    a("- L'updater `.dmg` pour Mac n'est pas lu : prendre le `.exe` de la même mise à jour (il n'est jamais lancé).")
    a("- Dans une copie de mémoire, seules les partitions `/usr` (`nflasha15`) et racine (`nflasha7`) sont lues.")
    a("- Si `/usr` n'est pas à sa place habituelle, les autres partitions ext2 sont sondées, jamais `nflasha2` ni `nflasha3` (`/setting` et `/system`).")
    a("- D'un zip, seuls les fichiers utiles sont extraits.")
    a("- Identité : le modèle et la version viennent de l'en-tête de l'updater ; pour une copie de mémoire, de la ligne de version du système déjà vue, sinon de l'étiquette donnée par la personne.")
    a("- Méthode 1, le nom : la fonction ou la donnée exportée sous le même nom, par accès direct, relais PLT ou case GOT.")
    a("- Méthode 2, le motif : 16 à 96 octets pris aux bons endroits des boîtiers connus, sauts et valeurs voisines masqués, octets qui diffèrent entre boîtiers ignorés ; il faut une seule correspondance et au moins 12 octets fixes.")
    a("- Méthode 3, le texte : le nom de classe RTTI pour une table d'objets, ou un texte unique que lit la fonction.")
    a("- Règle de départage : parmi plusieurs candidats d'un motif, celui qui est à la même distance d'au moins deux voisins déjà trouvés que sur les boîtiers connus.")
    a("- Confiance : sûre si deux méthodes donnent la même adresse, probable si une seule la donne sans contradiction, douteuse sinon.")
    a("- Une valeur douteuse n'est jamais choisie : le profil donne les candidats et demande une personne.")
    a("- Pour les endroits que le mod remplace, les octets d'origine sont comparés (par empreinte) à ceux des boîtiers connus.")
    a("- WiFiSync : en plus des adresses, l'outil vérifie la fonction de mise en veille d'`im.elf`, les programmes et fichiers Wi-Fi, et liste ce qui ne peut se lire que sur la caméra.")
    a("")
    a("## Limites")
    a("")
    a("- Tout est lu hors ligne : une valeur trouvée ici reste à essayer sur le boîtier, avec explication et go à chaque écriture.")
    a("- Les mods gardent leurs contrôles d'identité (taille, empreinte, octets de début) : la caméra n'exécute que des adresses vérifiées à l'avance.")
    a("- Les motifs sont appris sur deux boîtiers proches (6400 et 6400A) ; sur un boîtier plus éloigné, plus de points seront signalés.")
    a("- La broche Wi-Fi et la place dans `/tmp_bt` ne se lisent que sur la caméra.")
    a("- Les bibliothèques `libevsel.so` et `libsyscommon.so` de Menu Touch ne sont pas couvertes.")
    a("- Les profils sont dans `tools/fw_profiles/profiles/` (dépôt) et `ref/fw-cache/<boîtier>/profile.json` (privé).")
    a("")
    return "\n".join(L_)


def _pin_text(r: dict) -> str:
    """The 'value of our mods' column: '-', 'identique', or the pin (and whether it is a candidate)."""
    pin = r.get("pin")
    if pin is None:
        return "-"
    if r.get("matches_pin"):
        return "identique"
    return f"`{pin}`" + (" (parmi les candidats)" if r.get("pin_among_candidates") else "")


def r_ok(r: dict) -> bool:
    return bool(r.get("matches_pin"))


def _how_fr(how: str | None) -> str:
    if not how:
        return "non trouvé dans les fichiers"
    if how.startswith("FDAT"):
        return "en-tête de l'updater Sony"
    if how.startswith("system version"):
        return "ligne de version du système déjà connue"
    if "command line" in how:
        return "donné par la personne, pas dans les fichiers"
    return how
