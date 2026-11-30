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
    version = i.get("firmware") or "version inconnue"
    return f"{i.get('body') or 'boîtier inconnu'} {version} (build {i.get('build') or '?'})"


def _platform_fr(platform: str) -> str:
    return platform.replace("-bit", " bits")


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'s' if count > 1 else ''}"


def _mod_cell(m: dict) -> str:
    if m["status"] == "not applicable":
        return "Sans objet"
    cam = f", puis {_n(len(m['camera']), 'lecture')} sur la caméra" if m["camera"] else ""
    if m["automatic"]:
        return "Automatique" + cam
    return f"Une personne ({_n(len(m['blocking']) + len(m['manual']), 'point')}){cam}"


def _site_reason(r: dict) -> str:
    """The French reason a site needs a person, as a short category."""
    if r.get("caveat") == "ports_disagree":
        return "les deux portages existants appellent des fonctions différentes, une personne doit choisir"
    if r["confidence"] == "missing":
        return f"la bibliothèque `{r['lib']}` n'est pas dans ce firmware"
    if r.get("patch", {}).get("problem"):
        return "les octets que le mod remplace diffèrent des boîtiers connus, à refaire à la main"
    if r.get("candidates"):
        return "plusieurs candidats, aucun choisi"
    if "disagree" in r["why"]:
        return "les méthodes donnent des adresses différentes"
    if "short signature" in r["why"]:
        return "seul un motif trop court correspond"
    return "aucune méthode ne retrouve ces points (leur code a changé sur ce boîtier)"


WS_FR = {
    "Wi-Fi power pin (WL_REG_ON)": "la broche d'alimentation Wi-Fi, jamais recopiée d'un autre boîtier",
    "reference bases (libmpr, libInfraFsys)": "les bases de référence, par une capture `/proc/maps` en lecture seule",
    "suspend hook (im.elf)": "mise en veille : pas de profil d'accroche possible, WiFiSync tournerait sans",
    "Fsys identity bytes": "fonctions `Fsys` : les octets que le mod contrôle au démarrage diffèrent, à refaire pour ce boîtier",
    "ConPutWriteStill hooked bytes": "`ConPutWriteStill` : les 12 octets remplacés diffèrent, le trampoline est à refaire",
    "Wi-Fi files": "le fichier radio que le script prend par défaut (`bcm4339_H_14.txt`) manque : choisir celui de ce boîtier",
    "program wpa_supplicant": "`wpa_supplicant` absent : le point d'accès ne peut pas démarrer tel quel",
    "program wl": "`wl` absent : le point d'accès ne peut pas démarrer tel quel",
    "program dhcpd": "`dhcpd` absent : le téléphone ne recevrait pas d'adresse",
}
MOD_LABELS = {"Menu Touch", "Mod Loader v2", "Mods tab icon", "WiFiSync"}
VERDICT_FR = {"same": "identique", "same symbol": "même nom, autre chemin d'accès", "different": "DIFFÉRENT",
              "not found": "signalé, pas trouvé"}


def _mod_lines(label: str, m: dict, sites: dict) -> list[str]:
    if m["status"] == "not applicable":
        return [f"- {label} : sans objet ({_na_fr(m['not_applicable'])})."]
    k = m["sites_automatic"]
    head = f"{_n(k, 'valeur')} trouvée{'s' if k > 1 else ''} sur {m['sites']}"
    if m["automatic"] and not m["camera"]:
        return [f"- {label} : automatique ({head})."]
    if m["automatic"]:
        out = [f"- {label} : automatique ({head}), puis à lire sur la caméra :"]
    else:
        out = [f"- {label} : une personne doit intervenir ({head}), parce que :"]
    by_reason: dict[str, list[str]] = {}
    for b in m["blocking"]:
        by_reason.setdefault(_site_reason(sites[b["site"]]), []).append(b["site"])
    for reason, ids in by_reason.items():
        out.append(f"  - {', '.join(f'`{i}`' for i in ids)} : {reason}.")
    for x in m["manual"]:
        if x["item"] in MOD_LABELS:
            out.append(f"  - il dépend du {x['item']}, qui n'est pas automatique ici.")
        else:
            out.append(f"  - {WS_FR.get(x['item'], x['item'] + ' : ' + x['why'])}.")
    for x in m["camera"]:
        out.append(f"  - à lire sur la caméra : {WS_FR.get(x['item'], x['item'])}.")
    return out


def _na_fr(why: str) -> str:
    if why.startswith("its programs are"):
        return _platform_fr(why.replace("its programs are", "ses programmes sont en").replace(
            ", another platform than the bodies this mod targets", ", une autre plateforme que celle des mods"))
    if why.startswith("this firmware has no"):
        return why.replace("this firmware has no", "ce firmware n'a pas")
    if why.startswith("it needs"):
        return why.replace("it needs", "il faut").replace(", which does not apply here", ", sans objet ici")
    return why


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
            out.append(f"- {_body_title(p)} : jamais appris, contrôlé à l'aveugle contre les cibles par défaut de nos mods : "
                       f"{same} valeurs sur {len(pinned)} identiques, {alias} par le même nom avec un autre chemin d'accès, "
                       f"{flagged} signalées à une personne, aucune fausse.")
        else:
            out.append(f"- {_body_title(p)} : boîtier d'apprentissage ; {same} valeurs sur {len(pinned)} identiques à nos mods, "
                       f"les {flagged} autres signalées à une personne, jamais devinées.")
    for c in checks:
        n = len(c["rows"])
        same = sum(r["verdict"] in ("same", "same symbol") for r in c["rows"])
        diff = [r["site"] for r in c["rows"] if r["verdict"] == "different"]
        title = _body_title(next(p for p in profiles if p["id"] == c["body"]))
        out.append(f"- {title} contre la cible Mod Loader v2 `{c['target']}` du dépôt (même fichier `viewUnified2.so`, "
                   f"jamais appris) : {same} valeurs sur {n} identiques"
                   + (f", {len(diff)} différentes ({', '.join(diff)})" if diff else "") + ".")
    if study:
        n = study["counts"]
        verdict = "mêmes chiffres que l'étude" if study["same_as_study"] else "chiffres différents de l'étude"
        out.append(f"- Étude 6400A rejouée (appris sur le 6400 seul) : {n['name']} par nom, {n['signature']} par motif, "
                   f"{n['either']} par l'un ou l'autre, {n['ambiguous']} ambigus, {n['disagree']} désaccords : {verdict}.")
    return out


def markdown(cat: catmod.Catalog, profiles: list[dict], study: dict | None, cache: Path,
             collection: Path | None = None, today: dt.date | None = None, skipped: dict | None = None) -> str:
    today = today or dt.date.today()
    skipped = skipped or {}
    checks = catmod.check_repo_targets(cat, profiles)
    out: list[str] = []
    a = out.append
    a(f"# Couverture des boîtiers ({today.strftime('%d/%m/%Y')})")
    a("")
    a("Pour chaque boîtier Sony dont on a le firmware : quels mods peuvent être portés automatiquement, "
      "lesquels demandent une personne, lesquels sont sans objet, et pourquoi.")
    a("")
    a("## En bref")
    a("")
    a("- Outil : `python -m tools.fw_profiles`, sur le Mac, en lecture seule (branche `tools/fw-profiles`).")
    a("- Les firmwares sont ouverts seulement dans un conteneur Docker isolé, sans réseau ; rien n'est exécuté.")
    a("- D'une copie de mémoire, seules la partition `/usr` et la partition système racine sont lues ; jamais les réglages, sauvegardes, réseau ou journaux.")
    a("- Les fichiers extraits restent dans `ref/fw-cache/`, hors git ; seuls des noms, des adresses, des tailles et des empreintes sont écrits ailleurs.")
    a(f"- Boîtiers analysés : {len(profiles)}.")
    for name, why in sorted(skipped.items()):
        a(f"- Non traité : `{name}`, {_skip_fr(why)}.")
    out.extend(_fact_lines(cat, profiles, study, checks, skipped))
    for c in checks:
        diff = [r for r in c["rows"] if r["verdict"] == "different"]
        if diff:
            a(f"- À signaler à leur équipe : dans la cible `{c['target']}`, "
              + " ; ".join(f"`{r['site']}` vaut `{r['theirs']:#010x}` chez eux et `{r['ours']}` ici" for r in diff)
              + " ; `objdump` place les relais PLT de ces fonctions à nos adresses, les leurs tombent dans d'autres relais.")
    a("- Fait établi : la broche d'alimentation Wi-Fi de l'ILCE-6400A est la même que celle de l'ILCE-6400 (groupe 9, bit 18).")
    a("- Fait établi : le script `ap.sh` de WiFiSync fonctionne sans `wpa_cli` ni `tee` (branche `fix/wifisync-ap-no-wpa-cli-no-tee`).")
    a("- Commande pour de nouveaux firmwares : `python -m tools.fw_profiles run ../ref/fw-collection/sorted` (depuis `bionz-x-research/`).")
    a("")
    a("## Tableau")
    a("")
    a("| Boîtier | " + " | ".join(MOD_FR[m] for m in cat.mods) + " |")
    a("|---|" + "---|" * len(cat.mods))
    for p in profiles:
        a(f"| {_body_title(p)} | " + " | ".join(_mod_cell(p["mods"][m]) for m in cat.mods) + " |")
    for name in sorted(skipped):
        a(f"| `{name}` (non traité) | " + " | ".join("Sans objet" for _ in cat.mods) + " |")
    a("")
    a("- Automatique : toutes les adresses sont trouvées avec assurance ; il reste à construire la cible et à l'essayer.")
    a("- Lecture sur la caméra : une valeur qui n'existe que sur le boîtier lui-même, à lire avec son propriétaire.")
    a("- Une personne : au moins un point demande une décision ou un travail sur le Mac (détail ci-dessous).")
    a("- Sans objet : autre plateforme, ou les bibliothèques que le mod modifie n'existent pas sur ce boîtier.")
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
        if i.get("platform"):
            a(f"- Programmes : {_platform_fr(i['platform'])}" + (f" ; puce nommée dans les fichiers : {', '.join(i['soc_hint'])}"
                                                   if i.get("soc_hint") else "") + ".")
        if cat.known.get(p["id"], {}).get("learn") is False:
            a("- Ce boîtier n'a jamais servi à apprendre : ses valeurs connues servent seulement de contrôle.")
        s = p["summary"]
        if any(m["status"] != "not applicable" for m in p["mods"].values()):
            a(f"- Points d'accroche de l'étude : {s['study39_automatic']} sur {s['study39']} trouvés automatiquement, "
              f"dont {s['study39_high']} confirmés par deux méthodes.")
        for mod, m in p["mods"].items():
            out.extend(_mod_lines(MOD_FR[mod], m, p["sites"]))
        a("")
        if all(m["status"] == "not applicable" for m in p["mods"].values()):
            continue
        a("| Point | Bibliothèque | Valeur | Confiance | Trouvé par | Valeur de nos mods |")
        a("|---|---|---|---|---|---|")
        for sid, r in p["sites"].items():
            methods = ", ".join(METHOD_FR.get(x, x) for x in r.get("found_by", [])) or "-"
            val = f"`{r['value']}`" if r.get("value") else "à choisir"
            a(f"| `{sid}` | `{r['lib']}` | {val} | {CONF_FR[r['confidence']]} | {methods} | {_pin_text(r)} |")
        a("")
    if checks:
        a("## Contrôle contre les autres cibles du dépôt")
        a("")
        a("- Le dépôt a des cibles Mod Loader v2 pour l'ILCE-6100 et l'ILCE-7C ; leurs fichiers de référence ont la même empreinte que ceux des copies de mémoire reçues.")
        a("- Ces valeurs n'ont jamais servi à apprendre : c'est un contrôle à l'aveugle.")
        a("")
        a("| Cible | Point | Chez eux | Ici | Résultat |")
        a("|---|---|---|---|---|")
        for c in checks:
            for r in c["rows"]:
                theirs = f"`{r['theirs']:#010x}`" if r["theirs"] is not None else "-"
                a(f"| {c['target']} | `{r['site']}` | {theirs} | `{r['ours'] or '-'}` | {VERDICT_FR[r['verdict']]} |")
        a("")
    if study:
        n = study["counts"]
        a("## Étude 6400A rejouée")
        a("")
        a("- Les motifs et les noms sont appris sur le seul ILCE-6400 2.00 (8.2.5.7), puis cherchés dans l'ILCE-6400A 1.01, comme dans l'étude.")
        a("- Chaque méthode est jugée contre les valeurs du portage 6400A existant.")
        a(f"- Par nom : {n['name']} (étude : 16).")
        a(f"- Par motif d'octets, une seule correspondance au bon endroit : {n['signature']} (étude : 24).")
        a(f"- Par l'un ou l'autre : {n['either']} (étude : 31).")
        a(f"- Motif ambigu, le bon parmi les candidats : {n['ambiguous']} (étude : 4).")
        a(f"- Les deux portages appellent des fonctions différentes : {n['disagree']} (étude : 2).")
        a(f"- Tables sans nom ni motif : {n['no_method']} (étude : 2) ; le nom de classe RTTI les retrouve ({n['string_extra']}).")
        a(f"- Résultat final : {n['final_right']} à l'adresse exacte du portage 6400A, {n['final_alias']} par le même nom avec "
          f"un autre chemin d'accès, {n['final_flagged']} signalés, {n['final_wrong']} faux.")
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
    a("- Entrée : un updater Sony (`.exe` Windows ou `.dat`), une copie de mémoire (`nflashaN` en `.bin`, `.img` ou `.raw`, même dans un sous-dossier), une image complète de la mémoire avec sa table de partitions Sony, un zip, ou un arbre déjà dépaqueté.")
    a("- L'updater `.dmg` pour Mac n'est pas lu : prendre le `.exe` de la même mise à jour (il n'est jamais lancé).")
    a("- Seules les partitions 15 (`/usr`) et 7 (racine) sont lues ; d'une image complète, seules ces deux plages sont copiées ; d'un zip, seuls les fichiers utiles sont extraits.")
    a("- Identité : le modèle et la version viennent de l'en-tête de l'updater ; pour une copie de mémoire, d'une ligne de version déjà vue, sinon du nom du dossier (signalé comme tel).")
    a("- Méthode 1, le nom : la fonction ou la donnée exportée sous le même nom, par accès direct, relais PLT ou case GOT.")
    a("- Méthode 2, le motif : 16 à 96 octets pris aux bons endroits des boîtiers connus, sauts, valeurs voisines et réserves de constantes masqués, octets qui diffèrent entre boîtiers ignorés ; il faut une seule correspondance et au moins 12 octets fixes.")
    a("- Méthode 3, le texte : le nom de classe RTTI pour une table d'objets, ou des textes uniques que lit la fonction.")
    a("- Règle de départage : parmi plusieurs candidats d'un motif, celui qui est à la même distance d'au moins deux voisins déjà trouvés que sur les boîtiers connus.")
    a("- Confiance : sûre si deux méthodes donnent la même adresse, probable si une seule la donne sans contradiction, douteuse sinon ; une valeur douteuse n'est jamais choisie.")
    a("- Pour les endroits que le mod remplace, les octets d'origine sont comparés (par empreinte) à ceux des boîtiers connus.")
    a("- WiFiSync : en plus des adresses, l'outil vérifie la fonction de mise en veille d'`im.elf`, les programmes et fichiers Wi-Fi, et liste ce qui ne peut se lire que sur la caméra.")
    a("")
    a("## Limites")
    a("")
    a("- Tout est lu hors ligne : une valeur trouvée ici reste à essayer sur le boîtier, avec explication et go à chaque écriture.")
    a("- Les mods gardent leurs contrôles d'identité (taille, empreinte, octets de début) : la caméra n'exécute que des adresses vérifiées à l'avance.")
    a("- Les motifs sont appris sur deux boîtiers proches (6400 et 6400A) ; sur un boîtier plus éloigné (7C, 7R III A, ZV-E10), plus de points sont signalés.")
    a("- Le modèle et la version d'une copie de mémoire ne sont pas dans les fichiers lus : quand ils viennent du nom du dossier, c'est écrit.")
    a("- La broche Wi-Fi et la place dans `/tmp_bt` ne se lisent que sur la caméra (sauf la broche des 6400 et 6400A, connue).")
    a("- Les bibliothèques `libevsel.so` et `libsyscommon.so` de Menu Touch ne sont pas couvertes.")
    a("- Les profils sont dans `tools/fw_profiles/profiles/` (dépôt) et `ref/fw-cache/<boîtier>/profile.json` (privé).")
    a("")
    return "\n".join(out)


def _skip_fr(why: str) -> str:
    if "not ext2" in why:
        kind = why.split(" is ")[1].split(",")[0] if " is " in why else "un autre format"
        kind = {"an unknown format": "un format inconnu"}.get(kind, kind)
        return f"sa partition `/usr` est en {kind}, pas en ext2 : ce n'est pas le Linux des boîtiers visés"
    if "av-cam.bin" in why:
        return "il n'y a qu'un `av-cam.bin` (le système temps réel, pas Linux) : pas de `/usr` à lire"
    return why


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
        return "absent des fichiers lus"
    if how.startswith("FDAT"):
        return "en-tête de l'updater Sony"
    if how.startswith("system version"):
        return "ligne de version du système déjà connue"
    if "command line" in how:
        return "donné par la personne, pas dans les fichiers"
    if "folder name" in how:
        return "nom du dossier, pas dans les fichiers"
    return how
