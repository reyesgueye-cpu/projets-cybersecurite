#!/usr/bin/env python3
"""Vérificateur d'intégrité de fichiers (SHA-256), référence signée par HMAC.

Usage :
    python verificateur_integrite.py init  DOSSIER [-b reference.json]
    python verificateur_integrite.py check DOSSIER [-b reference.json]
"""
import argparse
import hashlib
import hmac
import json
import sys
from getpass import getpass
from pathlib import Path
from fnmatch import fnmatch

def empreinte(chemin: Path) -> str:
    """SHA-256 lu par blocs, pour supporter les gros fichiers."""
    h = hashlib.sha256()
    with chemin.open("rb") as f:
        while bloc := f.read(65536):
            h.update(bloc)
    return h.hexdigest()


def signer(fichiers: dict[str, str], cle: bytes) -> str:
    """HMAC-SHA256 d'une représentation stable de la référence."""
    message = json.dumps(fichiers, sort_keys=True).encode()
    return hmac.new(cle, message, hashlib.sha256).hexdigest()


def analyser(dossier: Path, exclu: Path, motifs: list[str]) -> tuple[dict[str, str], set[str]]:
    """Retourne (empreintes, fichiers illisibles). Les liens symboliques sont ignorés."""
    empreintes, illisibles = {}, set()
    for chemin in sorted(dossier.rglob("*")):
        if chemin.is_symlink() or not chemin.is_file() or chemin.resolve() == exclu:
            continue
        nom = chemin.relative_to(dossier).as_posix()
        if any(fnmatch(nom, m) for m in motifs):
            continue
        try:
            empreintes[nom] = empreinte(chemin)
        except OSError:
            illisibles.add(nom)
    return empreintes, illisibles


def main() -> int:
    p = argparse.ArgumentParser(description="Vérificateur d'intégrité de fichiers")
    p.add_argument("action", choices=["init", "check"])
    p.add_argument("dossier", type=Path)
    p.add_argument("-b", "--base", type=Path, default=Path("reference.json"))
    p.add_argument("-i", "--ignore", action="append", default=[])
    args = p.parse_args()

    if not args.dossier.is_dir():
        p.error(f"dossier introuvable : {args.dossier}")

    actuel, illisibles = analyser(args.dossier, args.base.resolve(), args.ignore)
    for nom in sorted(illisibles):
        print(f"[ILLISIBLE] {nom}")

    if args.action == "init":
        cle = getpass("Nouvelle clé : ")
        if not cle or cle != getpass("Confirme la clé : "):
            p.error("clé vide ou différente")
        contenu = {"fichiers": actuel, "signature": signer(actuel, cle.encode())}
        args.base.write_text(json.dumps(contenu, indent=2), encoding="utf-8")
        print(f"{len(actuel)} fichier(s) enregistré(s) dans {args.base}")
        return 0

    if not args.base.is_file():
        p.error("référence absente : lance d'abord 'init'")
    cle = getpass("Clé : ").encode()
    try:
        contenu = json.loads(args.base.read_text(encoding="utf-8"))
        reference = contenu["fichiers"]
        valide = hmac.compare_digest(contenu["signature"], signer(reference, cle))
    except (ValueError, KeyError, TypeError):
        valide = False
    if not valide:
        print("[ALERTE] signature invalide : mauvaise clé ou référence falsifiée")
        return 2

    ajoutes = actuel.keys() - reference.keys()
    supprimes = reference.keys() - actuel.keys() - illisibles
    modifies = {n for n in actuel.keys() & reference.keys() if actuel[n] != reference[n]}

    for titre, noms in (("AJOUTÉ", ajoutes), ("MODIFIÉ", modifies), ("SUPPRIMÉ", supprimes)):
        for nom in sorted(noms):
            print(f"[{titre}] {nom}")

    if ajoutes or modifies or supprimes or illisibles:
        return 1
    print("Aucun changement détecté.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
