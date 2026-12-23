"""Ligne de commande."""
import json
import logging
import os
import sys
import time

from . import affichage
from .affichage import afficher, banniere, c, resume
from .empreintes import charger_empreintes
from .journal import log, propre, setup_log
from .moteur import analyse, files


AIDE = """ShellHunter : détection statique de payloads, reverse shells, shellcodes et scripts malveillants.
Auteur : Fabrice Faniry RANDT
Version : 2.5 (PE imports, SHA-256, AST Python, Analyse multi-langages complète, PE/ELF, suivi par étapes temps réel)
Bibliothèque standard uniquement. Les fichiers analysés ne sont jamais exécutés.
Usage : python shellhunter.py <fichier|dossier> [--json] [--hashes=liste.txt] [-v] [--log=scan.log] [--no-color]
  -h, --help      affiche cette aide
  --no-color      désactive les couleurs
  --hashes=FICHIER liste d'empreintes SHA-256 de malwares connus
  -v              affiche les étapes détaillées (sur stderr)
  --log=FICHIER   enregistre le journal détaillé dans un fichier
"""


def main():
    for flux in (sys.stdout, sys.stderr):
        if hasattr(flux, "reconfigure"):
            flux.reconfigure(errors="replace")
    opts = sys.argv[1:]
    if "-h" in opts or "--help" in opts:
        print(AIDE)
        return
    liste_hash = next((a[9:] for a in opts if a.startswith("--hashes=")), None)
    logfile = next((a[6:] for a in opts if a.startswith("--log=")), None)
    args = [a for a in opts if a not in ("--json", "-v", "--no-color") and not a.startswith(("--log=", "--hashes="))]
    en_json = "--json" in opts
    affichage.COULEUR = (sys.stdout.isatty() and not en_json and "--no-color" not in opts
               and "NO_COLOR" not in os.environ)
    if affichage.COULEUR and os.name == "nt":
        os.system("")
    if not en_json:
        banniere()
    if not args and not en_json and sys.stdin.isatty():
        try:
            saisie = input(c("\n  shellhunter> ", "vert", "gras") + "fichier ou dossier à analyser : ")
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if saisie.strip():
            args = [saisie.strip().strip("\"'")]
    if len(args) != 1 or not os.path.exists(args[0]):
        sys.exit("Cible absente ou introuvable. Aide : python shellhunter.py --help")
    target = os.path.realpath(args[0])
    if logfile and os.path.commonpath([target, os.path.realpath(logfile)]) == target:
        sys.exit("Placez le fichier journal hors de la cible analysée.")
    setup_log("-v" in opts, logfile)
    hashes = {}
    if liste_hash is not None:
        try:
            hashes = charger_empreintes(liste_hash)
        except OSError as e:
            sys.exit(f"Liste d'empreintes illisible : {e}")
        if not hashes:
            sys.exit("Aucune empreinte SHA-256 trouvée dans la liste.")

    results, debut = [], time.perf_counter()
    liste = list(files(args[0]))
    show_steps = sys.stderr.isatty() and not en_json and "-v" not in opts
    try:
        for i, path in enumerate(liste, 1):
            if show_steps:
                print(f"\n{c(f'[{i}/{len(liste)}]', 'cyan', 'gras')} Analyse de {c(propre(os.path.basename(path)), 'gras')}")
            try:
                r = analyse(path, show_steps=show_steps, hashes=hashes)
            except Exception as e:
                log(f"Erreur sur {path} : {e}", level=logging.ERROR)
                r = {"fichier": path, "type": "?", "score": 0,
                     "verdict": f"ERREUR : {e}", "alertes": []}
            results.append(r)
            if not en_json:
                afficher(r)
    except KeyboardInterrupt:
        sys.exit("\nAnalyse interrompue : résultats incomplets.")
    if en_json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        resume(results, time.perf_counter() - debut)
    sys.exit(1 if any(r["score"] >= 35 or r["verdict"].startswith("ERREUR") for r in results) else 0)
