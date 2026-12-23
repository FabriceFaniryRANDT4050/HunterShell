"""Affichage console."""
import sys
import time

from .config import AUTEUR, VERSION
from .journal import propre


COULEUR = False


TEINTES = {"rouge": "91", "vert": "92", "jaune": "93", "cyan": "96", "gris": "90", "gras": "1"}


def c(texte, *styles):
    if not COULEUR:
        return str(texte)
    return f"\033[{';'.join(TEINTES[s] for s in styles)}m{texte}\033[0m"


def teinte(score):
    return "rouge" if score >= 75 else "jaune" if score >= 35 else "vert"


def banniere():
    ligne = c("═" * 62, "cyan")
    print(ligne)
    print(c("  >_ SHELLHUNTER", "cyan", "gras") + c(f"  v{VERSION}", "gris"))
    print("  Détection statique de payloads, reverse shells et shellcodes")
    print(c(f"  Auteur : {AUTEUR}", "vert"))
    print(ligne)


def afficher(r):
    erreur = r["verdict"].startswith("ERREUR")
    col = "jaune" if erreur else teinte(r["score"])
    plein = round(r["score"] / 5)
    print(f"\n{c('┌─', col)} {c(propre(r['fichier']), 'gras')} {c('(' + r['type'] + ')', 'gris')}")
    print(f"{c('│', col)}  {c('█' * plein, col)}{c('░' * (20 - plein), 'gris')} "
          f"{r['score']:>3}/100  {c(propre(r['verdict']), col, 'gras')}")
    for a in r["alertes"]:
        print(f"{c('│', col)}  {c('●', teinte(a['score']))} {a['regle']} {c('+' + str(a['score']), 'gris')}")
        print(f"{c('│', col)}      {c('où     :', 'gris')} {a['ou']}")
        if a["preuve"]:
            print(f"{c('│', col)}      {c('preuve :', 'gris')} {c(a['preuve'], 'cyan')}")
    print(c("└" + "─" * 40, col))


def resume(results, duree):
    erreurs = sum(r["verdict"].startswith("ERREUR") for r in results)
    mal = sum(r["score"] >= 75 for r in results)
    sus = sum(35 <= r["score"] < 75 for r in results)
    print(c("\n  RÉSUMÉ", "cyan", "gras"))
    print(f"  Fichiers analysés : {len(results)}  ({duree:.2f} s)")
    print(c(f"  Malveillants probables : {mal}", "rouge"))
    print(c(f"  Suspects               : {sus}", "jaune"))
    print(c(f"  Rien détecté           : {len(results) - mal - sus - erreurs}", "vert"))
    if erreurs:
        print(c(f"  Erreurs                : {erreurs}", "jaune"))


class StepTracker:
    """Affiche l'avancement de chaque étape du scan avec validation ✔ (vert) ou ✖ (rouge)."""

    def __init__(self, enabled, total_steps=6):
        self.enabled = enabled
        self.total_steps = total_steps
        self.current_step = 0
        self.current_label = ""
        self.last_draw = 0.0
        self.active = False

    def start_step(self, step_num, label):
        if not self.enabled:
            return
        self.current_step = step_num
        self.current_label = label
        self.active = True
        self._render(0, force=True)

    def update(self, pct):
        if not self.enabled or not self.active:
            return
        self._render(min(99, max(0, int(pct))), force=False)

    def finish_step(self, alerts_count):
        if not self.enabled or not self.active:
            return
        bar = "━" * 14
        if alerts_count > 0:
            sym = c("✖", "rouge", "gras")
            status = c(f"({alerts_count} alerte{'s' if alerts_count > 1 else ''})", "rouge", "gras")
        else:
            sym = c("✔", "vert", "gras")
            status = c("(OK)", "vert")
        line = f"  {sym} [{self.current_step}/{self.total_steps}] {self.current_label:<36} [{bar}] 100% {status}"
        print(f"\r{line:<95}", file=sys.stderr, flush=True)
        self.active = False

    def abort(self):
        if self.enabled and self.active:
            print(file=sys.stderr, flush=True)
            self.active = False

    def _render(self, pct, force=False):
        now = time.perf_counter()
        if not force and (now - self.last_draw) < 0.06:
            return
        self.last_draw = now
        filled = round(pct * 14 / 100)
        bar = c("━" * filled, "cyan") + c("─" * (14 - filled), "gris")
        spin = c("↻", "cyan")
        line = f"  {spin} [{self.current_step}/{self.total_steps}] {self.current_label:<36} [{bar}] {pct:>3}%"
        print(f"\r{line:<95}", end="", file=sys.stderr, flush=True)
