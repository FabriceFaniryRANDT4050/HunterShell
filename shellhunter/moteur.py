"""Analyse d'un fichier et calcul du score."""
import hashlib
import os
import time

from .affichage import StepTracker
from .config import MAX_FILE
from .journal import log
from .outils import entropy
from .regles import DOUBLE_EXT_RX
from .scanner import Scanner
from .types_fichiers import EXPECTED, kind


def compute_final_score(findings):
    """Calcule un score pondéré en limitant l'accumulation de faibles indices sur fichiers sains."""
    if not findings:
        return 0
    strong = [f for f in findings if f["score"] >= 45]
    weak = [f for f in findings if f["score"] < 45]

    base = findings[0]["score"]
    extra = 0.25 * sum(x["score"] for x in findings[1:])
    raw_score = base + extra

    if not strong and len(weak) == 1 and weak[0]["score"] < 35:
            raw_score = min(30, raw_score)

    return min(100, int(round(raw_score)))


def analyse(path, show_steps=False, hashes=None):
    tracker = StepTracker(enabled=show_steps, total_steps=5)
    s = Scanner(tracker=tracker, hashes=hashes)
    start = time.perf_counter()
    log(f"=== Début : {path}")
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_FILE + 1)
            # Empreinte du fichier entier, même au-delà de MAX_FILE.
            condense = hashlib.sha256(data)
            for bloc in iter(lambda: f.read(1024 * 1024), b""):
                condense.update(bloc)
        s.check_hash(condense.hexdigest(), path)
        if len(data) > MAX_FILE:
            s.add("Fichier trop gros : analyse partielle", 30, path)
            data = data[:MAX_FILE]

        basename = os.path.basename(path)
        ext = os.path.splitext(basename)[1].lower().lstrip(".")
        real = kind(data, ext)
        log(f"Lu : {len(data)} octets, type={real}, entropie={entropy(data):.2f}")

        # --- ÉTAPE 0 : Vérification nom, extension & en-tête ---
        if show_steps:
            tracker.start_step(0, "Vérification nom & type de fichier")
            before = s.alerts_count()
        if DOUBLE_EXT_RX.search(basename):
            s.add("Double extension trompeuse détectée", 80, path, basename.encode("utf-8", "replace"))
        if ext in EXPECTED and data and real not in EXPECTED[ext]:
            danger = real in ("exe", "elf", "dex") or real.startswith("script") or real == "code/script"
            s.add("Extension trompeuse", 70 if danger else 25, path, f".{ext} mais contenu {real}".encode())
        if show_steps:
            tracker.finish_step(s.alerts_count() - before)

        s.scan(data, basename, ext=ext)
        found = sorted(s.findings.values(), key=lambda x: -x["score"])
        score = compute_final_score(found)
        verdict = "MALVEILLANT PROBABLE" if score >= 75 else "SUSPECT" if score >= 35 else "RIEN DÉTECTÉ"
        log(f"=== Fin : {verdict} {score}/100 , {s.items} couche(s), "
            f"{time.perf_counter() - start:.3f} s")
        return {"fichier": path, "sha256": condense.hexdigest(), "type": real, "score": score, "verdict": verdict, "alertes": found}
    except Exception:
        tracker.abort()
        raise


def files(target):
    if os.path.isfile(target):
        yield target
    for root, _, names in os.walk(target):
        for n in names:
            p = os.path.join(root, n)
            if os.path.isfile(p) and not os.path.islink(p):
                yield p
