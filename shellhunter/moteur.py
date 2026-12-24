"""Analyse d'un fichier et calcul du score."""
import hashlib
import os
import time

from .affichage import StepTracker
from .config import DEEP_SCAN_MAX, MAX_FILE, STREAM_CHUNK, STREAM_OVERLAP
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


def _check_metadata(s, basename, path, data, ext):
    real = kind(data, ext)
    if DOUBLE_EXT_RX.search(basename):
        s.add("Double extension trompeuse détectée", 80, path, basename.encode("utf-8", "replace"))
    if ext in EXPECTED and data and real not in EXPECTED[ext]:
        danger = real in ("exe", "elf", "dex") or real.startswith("script") or real == "code/script"
        s.add("Extension trompeuse", 70 if danger else 25, path, f".{ext} mais contenu {real}".encode())
    return real


def _result(path, real, s, digest, start):
    found = sorted(s.findings.values(), key=lambda x: -x["score"])
    score = compute_final_score(found)
    verdict = "MALVEILLANT PROBABLE" if score >= 75 else "SUSPECT" if score >= 35 else "RIEN DÉTECTÉ"
    log(f"=== Fin : {verdict} {score}/100 , {s.items} couche(s), "
        f"{time.perf_counter() - start:.3f} s")
    return {"fichier": path, "sha256": digest, "type": real, "score": score,
            "verdict": verdict, "alertes": found}


def _analyse_stream(f, path, basename, ext, file_size, s, tracker, start):
    """Scanne les gros fichiers avec une mémoire bornée et calcule le hash en un passage."""
    s.add("Analyse approfondie limitée (fichier volumineux)", 30, path)
    digest = hashlib.sha256()
    real = None
    tail = b""
    scanned = 0
    read_total = 0
    next_entropy_sample = 0
    high_entropy_blocks = 0
    entropy_blocks = 0
    stream_step = False

    try:
        while True:
            block = f.read(STREAM_CHUNK)
            if not block:
                break
            digest.update(block)
            read_total += len(block)
            allowed = block[:max(0, min(len(block), MAX_FILE - scanned))]
            if not allowed:
                continue

            combined = tail + allowed
            base_offset = scanned - len(tail)
            if real is None:
                real = _check_metadata(s, basename, path, combined, ext)
                log(f"Lu en flux : {file_size} octets, type={real}")
                if tracker.enabled:
                    tracker.start_step(1, "Signatures & shellcodes (scan en flux)")
                    stream_step = True
            s.scan_stream_chunk(combined, basename, real, ext)

            if real not in ("zip", "png", "jpg", "gif"):
                while next_entropy_sample + 512 <= scanned + len(allowed):
                    sample_at = next_entropy_sample - base_offset
                    if sample_at >= 0 and entropy(combined[sample_at:sample_at + 512]) > 7.65:
                        high_entropy_blocks += 1
                    entropy_blocks += 1
                    next_entropy_sample += 64 * 1024

            scanned += len(allowed)
            tail = combined[-STREAM_OVERLAP:]
            if tracker.enabled and stream_step and file_size:
                tracker.update(min(99, read_total * 100 // file_size))

        if real is None:
            real = _check_metadata(s, basename, path, b"", ext)
        if tracker.enabled and stream_step:
            tracker.finish_step(s.alerts_count())
            stream_step = False

        if (entropy_blocks and 1 <= high_entropy_blocks <= max(12, int(entropy_blocks * 0.15))
                and real not in ("zip", "png", "jpg", "gif")):
            s.add("Bloc isolé à très haute entropie (payload chiffré suspect)", 45, path,
                  f"{high_entropy_blocks}/{entropy_blocks} échantillons > 7.65".encode())
        if file_size > MAX_FILE:
            s.add("Fichier trop gros : analyse limitée à 200 Go", 30, path)

        s.check_hash(digest.hexdigest(), path)
        return _result(path, real, s, digest.hexdigest(), start)
    except Exception:
        if stream_step:
            tracker.abort()
        raise


def analyse(path, show_steps=False, hashes=None):
    tracker = StepTracker(enabled=show_steps, total_steps=5)
    s = Scanner(tracker=tracker, hashes=hashes)
    start = time.perf_counter()
    log(f"=== Début : {path}")
    try:
        basename = os.path.basename(path)
        ext = os.path.splitext(basename)[1].lower().lstrip(".")
        file_size = os.path.getsize(path)
        with open(path, "rb") as f:
            if file_size <= DEEP_SCAN_MAX:
                data = f.read(DEEP_SCAN_MAX + 1)
                if len(data) <= DEEP_SCAN_MAX and not f.read(1):
                    digest = hashlib.sha256(data).hexdigest()
                    real = _check_metadata(s, basename, path, data, ext)
                    log(f"Lu : {len(data)} octets, type={real}, entropie={entropy(data):.2f}")

                    if show_steps:
                        tracker.start_step(0, "Vérification nom & type de fichier")
                        tracker.finish_step(s.alerts_count())
                    s.scan(data, basename, ext=ext)
                    s.check_hash(digest, path)
                    return _result(path, real, s, digest, start)
                f.seek(0)
            return _analyse_stream(f, path, basename, ext, file_size, s, tracker, start)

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
