"""Liste d'empreintes SHA-256."""
import re


def charger_empreintes(chemin):
    """Une empreinte par ligne, suivie ou non d'un nom. Les lignes '#' sont ignorées."""
    empreintes = {}
    with open(chemin, encoding="utf-8-sig", errors="replace") as f:
        for ligne in f:
            if ligne.lstrip().startswith("#"):
                continue
            m = re.search(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])", ligne)
            if m:
                nom = (ligne[:m.start()] + ligne[m.end():]).strip(" \t\r\n,;*\"")
                empreintes[m[0].lower()] = nom[:80]
    return empreintes
