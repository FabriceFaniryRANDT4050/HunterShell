"""Limites et constantes générales."""

DEEP_SCAN_MAX = 50 * 1024 * 1024  # analyse approfondie en mémoire
MAX_FILE = 200 * 1000 ** 3        # taille maximale analysée en flux (200 Go)
STREAM_CHUNK = 8 * 1024 * 1024    # mémoire de travail bornée pour les gros fichiers
STREAM_OVERLAP = 64 * 1024        # évite de manquer une signature à une frontière de bloc


MAX_UNPACK = 20 * 1024 * 1024   # taille max par élément décompressé


BUDGET = 200 * 1024 * 1024      # total décompressé max (anti zip-bomb)


MAX_DEPTH = 4                   # profondeur de récursion


MAX_ITEMS = 2000                # nombre d'éléments max par fichier


AUTEUR = "Fabrice Faniry RANDT"


VERSION = "2.5"
