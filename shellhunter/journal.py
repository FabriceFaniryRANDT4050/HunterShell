"""Journalisation."""
import logging
import sys


LOG = logging.getLogger("shellhunter")


def propre(text):
    """Neutralise les caractères de contrôle venant du fichier analysé."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def log(message, depth=0, level=logging.INFO):
    LOG.log(level, "%s%s", "  " * depth, propre(message))


def setup_log(verbose, logfile):
    handlers = []
    if verbose:
        handlers.append(logging.StreamHandler(sys.stderr))
    if logfile:
        handlers.append(logging.FileHandler(logfile, encoding="utf-8"))
    for h in handlers or [logging.NullHandler()]:
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S"))
        LOG.addHandler(h)
    LOG.setLevel(logging.INFO)
    LOG.propagate = False
