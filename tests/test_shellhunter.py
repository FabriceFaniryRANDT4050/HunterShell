import hashlib
import os
import tempfile
import unittest
from unittest.mock import patch

from shellhunter.config import STREAM_OVERLAP
from shellhunter.moteur import analyse
from shellhunter.scanner import Scanner


class TestDetection(unittest.TestCase):
    def analyser(self, code):
        with tempfile.TemporaryDirectory() as d:
            chemin = os.path.join(d, "cas.py")
            with open(chemin, "w", encoding="utf-8") as f:
                f.write(code)
            return analyse(chemin)

    def test_commentaire_ignore(self):
        self.assertEqual(self.analyser("x = 1  # /dev/tcp/10.0.0.1/4444\n")["score"], 0)

    def test_appel_masque(self):
        r = self.analyser('import os\ngetattr(os, "sys" + "tem")("id")\n')
        self.assertGreaterEqual(r["score"], 75)

    def test_signature_detectee_a_cheval_sur_blocs(self):
        scanner = Scanner()
        signature = b"/dev/tcp/10.0.0.1/4444"
        first = b"x" * 100 + signature[:7]
        second = first[-STREAM_OVERLAP:] + signature[7:] + b"x" * 100
        scanner.scan_stream_chunk(first, "gros.bin", "inconnu", "")
        scanner.scan_stream_chunk(second, "gros.bin", "inconnu", "")
        self.assertIn("Reverse shell /dev/tcp", scanner.findings)

    def test_fichier_volumineux_scane_en_flux_et_hash_complet(self):
        with tempfile.TemporaryDirectory() as d:
            chemin = os.path.join(d, "gros.bin")
            data = b"x" * 17
            with open(chemin, "wb") as f:
                f.write(data)
            with patch("shellhunter.moteur.DEEP_SCAN_MAX", 16), \
                    patch("shellhunter.moteur.STREAM_CHUNK", 8):
                resultat = analyse(chemin)
            self.assertEqual(resultat["sha256"], hashlib.sha256(data).hexdigest())
            self.assertIn("Analyse approfondie limitée (fichier volumineux)",
                          {a["regle"] for a in resultat["alertes"]})


if __name__ == "__main__":
    unittest.main()
