import os
import tempfile
import unittest

from shellhunter.moteur import analyse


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


if __name__ == "__main__":
    unittest.main()
