"""Archives, PDF et images."""
import io
import re
import zipfile

from .config import MAX_ITEMS, MAX_UNPACK
from .outils import entropy, inflate
from .types_fichiers import IMAGES, kind


class AnalyseConteneurs:
    def structure(self, data, where, depth, k, track=False):
        if data.startswith(IMAGES):
            if k == "png":
                p = data.find(b"IEND")
                end = p + 8 if p >= 0 else -1
            elif k == "jpg":
                p = data.rfind(b"\xff\xd9")
                end = p + 2 if p >= 0 else -1
            else:
                p = data.rfind(b"\x3b")
                end = p + 1 if p >= 0 else -1
            tail = data[end:].strip(b"\x00\r\n ") if end > 0 else b""
            if len(tail) > 16:
                self.add("Données ajoutées après l'image", 35, where, tail)
                if kind(tail) in ("exe", "elf", "zip", "dex"):
                    self.add("Exécutable/archive caché dans une image", 75, where, tail)
                self.child(tail, where + " > fin d'image", depth)
            if re.search(rb"<\?php|<script[\s>]", data, re.I):
                self.add("Code script dans une image", 70, where)
        if track and self.tracker:
            self.tracker.update(20)

        if zipfile.is_zipfile(io.BytesIO(data)):
            self.unzip(data, where, depth, track=track)

        if k == "pdf":
            clean = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), data)
            if clean != data:
                self.child(clean, where + " > noms PDF décodés", depth)
            streams = list(re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S))
            for i, m in enumerate(streams):
                if track and self.tracker and streams:
                    self.tracker.update(20 + (i * 70 // len(streams)))
                self.child(inflate(m[1]), f"{where} > flux PDF {i}", depth)

        if data.startswith(b"\x1f\x8b"):
            self.child(inflate(data, 31), where + " > gzip", depth)

        if k in ("exe", "elf") and len(data) > 4096 and entropy(data) > 7.2:
            self.add("Binaire compressé/chiffré (packer ou installeur)", 40, where)

    def unzip(self, data, where, depth, track=False):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                entries = z.infolist()[:MAX_ITEMS]
                total_entries = max(1, len(entries))
                for idx, info in enumerate(entries, 1):
                    if track and self.tracker:
                        self.tracker.update(20 + (idx * 75 // total_entries))
                    if info.is_dir():
                        continue
                    if info.filename.lower().endswith("vbaproject.bin"):
                        self.add("Document Office avec macros VBA (vbaProject.bin)", 45, where, info.filename.encode())
                    if info.flag_bits & 1:
                        self.add("Archive chiffrée (contenu non vérifiable)", 30, where)
                        continue
                    if info.file_size > MAX_UNPACK or self.budget <= 0:
                        self.add("Analyse incomplète (limite atteinte)", 30, where)
                        continue
                    try:
                        with z.open(info) as f:
                            content = f.read(MAX_UNPACK)
                    except Exception:
                        self.add("Entrée d'archive illisible", 20, where)
                        continue
                    self.child(content, f"{where} > {info.filename}", depth)
        except Exception:
            self.add("Archive corrompue ou malformée", 25, where)
