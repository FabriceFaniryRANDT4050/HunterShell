"""XOR et désobfuscation récursive."""
import base64
import binascii
import codecs
import re
from urllib.parse import unquote_to_bytes

from .config import MAX_UNPACK
from .outils import delta_xor, inflate
from .regles import B64, HEX, MARKERS, WIDE
from .types_fichiers import kind


class Desobfuscation:
    def xor(self, data, where, depth, track=False):
        """XOR à clé de 1 à 4 octets via invariant différentiel delta_xor."""
        found = set()
        for size in range(1, 5):
            if track and self.tracker:
                self.tracker.update((size - 1) * 25)
            if len(data) <= size:
                return
            delta = delta_xor(data, size)
            for idx, mark in enumerate(MARKERS):
                if track and self.tracker and idx % 4 == 0:
                    self.tracker.update((size - 1) * 25 + (idx * 25 // len(MARKERS)))
                if len(mark) < size + 5:
                    continue
                pos = delta.find(delta_xor(mark, size))
                if pos < 0:
                    continue
                key = bytearray(size)
                for j in range(size):
                    key[(pos + j) % size] = data[pos + j] ^ mark[j]
                key = bytes(key)
                if not any(key) or key in found or len(found) >= 5:
                    continue
                found.add(key)
                self.add("Contenu chiffré par XOR", 65, where,
                         f"clé 0x{key.hex()} -> {mark.decode()} (position {pos})".encode("latin-1"))
                plain = data[:MAX_UNPACK]
                stream = (key * (len(plain) // size + 1))[:len(plain)]
                plain = (int.from_bytes(plain, "big") ^ int.from_bytes(stream, "big")).to_bytes(len(plain), "big")
                self.child(plain, f"{where} > xor 0x{key.hex()}", depth)

    def decode(self, data, where, depth, k, track=False):
        """Désobfuscation récursive multi-langages : UTF-16, Base64, Hex, URL, chr(), inversion, ROT13, concaténations."""
        wide = b"\n".join(m[0][::2] for m in WIDE.finditer(data))
        self.child(wide, where + " > utf-16", depth)
        if track and self.tracker:
            self.tracker.update(15)

        b64_matches = list(B64.finditer(data))[:300]
        for i, m in enumerate(b64_matches):
            if track and self.tracker and b64_matches:
                self.tracker.update(15 + (i * 35 // len(b64_matches)))
            s = m[0].rstrip(b"=")
            try:
                out = base64.b64decode(s + b"=" * (-len(s) % 4), validate=True)
            except (binascii.Error, ValueError):
                continue
            printable = sum(32 <= c < 127 or c in (0, 9, 10, 13) for c in out)
            if printable > 0.85 * len(out) or kind(out) != "inconnu" or out[:2] in (b"\x1f\x8b", b"x\x9c"):
                if out[:1] == b"x":
                    out = inflate(out) or out
                self.child(out, where + " > base64", depth)

        for i, m in enumerate(HEX.finditer(data)):
            if i >= 100:
                break
            h = re.sub(rb"\\x|0x|[, ]", b"", m[0])
            self.child(binascii.unhexlify(h[:len(h) // 2 * 2]), where + " > hex", depth)
        if track and self.tracker:
            self.tracker.update(65)

        if len(re.findall(rb"%[0-9a-fA-F]{2}", data[:100000])) > 5:
            self.child(unquote_to_bytes(data), where + " > url", depth)

        # Reconstitution chr(XX) / String.fromCharCode(...) / [char]XX (PowerShell)
        chrs = re.findall(rb"(?:chr|fromCharCode)\s*\(\s*((?:\d{2,3}\s*,\s*)*\d{2,3})\s*\)", data)
        for seq in chrs[:50]:
            try:
                decoded = bytes(int(x) for x in seq.split(b",") if 0 < int(x) < 256)
                if len(decoded) >= 6:
                    self.child(decoded, where + " > chr()", depth)
            except ValueError:
                pass

        ps_chars = re.findall(rb"(?:\[char\]\s*(?:0x[0-9a-fA-F]+|\d+)\s*\+?\s*){6,}", data, re.I)
        for seq in ps_chars[:30]:
            nums = re.findall(rb"0x[0-9a-fA-F]+|\d+", seq)
            try:
                decoded = bytes(int(n, 0) for n in nums if 0 < int(n, 0) < 256)
                if len(decoded) >= 6:
                    self.child(decoded, where + " > [char]", depth)
            except ValueError:
                pass
        if track and self.tracker:
            self.tracker.update(80)

        # Détection de chaînes inversées (ex. "pct/ved/" ou "llehS.tpircSW")
        if len(data) <= MAX_UNPACK and " > inversé" not in where:
            rev = data[::-1]
            if any(m in rev for m in MARKERS):
                self.add("Payload inversé en mémoire", 65, where)
                self.child(rev, where + " > inversé", depth)

        # Détection ROT13
        if re.search(rb"rot13", data, re.I) and len(data) <= MAX_UNPACK and " > rot13" not in where:
            rot = codecs.encode(data.decode("latin-1"), "rot_13").encode("latin-1")
            self.child(rot, where + " > rot13", depth)

        # Suppression des caractères d'échappement d'obfuscation PowerShell/Batch (` et ^)
        if k not in ("exe", "elf", "zip", "png", "jpg", "gif", "pdf"):
            if data.count(b"`") >= 8:
                deobf_ps = data.replace(b"`", b"")
                if deobf_ps != data:
                    self.child(deobf_ps, where + " > anti-backtick", depth)
            if data.count(b"^") >= 8:
                deobf_bat = re.sub(rb"\^([a-zA-Z0-9./:\\|><&])", rb"\1", data)
                if deobf_bat != data:
                    self.child(deobf_bat, where + " > anti-caret", depth)

        if k not in ("exe", "elf", "zip", "png", "jpg", "gif", "pdf") and data.count(b"\\x") >= 20:
            compact = re.sub(rb"""['"][\s+.\\]*b?['"]""", b"", data)
            if compact != data:
                self.child(compact, where + " > lignes jointes", depth)

        joined = re.sub(rb"""(['"])\s*[+.]\s*\1""", b"", data)
        if joined != data and k not in ("exe", "elf", "zip", "png", "jpg", "gif", "pdf"):
            self.child(joined, where + " > concaténation", depth)
