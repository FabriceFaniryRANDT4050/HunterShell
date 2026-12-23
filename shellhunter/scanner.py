"""Moteur : enchaîne les analyses sur chaque couche."""
import ast
import hashlib
import logging

from .analyse_ast import AnalyseurAST, est_python, parse_python, sans_commentaires
from .config import BUDGET, MAX_DEPTH, MAX_ITEMS
from .conteneurs import AnalyseConteneurs
from .decodage import Desobfuscation
from .elf import AnalyseELF
from .journal import log
from .outils import entropy
from .pe import AnalysePE, pe_imports
from .regles import RULES, SHELLCODE
from .types_fichiers import kind


class Scanner(AnalysePE, AnalyseELF, AnalyseConteneurs, Desobfuscation):
    def __init__(self, tracker=None, hashes=None):
        self.hashes = hashes or {}
        self.findings, self.seen = {}, set()
        self.budget, self.items = BUDGET, 0
        self.tracker = tracker

    def alerts_count(self):
        return len(self.findings)

    def add(self, name, score, where, proof=b""):
        if name not in self.findings:
            text = proof[:100].decode("latin-1")
            text = "".join(c if c.isprintable() else "." for c in text)
            where = "".join(c if c.isprintable() else "?" for c in where)
            self.findings[name] = {"regle": name, "score": score, "ou": where, "preuve": text}
            log(f"ALERTE +{score} {name} dans {where} : {text}", level=logging.WARNING)

    def analyze_python(self, data, where, ext):
        """Alertes AST ; retourne les données que les autres moteurs doivent analyser."""
        python = est_python(data, where, ext)
        indices = (b"import", b"getattr", b"exec", b"eval", b"__builtins__")
        if not python and not (" > " in where and any(i in data for i in indices)):
            return data
        resultat = parse_python(data)
        if resultat is None:
            if python:
                log(f"AST impossible (syntaxe non Python 3 ou taille) : {where}")
            return data
        tree, encodage, texte = resultat
        if encodage.lower().replace("_", "-") in ("utf-7", "raw-unicode-escape", "unicode-escape", "rot13", "rot-13"):
            self.add("Python : encodage source piégé", 70, where, encodage.encode())
        analyseur = AnalyseurAST(tree)
        try:
            for name, score, node in analyseur.alertes():
                proof = ""
                if node is not None:
                    extrait = ast.get_source_segment(texte, node) or ""
                    proof = f"ligne {node.lineno} : {extrait}"
                self.add(name, score, where, proof.encode("utf-8", "replace"))
        except RecursionError:
            self.add("Analyse incomplète (limite atteinte)", 30, where)
            return data
        # Un script qui relit son propre source peut exécuter ses commentaires.
        if not python or analyseur.lit_son_source:
            return data
        epure = sans_commentaires(texte)
        return data if epure is None else epure

    def check_hash(self, empreinte, where):
        if empreinte in self.hashes:
            self.add("Empreinte SHA-256 d'un malware connu", 100, where,
                     f"{empreinte} {self.hashes[empreinte]}".strip().encode("latin-1", "replace"))

    def child(self, data, where, depth):
        if len(data) < 8 or self.budget <= 0:
            return
        self.budget -= len(data)
        self.scan_layer(data, where, depth + 1, root=False)

    def scan(self, data, where, ext=""):
        self.scan_layer(data, where, depth=0, root=True, ext=ext)

    def scan_layer(self, data, where, depth=0, root=False, ext=""):
        key = hash(data)
        if key in self.seen:
            return
        if depth > MAX_DEPTH or self.items >= MAX_ITEMS:
            self.add("Analyse incomplète (limite atteinte)", 30, where)
            return
        self.seen.add(key)
        self.items += 1
        k = kind(data, ext if root else "")
        log(f"Couche {self.items} : {where} ({k}, {len(data)} octets)", depth)

        if self.hashes:
            self.check_hash(hashlib.sha256(data).hexdigest(), where)

        data = self.analyze_python(data, where, ext if root else "")

        # --- ÉTAPE 1 : Signatures payloads & scripts multi-langages ---
        if root and self.tracker:
            self.tracker.start_step(1, "Signatures scripts & reverse shells")
            before = self.alerts_count()
        total_rules = len(RULES)
        for idx, (name, score, rx) in enumerate(RULES, 1):
            if root and self.tracker:
                self.tracker.update(idx * 100 // total_rules)
            if name.startswith("PDF") and b"%PDF" not in data[:1024] and "pdf" not in where.lower():
                continue
            if name == "API d'injection Windows (texte)" and k == "exe" and pe_imports(data) is not None:
                continue  # remplacée par la lecture de la table d'imports
            if name == "Java/Android : exécution de shell" and k == "elf":
                continue
            m = rx.search(data)
            if m:
                self.add(name, score, where, m.group(0))
        if root and self.tracker:
            self.tracker.finish_step(self.alerts_count() - before)

        # --- ÉTAPE 2 : Shellcodes, binaires PE/ELF & entropie ---
        if root and self.tracker:
            self.tracker.start_step(2, "Shellcodes, binaires PE/ELF & entropie")
            before = self.alerts_count()
        total_sc = len(SHELLCODE)
        for idx, (name, score, rx) in enumerate(SHELLCODE, 1):
            if root and self.tracker:
                self.tracker.update(idx * 60 // total_sc)
            if k in ("exe", "elf") and score <= 25 and len(data) > 65536:
                continue
            m = rx.search(data)
            if m:
                self.add(name, score, where, m.group(0).hex(" ").encode())

        if k == "exe":
            self.analyze_pe(data, where)
        elif k == "elf":
            self.analyze_elf(data, where)
        if root and self.tracker:
            self.tracker.update(80)

        self.check_local_entropy(data, where, k)
        if root and self.tracker:
            self.tracker.finish_step(self.alerts_count() - before)

        # --- ÉTAPE 3 : Déchiffrement XOR multi-clés ---
        if root and self.tracker:
            self.tracker.start_step(3, "Déchiffrement XOR (clés 1 à 4 octets)")
            before = self.alerts_count()
        if " > xor " not in where:
            self.xor(data, where, depth, track=root)
        if root and self.tracker:
            self.tracker.finish_step(self.alerts_count() - before)

        # --- ÉTAPE 4 : Structure & conteneurs (ZIP/APK/PDF/Images) ---
        if root and self.tracker:
            self.tracker.start_step(4, "Conteneurs (ZIP/APK/Office/PDF/Images)")
            before = self.alerts_count()
        self.structure(data, where, depth, k, track=root)
        if root and self.tracker:
            self.tracker.finish_step(self.alerts_count() - before)

        # --- ÉTAPE 5 : Désobfuscation récursive multi-langages ---
        if root and self.tracker:
            self.tracker.start_step(5, "Désobfuscation (Base64/Hex/Eval/AST)")
            before = self.alerts_count()
        self.decode(data, where, depth, k, track=root)
        if root and self.tracker:
            self.tracker.finish_step(self.alerts_count() - before)

    def check_local_entropy(self, data, where, k, window=512, step=256):
        """Repère un bloc chiffré/compressé isolé au milieu d'un fichier sain."""
        if len(data) < window * 2 or k in ("zip", "png", "jpg", "gif"):
            return
        high_blocks = 0
        total_blocks = 0
        for i in range(0, len(data) - window, step):
            total_blocks += 1
            if entropy(data[i:i + window]) > 7.65:
                high_blocks += 1
        if 1 <= high_blocks <= max(12, int(total_blocks * 0.15)):
            self.add("Bloc isolé à très haute entropie (payload chiffré suspect)", 45, where,
                     f"{high_blocks}/{total_blocks} blocs > 7.65".encode())
