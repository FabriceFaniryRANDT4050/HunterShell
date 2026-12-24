"""Moteur : enchaîne les analyses sur chaque couche."""
import ast
import hashlib
import logging
import re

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


STREAM_RULE_ANCHORS = {
    "Reverse shell /dev/tcp": (b"/dev/",),
    "Netcat avec exécution de shell": (b"nc", b"ncat", b"netcat"),
    "Reverse shell par FIFO": (b"mkfifo",),
    "Reverse shell OpenSSL chiffré": (b"mkfifo",),
    "Reverse shell Telnet": (b"telnet",),
    "Reverse shell AWK": (b"awk",),
    "Shell interactif redirigé": (b"sh",),
    "Socat avec exécution": (b"socat",),
    "Python : socket + shell": (b"socket.socket",),
    "Python : ctypes / injection mémoire": (b"ctypes.",),
    "PHP : socket + exécution": (b"fsockopen",),
    "Perl/Ruby reverse shell": (b"use", b"tcpsocket."),
    "Node.js : child_process + socket": (b"child_process",),
    "Lua : socket + os.execute": (b"socket",),
    "Go : net.Dial + os/exec": (b"net.dial",),
    "Rust : TcpStream + Command": (b"tcpstream::connect",),
    "C/C++ : socket/connect + dup2/execve": (b"connect",),
    "C#/.NET : TcpClient + Process": (b"tcpclient", b"socket"),
    "Java/Kotlin : Socket + ProcessBuilder/Runtime": (b"new", b"socketchannel.open"),
    "PowerShell TCPClient": (b"net.sockets.tcpclient",),
    "PowerShell encodé/caché": (b"powershell",),
    "Contournement AMSI PowerShell": (b"amsiutils", b"amsiinitfailed", b"amsiscanbuffer"),
    "PowerShell : réflexion mémoire": (b"system.runtime.interopservices.marshal",
                                       b"getdelegateforfunctionpointer"),
    "VBScript/JScript : WScript.Shell + exécution": (b"wscript.shell",),
    "VBScript/JScript : téléchargement XMLHTTP/ADODB": (b"adodb.stream",),
    "HTA : exécution de script embarqué": (b"<hta:application",),
    "Batch : obfuscation par variables d'environnement": (b"%",),
    "LOLBin : exécution distante (mshta/rundll32/regsvr32)": (
        b"mshta", b"rundll32", b"regsvr32", b"certutil", b"bitsadmin"),
    "Téléchargement furtif certutil/bitsadmin": (b"certutil", b"bitsadmin"),
    "Téléchargement puis exécution": (b"curl", b"wget", b"iex"),
    "Webshell PHP": (b"$_",),
    "Webshell PHP (preg_replace / create_function)": (b"preg_replace", b"create_function"),
    "Webshell PHP par variables dynamiques": (b"$_",),
    "Webshell JSP / ASPX": (b"runtime.getruntime().exec", b"processstartinfo"),
    "Exécution de code encodé": (b"base64.b64decode", b"base64_decode", b"gzinflate",
                                 b"atob", b"zlib.decompress"),
    "Macro VBA : exécution automatique + Shell/WScript": (
        b"autoopen", b"auto_open", b"document_open", b"workbook_open"),
    "Charge Meterpreter/Metasploit": (
        b"meterpreter", b"com.metasploit", b"com/metasploit", b"reflectiveloader"),
    "Java/Android : exécution de shell": (b"ljava/lang/runtime;",),
    "Chargement dynamique de code Android": (b"dexclassloader",),
    "API d'injection Windows (texte)": (b"virtualallocex",),
    "Ajout de tâche planifiée / Cron suspect": (b"schtasks", b"crontab"),
    "Désactivation défense / pare-feu": (b"set-mppreference", b"netsh"),
    "PDF : lancement de programme": (b"/launch",),
    "PDF : JavaScript": (b"/javascript", b"/js"),
    "PDF : action automatique": (b"/openaction", b"/aa"),
    "Permission Android sensible": (b"android.permission.",),
}

STREAM_SHELLCODE_ANCHORS = {
    "Shikata Ga Nai (décodeur XOR polymorphe)": (b"\xd9\x74\x24\xf4",),
    "Encodeur Metasploit call4_dword_xor": (b"\x29\xc9\x83\xe9",),
    "Encodeur alphanumérique (alpha_mixed / alpha_upper)": (b"\x89\xe5",),
    "Décodeur XOR x64": (b"\x48\x8d\x05",),
    "Décodeur XOR jmp/call/pop": (b"\xeb",),
    "GetPC call+4 (encodeur)": (b"\xe8\xff\xff\xff\xff\xc0",),
    "Amorce de shellcode Windows (block_api)": (b"\xfc\xe8", b"\xfc\x48"),
    "Shellcode Windows Bind TCP (ws2_32)": (b"\x68\x33\x32\x00\x00",),
    "Egg Hunter Windows (NtDisplayString / SEH)": (b"\x66\x81\xca",),
    "Résolution d'API par hachage ROR13": (b"\xc1\xcf\x0d", b"\x41\xc1\xc9"),
    "Shellcode Linux execve /bin/sh": (b"\x68//sh", b"\x48"),
    "Shellcode ARM/Android execve /bin/sh": (b"\x01\x30\x8f\xe2",),
    "Accès au PEB (indice faible)": (b"\x64\xa1\x30\x00\x00\x00",),
    "Traîneau NOP": (b"\x90" * 32,),
}


def _compile_stream_anchor_search(mapping):
    anchor_names = {}
    for name, anchors in mapping.items():
        for anchor in anchors:
            anchor_names.setdefault(anchor, set()).add(name)
    anchors = sorted(anchor_names, key=lambda value: (-len(value), value))
    pattern = re.compile(b"(?:" + b"|".join(re.escape(anchor) for anchor in anchors) + b")")
    by_first_byte = {}
    for anchor in anchors:
        by_first_byte.setdefault(anchor[0], []).append(anchor)
    return pattern, anchor_names, by_first_byte


STREAM_RULE_SEARCH, STREAM_RULE_NAMES, STREAM_RULES_BY_FIRST = \
    _compile_stream_anchor_search(STREAM_RULE_ANCHORS)
STREAM_SHELLCODE_SEARCH, STREAM_SHELLCODE_NAMES, STREAM_SHELLCODES_BY_FIRST = \
    _compile_stream_anchor_search(STREAM_SHELLCODE_ANCHORS)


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

    def scan_stream_chunk(self, data, where, k, ext):
        """Recherche les signatures brutes dans un bloc d'un fichier volumineux."""
        lowered = data.lower()
        candidates = set()
        for match in STREAM_RULE_SEARCH.finditer(lowered):
            for pos in range(match.start(), match.end()):
                for anchor in STREAM_RULES_BY_FIRST.get(lowered[pos], ()):
                    if lowered.startswith(anchor, pos):
                        candidates.update(STREAM_RULE_NAMES[anchor])

        for name, score, rx in RULES:
            if name in self.findings:
                continue
            if name not in candidates:
                continue
            if name.startswith("PDF") and k != "pdf" and ext != "pdf":
                continue
            if name == "Java/Android : exécution de shell" and k == "elf":
                continue
            match = rx.search(data)
            if match:
                self.add(name, score, where, match.group(0))

        candidates.clear()
        for match in STREAM_SHELLCODE_SEARCH.finditer(data):
            for pos in range(match.start(), match.end()):
                for anchor in STREAM_SHELLCODES_BY_FIRST.get(data[pos], ()):
                    if data.startswith(anchor, pos):
                        candidates.update(STREAM_SHELLCODE_NAMES[anchor])

        for name, score, rx in SHELLCODE:
            if name in self.findings:
                continue
            if name not in candidates:
                continue
            if k in ("exe", "elf") and score <= 25 and len(data) > 65536:
                continue
            match = rx.search(data)
            if match:
                self.add(name, score, where, match.group(0).hex(" ").encode())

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
