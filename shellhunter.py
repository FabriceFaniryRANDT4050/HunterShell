#!/usr/bin/env python3
"""ShellHunter : détection statique de payloads, reverse shells, shellcodes et scripts malveillants.
Auteur : Fabrice Faniry RANDT
Version : 2.5 (PE imports, SHA-256, AST Python, Analyse multi-langages complète, PE/ELF, suivi par étapes temps réel)
Bibliothèque standard uniquement. Les fichiers analysés ne sont jamais exécutés.
Usage : python shellhunter.py <fichier|dossier> [--json] [--hashes=liste.txt] [-v] [--log=scan.log] [--no-color]
  -h, --help      affiche cette aide
  --no-color      désactive les couleurs
  --hashes=FICHIER liste d'empreintes SHA-256 de malwares connus
  -v              affiche les étapes détaillées (sur stderr)
  --log=FICHIER   enregistre le journal détaillé dans un fichier
"""
import ast
import base64
import binascii
import codecs
import hashlib
import io
import json
import logging
import math
import os
import re
import struct
import sys
import time
import tokenize
import warnings
import zipfile
import zlib
from collections import Counter
from urllib.parse import unquote_to_bytes

MAX_FILE = 50 * 1024 * 1024     # taille max lue par fichier
MAX_UNPACK = 20 * 1024 * 1024   # taille max par élément décompressé
BUDGET = 200 * 1024 * 1024      # total décompressé max (anti zip-bomb)
MAX_DEPTH = 4                   # profondeur de récursion
MAX_ITEMS = 2000                # nombre d'éléments max par fichier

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


# (nom, score, expression régulière)
RULES = [(n, s, re.compile(p, re.I)) for n, s, p in [
    # --- 1. Shells & Reverse Shells système (Bash, Zsh, Sh, Netcat, Socat, OpenSSL, Telnet, AWK) ---
    ("Reverse shell /dev/tcp", 90, rb"/dev/(tcp|udp)/[\w.$\-{}]+/[\w$]+"),
    ("Netcat avec exécution de shell", 85, rb"\bn(c|cat|etcat)\b[^\n]{0,80}\s-[a-z]*[ec]\s+['\"]?(/bin/|cmd|powershell|(ba)?sh\b)"),
    ("Reverse shell par FIFO", 90, rb"mkfifo\s+\S+.{0,120}?\|\s*(/bin/)?(ba)?sh\b.{0,120}?\b(nc|ncat|openssl)\b"),
    ("Reverse shell OpenSSL chiffré", 90, rb"mkfifo\s+\S+.{0,150}?\bopenssl\s+s_client\b.{0,100}?-connect\b"),
    ("Reverse shell Telnet", 85, rb"telnet\s+[\w.\-]+\s+\d+\s*\|\s*(/bin/)?(ba)?sh\s*\|\s*telnet"),
    ("Reverse shell AWK", 85, rb"\bawk\b.{0,120}?/inet/(tcp|udp)/\d+/[\w.\-]+/\d+"),
    ("Shell interactif redirigé", 75, rb"\b(ba|z)?sh\s+-i\s*[0-9]?>&"),
    ("Socat avec exécution", 85, rb"\bsocat\b[^\n]{0,120}\bexec:"),

    # --- 2. Langages interprétés & Web (Python, PHP, Perl, Ruby, Node.js, Lua) ---
    ("Python : socket + shell", 85, rb"socket\.socket\(.{0,400}?(os\.dup2|pty\.spawn|subprocess\.(call|Popen|run))"),
    ("Python : ctypes / injection mémoire", 80, rb"ctypes\.(windll|cdll|CDLL).{0,300}?(VirtualAlloc|RtlMoveMemory|CreateThread|mmap)"),
    ("PHP : socket + exécution", 85, rb"fsockopen\s*\(.{0,300}?\b(exec|shell_exec|system|passthru|proc_open)\s*\("),
    ("Perl/Ruby reverse shell", 80, rb"(use\s+Socket.{0,300}?exec\s*\(?\s*['\"]/bin/|TCPSocket\.(new|open).{0,200}?(exec|/bin/))"),
    ("Node.js : child_process + socket", 85, rb"require\s*\(\s*['\"]child_process['\"]\s*\).{0,300}?require\s*\(\s*['\"]net['\"]\s*\)"),
    ("Lua : socket + os.execute", 80, rb"require\s*\(\s*['\"]socket['\"]\s*\).{0,250}?os\.execute"),

    # --- 3. Langages compilés & modernes (Go, Rust, C/C++, C#, Java/Kotlin, Swift) ---
    ("Go : net.Dial + os/exec", 85, rb"net\.Dial\s*\(.{0,400}?exec\.Command\s*\("),
    ("Rust : TcpStream + Command", 85, rb"TcpStream::connect.{0,400}?(Command::new|AsRawFd|from_raw_fd)"),
    ("C/C++ : socket/connect + dup2/execve", 85, rb"\bconnect\s*\(.{0,500}?\bdup2\s*\(.{0,300}?\b(execve|execl|system|CreateProcess)\s*\("),
    ("C#/.NET : TcpClient + Process", 85, rb"(TcpClient|Socket)\s*\(.{0,500}?(ProcessStartInfo|Process\.Start)"),
    ("Java/Kotlin : Socket + ProcessBuilder/Runtime", 85, rb"(new\s+Socket|SocketChannel\.open).{0,500}?(ProcessBuilder|Runtime\.getRuntime\(\)\.exec)"),

    # --- 4. Scripts Windows : PowerShell, VBScript, JScript, Batch, WMI, HTA ---
    ("PowerShell TCPClient", 80, rb"Net\.Sockets\.TCPClient"),
    ("PowerShell encodé/caché", 65, rb"powershell(\.exe)?[^\n]{0,100}\s-(enc|encodedcommand|e|w\s+hidden|windowstyle\s+hidden)\b"),
    ("Contournement AMSI PowerShell", 85, rb"AmsiUtils|amsiInitFailed|AmsiScanBuffer"),
    ("PowerShell : réflexion mémoire", 75, rb"System\.Runtime\.InteropServices\.Marshal|GetDelegateForFunctionPointer"),
    ("VBScript/JScript : WScript.Shell + exécution", 80, rb"(CreateObject|new\s+ActiveXObject)\s*\(\s*['\"]WScript\.Shell['\"]\s*\).{0,250}?\.(Run|Exec)\b"),
    ("VBScript/JScript : téléchargement XMLHTTP/ADODB", 80, rb"(MSXML2\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest).{0,300}?ADODB\.Stream"),
    ("HTA : exécution de script embarqué", 75, rb"<HTA:APPLICATION[\s\S]{0,600}?(WScript\.Shell|powershell|cmd\.exe)"),
    ("Batch : obfuscation par variables d'environnement", 65, rb"(%[a-zA-Z0-9_]+:~-?\d+,-?\d+%){4,}"),
    ("LOLBin : exécution distante (mshta/rundll32/regsvr32)", 80,
     rb"\b(mshta|rundll32|regsvr32|certutil|bitsadmin)(\.exe)?\b[^\n]{0,120}?(http|https|javascript:|vbscript:|scrobj\.dll)"),
    ("Téléchargement furtif certutil/bitsadmin", 75, rb"\b(certutil\s+-urlcache\s+-split\s+-f|bitsadmin\s+/transfer)\b"),
    ("Téléchargement puis exécution", 70, rb"(curl|wget)\s[^\n|;]{0,200}\|\s*(sudo\s+)?(ba)?sh\b|IEX\s*\(.{0,100}?DownloadString"),

    # --- 5. Webshells & Macros Office (VBA) ---
    ("Webshell PHP", 85, rb"\b(eval|assert|system|exec|shell_exec|passthru)\s*\(\s*(base64_decode\s*\()?\s*\$_(GET|POST|REQUEST|COOKIE)"),
    ("Webshell PHP (preg_replace / create_function)", 85, rb"\b(preg_replace\s*\(\s*['\"].*?/e['\"]|create_function\s*\()"),
    ("Webshell PHP par variables dynamiques", 75, rb"\$[a-zA-Z_]\w*\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)"),
    ("Webshell JSP / ASPX", 85, rb"Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter|ProcessStartInfo.{0,200}?Request\["),
    ("Exécution de code encodé", 60, rb"(eval|exec)\s*\(\s*(base64\.b64decode|base64_decode|gzinflate|atob|zlib\.decompress)"),
    ("Macro VBA : exécution automatique + Shell/WScript", 85,
     rb"\b(AutoOpen|Auto_Open|Document_Open|Workbook_Open)\b[\s\S]{0,800}?\b(Shell|WScript\.Shell|CreateObject|powershell|cmd\.exe)\b"),

    # --- 6. Frameworks C2, Mobile, PDF & Post-exploitation ---
    ("Charge Meterpreter/Metasploit", 90, rb"meterpreter|com[./]metasploit[./]stage|ReflectiveLoader"),
    ("Java/Android : exécution de shell", 45, rb"Ljava/lang/Runtime;.{0,2000}?/system/bin/sh"),
    ("Chargement dynamique de code Android", 25, rb"DexClassLoader"),
    ("API d'injection Windows (texte)", 60, rb"VirtualAllocEx.{0,3000}?(WriteProcessMemory|CreateRemoteThread)"),
    ("Ajout de tâche planifiée / Cron suspect", 65, rb"(\bschtasks\s+/create\b|\bcrontab\b.{0,80}?(curl|wget|/dev/tcp))"),
    ("Désactivation défense / pare-feu", 75, rb"(Set-MpPreference\s+-DisableRealtimeMonitoring|netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off)"),
    ("PDF : lancement de programme", 70, rb"/Launch\b"),
    ("PDF : JavaScript", 35, rb"/(JavaScript|JS)\b\s*[(<\d]"),
    ("PDF : action automatique", 15, rb"/(OpenAction|AA)\b"),
    ("Permission Android sensible", 15, rb"android\.permission\.(SEND_SMS|READ_SMS|RECORD_AUDIO|BIND_ACCESSIBILITY_SERVICE|REQUEST_INSTALL_PACKAGES)"),
]]

# Structures de shellcode (octets bruts : casse stricte)
SHELLCODE = [(n, s, re.compile(p)) for n, s, p in [
    ("Shikata Ga Nai (décodeur XOR polymorphe)", 85,
     rb"\xd9\x74\x24\xf4(?=[\s\S]{0,20}?[\x58-\x5f])(?=[\s\S]{0,32}?\x31[\x40-\x7f])"),
    ("Encodeur Metasploit call4_dword_xor", 80,
     rb"\x29\xc9\x83\xe9[\x00-\xff]\xe8\xff\xff\xff\xff\xc0\x5e\x81\x76\x0e"),
    ("Encodeur alphanumérique (alpha_mixed / alpha_upper)", 70,
     rb"\x89\xe5\xd9\xee\xd9\x75\xf4\x58\x50\x59\x49\x49"),
    ("Décodeur XOR x64", 80, rb"\x48\x8d\x05\xef\xff\xff\xff[\s\S]{0,4}?\x48\x31"),
    ("Décodeur XOR jmp/call/pop", 75,
     rb"\xeb[\x08-\x30][\x58-\x5f][\s\S]{0,12}?[\x30\x31\x80][\s\S]{1,6}?\xe2[\x80-\xff][\s\S]{0,8}?\xe8[\s\S]\xff\xff\xff"),
    ("GetPC call+4 (encodeur)", 60, rb"\xe8\xff\xff\xff\xff\xc0"),
    ("Amorce de shellcode Windows (block_api)", 85,
     rb"\xfc\xe8[\x82\x89\x8f]\x00\x00\x00|\xfc\x48\x83\xe4\xf0\xe8"),
    ("Shellcode Windows Bind TCP (ws2_32)", 80, rb"\x68\x33\x32\x00\x00\x68\x77\x73\x32\x5f"),
    ("Egg Hunter Windows (NtDisplayString / SEH)", 75, rb"\x66\x81\xca\xff\x0f\x42\x52\x6a\x02\x58\xcd\x2e"),
    ("Résolution d'API par hachage ROR13", 70, rb"\xc1\xcf\x0d\x01\xc7|\x41\xc1\xc9\x0d\x41\x01\xc1"),
    ("Shellcode Linux execve /bin/sh", 80, rb"\x68//sh\x68/bin|\x48[\xb8-\xbf]/bin/(/sh|sh\x00)(?=[\s\S]{0,32}?\x0f\x05)"),
    ("Shellcode ARM/Android execve /bin/sh", 80, rb"\x01\x30\x8f\xe2\x13\xff\x2f\xe1.{0,32}?\x0b\x27\x01\xdf"),
    ("Accès au PEB (indice faible)", 20, rb"\x64\xa1\x30\x00\x00\x00"),
    ("Traîneau NOP", 25, rb"\x90{32,}"),
]]

# Textes connus recherchés sous un chiffrement XOR ou inversé
MARKERS = [
    b"This program cannot be run", b"/dev/tcp/", b"/system/bin/sh", b"/bin/sh -i",
    b"cmd.exe /c", b"powershell -", b"socket.socket", b"meterpreter",
    b"VirtualAlloc", b"CreateRemoteThread", b"WSAStartup",
    b"Invoke-Expression", b"DownloadString", b"FromBase64String",
    b"amsiInitFailed", b"WScript.Shell", b"cmd.exe", b"/bin/bash",
    b"shell_exec", b"passthru", b"DexClassLoader", b"ProcessStartInfo",
    b"exec.Command", b"TcpStream::connect", b"ADODB.Stream"
]

PE_DANGEROUS_IMPORTS = {
    b"VirtualAllocEx": 25,
    b"WriteProcessMemory": 25,
    b"CreateRemoteThread": 30,
    b"NtUnmapViewOfSection": 30,
    b"QueueUserAPC": 20,
    b"SetThreadContext": 20,
    b"URLDownloadToFileA": 25,
    b"URLDownloadToFileW": 25,
    b"WinExec": 20,
    b"IsDebuggerPresent": 10,
    b"CheckRemoteDebuggerPresent": 15,
}

ELF_DANGEROUS_SYMBOLS = {
    b"memfd_create": 30,
    b"ptrace": 25,
    b"execve": 15,
    b"mprotect": 15,
    b"LD_PRELOAD": 25,
}

PACKER_SECTIONS = (b"UPX", b".vmp", b".aspack", b".adata", b".nsp", b".enigma", b".themida", b".mpress")

DOUBLE_EXT_RX = re.compile(
    r"\.(pdf|jpg|jpeg|png|gif|docx?|xlsx?|pptx?|txt)\.(exe|bat|cmd|vbs|ps1|js|scr|apk|sh|elf|com|pif|hta|jar)$",
    re.I
)

# Extensions de scripts et langages reconnues pour la détection contextuelle
SCRIPT_EXTENSIONS = {
    "py": "script Python",
    "sh": "script Shell",
    "bash": "script Bash",
    "zsh": "script Zsh",
    "ps1": "script PowerShell",
    "psm1": "module PowerShell",
    "bat": "script Batch",
    "cmd": "script Batch",
    "vbs": "script VBScript",
    "vbe": "script VBScript encodé",
    "js": "script JavaScript",
    "jse": "script JScript encodé",
    "hta": "application HTML (HTA)",
    "php": "script PHP",
    "phtml": "script PHP",
    "pl": "script Perl",
    "rb": "script Ruby",
    "lua": "script Lua",
    "go": "code source Go",
    "rs": "code source Rust",
    "c": "code source C",
    "cpp": "code source C++",
    "cs": "code source C#",
    "java": "code source Java",
    "kt": "code source Kotlin",
    "sql": "script SQL",
}

B64 = re.compile(rb"[A-Za-z0-9+/]{24,}={0,2}")
HEX = re.compile(rb"(?:(?:\\x|0x)?[0-9a-fA-F]{2}[, ]?){20,}")
WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
IMAGES = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8")
MAGIC = {
    b"MZ": "exe",
    b"\x7fELF": "elf",
    b"%PDF": "pdf",
    b"PK\x03\x04": "zip",
    b"\x89PNG": "png",
    b"\xff\xd8\xff": "jpg",
    b"GIF8": "gif",
    b"dex\n": "dex",
    b"\x4c\x00\x00\x00\x01\x14\x02\x00": "lnk",
    b"#!": "script",
    b"<?php": "script",
    b"<?=": "script",
}
EXPECTED = {
    "png": {"png"}, "jpg": {"jpg"}, "jpeg": {"jpg"}, "gif": {"gif"},
    "pdf": {"pdf"}, "apk": {"zip"}, "zip": {"zip"}, "docx": {"zip"},
    "xlsx": {"zip"}, "pptx": {"zip"}, "jar": {"zip"}, "exe": {"exe"}, "dll": {"exe"},
    "lnk": {"lnk"},
}


def kind(data, ext=""):
    stripped = data.lstrip()
    for k, v in MAGIC.items():
        if data.startswith(k) or (k in (b"#!", b"<?php", b"<?=") and stripped.startswith(k)):
            return v
    if ext in SCRIPT_EXTENSIONS:
        return SCRIPT_EXTENSIONS[ext]
    # Détection heuristique de code source/script texte sans extension
    head = stripped[:2048]
    if head and all(32 <= b < 127 or b in (9, 10, 13) or b >= 128 for b in head):
        if re.search(rb"\b(import\s+\w+|#include\s*<|package\s+\w+|using\s+System|function\s+\w+|def\s+\w+\s*\(|Sub\s+\w+|Set\s+\w+\s*=\s*CreateObject)", head):
            return "code/script"
    return "inconnu"


def entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def inflate(raw, wbits=15):
    """Décompression bornée : ne dépasse jamais MAX_UNPACK."""
    try:
        return zlib.decompressobj(wbits).decompress(raw, MAX_UNPACK)
    except zlib.error:
        return b""


def delta_xor(data, size):
    n = len(data) - size
    return (int.from_bytes(data[:n], "big") ^ int.from_bytes(data[size:], "big")).to_bytes(n, "big")


# --- Analyse AST des sources Python (le code analysé n'est jamais exécuté) ---
AST_MAX = 2 * 1024 * 1024
MODULES_SENSIBLES = {"os", "posix", "nt", "subprocess", "socket", "pty", "ctypes", "builtins", "marshal"}
EXECUTION = {f"{m}.{f}" for m in ("os", "posix", "nt") for f in (
    "system", "popen", "execl", "execle", "execlp", "execv", "execve", "execvp", "spawnl", "spawnv")}
EXECUTION |= {"subprocess." + f for f in ("run", "call", "Popen", "check_call", "check_output", "getoutput")}
EXECUTION |= {"pty.spawn"}
DECODEURS = {"base64.b64decode", "base64.b32decode", "base64.b85decode", "base64.a85decode",
             "binascii.unhexlify", "bytes.fromhex", "codecs.decode", "zlib.decompress",
             "gzip.decompress", "lzma.decompress", "bz2.decompress", "marshal.loads"}


def est_python(data, where, ext):
    if ext in ("py", "pyw") or where.lower().endswith((".py", ".pyw")):
        return True
    return data.startswith(b"#!") and b"python" in data.split(b"\n", 1)[0]


def parse_python(data):
    """Retourne (arbre, encodage, texte décodé) ou None si ce n'est pas du Python 3 valide."""
    if len(data) > AST_MAX:
        return None
    try:
        encodage = tokenize.detect_encoding(io.BytesIO(data).readline)[0]
        texte = data.decode(encodage).replace("\r\n", "\n").replace("\r", "\n")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(texte), encodage, texte
    except (SyntaxError, ValueError, LookupError, RecursionError, MemoryError):
        return None


def sans_commentaires(texte):
    """Efface les seuls vrais commentaires : un '#' dans une chaîne est conservé."""
    lignes = texte.split("\n")
    try:
        for tok in tokenize.generate_tokens(io.StringIO(texte).readline):
            if tok.type == tokenize.COMMENT:
                ligne, col = tok.start
                lignes[ligne - 1] = lignes[ligne - 1][:col].rstrip()
    except (tokenize.TokenError, SyntaxError):
        return None
    return "\n".join(lignes).encode("utf-8", "replace")


class AnalyseurAST:
    def __init__(self, tree):
        self.nodes = list(ast.walk(tree))
        self.alias, self.consts = {}, {}
        self.lit_son_source = False
        self._collecter()

    def _collecter(self):
        affectations, ecritures = [], Counter()
        for n in self.nodes:
            if isinstance(n, ast.Import):
                for a in n.names:
                    nom = a.asname or a.name.split(".")[0]
                    self.alias[nom] = a.name if a.asname else nom
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    self.alias[a.asname or a.name] = f"{n.module}.{a.name}"
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                ecritures[n.id] += 1
            elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                affectations.append((n.lineno, n.col_offset, n.targets[0].id, n.value))
        for _, _, nom, valeur in sorted(affectations, key=lambda x: x[:2]):
            cible = self.qual(valeur)
            if cible:
                self.alias[nom] = cible
            # Une variable réaffectée n'a pas de valeur sûre : on ne la devine pas.
            if ecritures[nom] == 1:
                texte = self.texte(valeur)
                if texte is not None:
                    self.consts[nom] = texte

    def texte(self, n, prof=0):
        """Reconstitue une chaîne constante (concaténation, chr, join, inversion, hex, base64)."""
        if prof > 12:
            return None
        p = prof + 1
        if isinstance(n, ast.Constant):
            if isinstance(n.value, bytes):
                return n.value[:4096].decode("latin-1")
            return n.value[:4096] if isinstance(n.value, str) else None
        if isinstance(n, ast.Name):
            return self.consts.get(n.id)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            a, b = self.texte(n.left, p), self.texte(n.right, p)
            return (a + b)[:4096] if a is not None and b is not None else None
        if isinstance(n, ast.JoinedStr):
            parts = [self.texte(v.value if isinstance(v, ast.FormattedValue) else v, p) for v in n.values]
            return None if None in parts else "".join(parts)[:4096]
        if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice):
            s, pas = self.texte(n.value, p), n.slice.step
            inverse = (isinstance(pas, ast.UnaryOp) and isinstance(pas.op, ast.USub)
                       and isinstance(pas.operand, ast.Constant) and pas.operand.value == 1)
            if s is not None and inverse and not n.slice.lower and not n.slice.upper:
                return s[::-1]
            return None
        if not isinstance(n, ast.Call):
            return None
        f = n.func
        arg = n.args[0] if n.args else None
        if isinstance(f, ast.Name) and f.id == "chr" and isinstance(arg, ast.Constant):
            v = arg.value
            return chr(v) if isinstance(v, int) and 0 <= v < 0x110000 else None
        if isinstance(f, ast.Attribute):
            if f.attr == "join" and isinstance(arg, (ast.List, ast.Tuple)):
                sep = self.texte(f.value, p)
                parts = [self.texte(e, p) for e in arg.elts[:500]]
                return None if sep is None or None in parts else sep.join(parts)[:4096]
            if f.attr == "decode" and self.qual(f.value, p) != "codecs":
                return self.texte(f.value, p)
        if arg is None:
            return None
        nom, s = self.qual(f, p), self.texte(arg, p)
        if s is None:
            return None
        try:
            if nom == "base64.b64decode":
                return base64.b64decode(s).decode("latin-1")
            if nom in ("bytes.fromhex", "binascii.unhexlify"):
                return bytes.fromhex(s).decode("latin-1")
            if nom == "codecs.decode" and len(n.args) > 1 and self.texte(n.args[1], p) in ("rot13", "rot_13"):
                return codecs.encode(s, "rot_13")
        except (ValueError, TypeError):
            return None
        return None

    def qual(self, n, prof=0):
        """Nom réel d'une expression, alias et accès indirects compris ("os.system", "eval"...)."""
        if prof > 12:
            return None
        p = prof + 1
        nom = None
        if isinstance(n, ast.Name):
            nom = self.alias.get(n.id, n.id)
        elif isinstance(n, ast.Attribute):
            base = self.qual(n.value, p)
            nom = f"{base}.{n.attr}" if base else None
        elif isinstance(n, ast.Subscript):
            cle = self.texte(n.slice, p)
            base = self.qual(n.value, p)
            if isinstance(n.value, ast.Call) and self.qual(n.value.func, p) in ("globals", "locals", "vars"):
                base = self.qual(n.value.args[0], p) if n.value.args else "espace_global"
            if cle and base:
                if base == "espace_global":
                    nom = cle
                elif base == "sys.modules":
                    nom = cle
                elif base == "builtins" or base.endswith(".__dict__"):
                    nom = f"{base.removesuffix('.__dict__')}.{cle}"
        elif isinstance(n, ast.Call) and n.args:
            f = self.qual(n.func, p)
            if f in ("__import__", "importlib.import_module"):
                nom = self.texte(n.args[0], p)
            elif f == "getattr" and len(n.args) > 1:
                base, attr = self.qual(n.args[0], p), self.texte(n.args[1], p)
                nom = f"{base}.{attr}" if base and attr else None
        if not nom:
            return None
        nom = nom.replace("__builtins__", "builtins")[:200]
        return nom.removeprefix("builtins.") if nom != "builtins" else nom

    def alertes(self):
        """Génère (règle, score, noeud)."""
        appels = set()
        for n in self.nodes:
            if isinstance(n, ast.Attribute) and n.attr == "__subclasses__":
                yield "AST : évasion par __subclasses__()", 45, n
            if isinstance(n, ast.Subscript):
                base = self.qual(n.value)
                if base in ("builtins", "builtins.__dict__") and self.qual(n) in ("eval", "exec", "__import__"):
                    yield "AST : accès indirect à eval/exec/__import__", 75, n
            if not isinstance(n, ast.Call):
                continue
            nom = self.qual(n.func)
            appels.add(nom)
            arg = n.args[0] if n.args else None

            if nom == "getattr" and len(n.args) > 1:
                base, attr = self.qual(arg), self.texte(n.args[1])
                direct = isinstance(n.args[1], ast.Constant)
                if base == "builtins" and attr is None:
                    yield "AST : getattr(__builtins__) avec nom calculé", 70, n
                elif base == "builtins" and attr in ("eval", "exec", "__import__", "compile"):
                    yield "AST : accès indirect à eval/exec/__import__", 75, n
                elif base in MODULES_SENSIBLES and attr is None:
                    yield "AST : getattr sur module sensible avec nom calculé", 55, n
                elif f"{base}.{attr}" in EXECUTION and not direct:
                    yield "AST : fonction d'exécution au nom masqué", 80, n

            if nom in ("__import__", "importlib.import_module") and arg is not None:
                module = self.texte(arg)
                if module is None:
                    yield "AST : import dynamique au nom calculé", 25, n
                elif module.split(".")[0] in MODULES_SENSIBLES:
                    if isinstance(arg, ast.Constant):
                        yield "AST : import caché d'un module sensible", 45, n
                    else:
                        yield "AST : import d'un module au nom masqué", 75, n

            if nom in ("eval", "exec") and arg is not None and not isinstance(arg, ast.Constant):
                decode = any(isinstance(x, ast.Call) and (
                    self.qual(x.func) in DECODEURS
                    or isinstance(x.func, ast.Attribute) and x.func.attr in ("b64decode", "fromhex", "decompress"))
                    for x in ast.walk(arg))
                if decode or self.texte(arg) is not None:
                    yield "AST : exécution de code décodé ou masqué", 80, n
                else:
                    yield "AST : eval/exec sur une valeur dynamique", 30, n

            if nom in ("open", "io.open", "inspect.getsource", "linecache.getline") or (
                    isinstance(n.func, ast.Attribute) and n.func.attr in ("read_text", "read_bytes")):
                if nom == "inspect.getsource" or any(
                        isinstance(x, ast.Name) and x.id == "__file__"
                        or isinstance(x, ast.Attribute) and self.qual(x) == "sys.argv"
                        for x in ast.walk(n)):
                    self.lit_son_source = True

        if {"socket.socket", "os.dup2"} <= appels and appels & EXECUTION:
            yield "AST : reverse shell (socket + dup2 + exécution)", 90, None


def pe_imports(data):
    """Fonctions importées (tables normale et différée).
    None : en-tête PE invalide. (noms, False) : table illisible ou tronquée."""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\x00\x00":
            return None
        nb_sections = struct.unpack_from("<H", data, pe + 6)[0]
        taille_opt = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic not in (0x10B, 0x20B) or not 0 < nb_sections <= 96:
            return None
        pe64 = magic == 0x20B
        base = struct.unpack_from("<Q" if pe64 else "<I", data, opt + (24 if pe64 else 28))[0]
        rep_dir = opt + (112 if pe64 else 96)
        nb_dir = struct.unpack_from("<I", data, rep_dir - 4)[0]
        sections = [struct.unpack_from("<IIII", data, opt + taille_opt + i * 40 + 8)
                    for i in range(nb_sections)]
    except struct.error:
        return None

    def offset(rva):
        for vsize, vaddr, rsize, rptr in sections:
            if vaddr <= rva < vaddr + max(vsize, rsize):
                return rptr + rva - vaddr if rva - vaddr < rsize else None
        return rva if rva < min((s[1] for s in sections), default=0) else None

    noms, complet = set(), True
    pas, ordinal, fmt = (8, 1 << 63, "<Q") if pe64 else (4, 1 << 31, "<I")
    restant = 20000  # borne globale contre les tables piégées

    for index, taille in ((1, 20), (13, 32)):
        if index >= nb_dir:
            continue
        try:
            table = struct.unpack_from("<I", data, rep_dir + index * 8)[0]
            if not table:
                continue
            pos = offset(table)
            for i in range(512):
                champs = struct.unpack_from("<5I" if index == 1 else "<8I", data, pos + i * taille)
                if index == 1:
                    nom_dll, thunks, ajust = champs[3], champs[0] or champs[4], 0
                else:
                    nom_dll, thunks = champs[1], champs[4]
                    ajust = 0 if champs[0] & 1 else base  # ancien format : adresses absolues
                    if thunks:
                        thunks -= ajust
                if not nom_dll or not thunks:
                    break
                t = offset(thunks)
                while restant > 0:
                    v = struct.unpack_from(fmt, data, t)[0]
                    if not v:
                        break
                    restant -= 1
                    t += pas
                    if v & ordinal:
                        continue
                    n = offset(v - ajust)
                    fin = data.find(b"\x00", n + 2, n + 258)
                    if fin < 0:
                        complet = False
                        continue
                    noms.add(data[n + 2:fin])
                if restant <= 0:
                    return noms, False
        except (struct.error, TypeError):
            complet = False
    return noms, complet


class StepTracker:
    """Affiche l'avancement de chaque étape du scan avec validation ✔ (vert) ou ✖ (rouge)."""

    def __init__(self, enabled, total_steps=6):
        self.enabled = enabled
        self.total_steps = total_steps
        self.current_step = 0
        self.current_label = ""
        self.last_draw = 0.0
        self.active = False

    def start_step(self, step_num, label):
        if not self.enabled:
            return
        self.current_step = step_num
        self.current_label = label
        self.active = True
        self._render(0, force=True)

    def update(self, pct):
        if not self.enabled or not self.active:
            return
        self._render(min(99, max(0, int(pct))), force=False)

    def finish_step(self, alerts_count):
        if not self.enabled or not self.active:
            return
        bar = "━" * 14
        if alerts_count > 0:
            sym = c("✖", "rouge", "gras")
            status = c(f"({alerts_count} alerte{'s' if alerts_count > 1 else ''})", "rouge", "gras")
        else:
            sym = c("✔", "vert", "gras")
            status = c("(OK)", "vert")
        line = f"  {sym} [{self.current_step}/{self.total_steps}] {self.current_label:<36} [{bar}] 100% {status}"
        print(f"\r{line:<95}", file=sys.stderr, flush=True)
        self.active = False

    def abort(self):
        if self.enabled and self.active:
            print(file=sys.stderr, flush=True)
            self.active = False

    def _render(self, pct, force=False):
        now = time.perf_counter()
        if not force and (now - self.last_draw) < 0.06:
            return
        self.last_draw = now
        filled = round(pct * 14 / 100)
        bar = c("━" * filled, "cyan") + c("─" * (14 - filled), "gris")
        spin = c("↻", "cyan")
        line = f"  {spin} [{self.current_step}/{self.total_steps}] {self.current_label:<36} [{bar}] {pct:>3}%"
        print(f"\r{line:<95}", end="", file=sys.stderr, flush=True)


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


class Scanner:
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

    def analyze_pe(self, data, where):
        """Analyse statique native des en-têtes PE (sections anormales, RWX, imports)."""
        if len(data) < 64:
            return
        try:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
                return
            _, num_sections, _, _, _, opt_header_size, _ = struct.unpack_from(
                "<HHIIIHH", data, e_lfanew + 4
            )
            sec_offset = e_lfanew + 24 + opt_header_size
            if num_sections == 0 or num_sections > 96 or sec_offset + num_sections * 40 > len(data):
                self.add("PE : table des sections corrompue ou anormale", 45, where)
                return

            rwx_sections = []
            packed_sections = []
            for i in range(num_sections):
                off = sec_offset + i * 40
                raw_name = data[off:off + 8].rstrip(b"\x00")
                virt_size, _, raw_size, raw_ptr, _, _, _, _, sec_chars = struct.unpack_from(
                    "<IIIIIIHHI", data, off + 8
                )
                is_exec = bool(sec_chars & 0x20000000)
                is_write = bool(sec_chars & 0x80000000)
                if is_exec and is_write:
                    rwx_sections.append(raw_name.decode("latin-1", "replace") or f"#{i}")

                if any(raw_name.upper().startswith(p) for p in PACKER_SECTIONS):
                    packed_sections.append(raw_name.decode("latin-1", "replace"))

                if raw_size == 0 and virt_size > 8192 and is_exec:
                    self.add("PE : section exécutable vide sur disque (unpacking mémoire)", 55, where, raw_name)

                if raw_size > 2048 and raw_ptr + raw_size <= len(data):
                    sec_ent = entropy(data[raw_ptr:raw_ptr + raw_size])
                    if sec_ent > 7.5:
                        self.add("PE : section à très haute entropie (chiffrement/packing)", 40, where,
                                 f"{raw_name.decode('latin-1', 'replace')} (H={sec_ent:.2f})".encode())

            if packed_sections:
                self.add("PE : signature de packer détectée", 40, where, ", ".join(packed_sections).encode())
            if rwx_sections:
                self.add("PE : section mémoire à la fois inscriptible et exécutable (RWX)", 55, where,
                         ", ".join(rwx_sections).encode())

            imports = pe_imports(data)
            if imports is None:
                return
            noms, complet = imports
            if not complet:
                self.add("PE : table d'imports illisible ou anormale", 40, where)
            importees = [a for a in PE_DANGEROUS_IMPORTS if a in noms]
            points = sum(PE_DANGEROUS_IMPORTS[a] for a in importees)
            if len(importees) >= 2 and points >= 45:
                self.add("PE : combinaison d'APIs d'injection/évasion importées", min(80, points), where,
                         b", ".join(importees[:6]))
            # Noms présents mais non importés, avec de quoi les résoudre à l'exécution.
            cachees = [a for a in PE_DANGEROUS_IMPORTS if a not in noms and a in data]
            if (b"GetProcAddress" in noms and len(cachees) >= 2
                    and sum(PE_DANGEROUS_IMPORTS[a] for a in cachees) >= 45):
                self.add("PE : APIs sensibles peut-être résolues à l'exécution", 45, where,
                         b", ".join(cachees[:6]))
        except struct.error:
            pass

    def analyze_elf(self, data, where):
        """Analyse statique native des en-têtes ELF (segments RWX, sections stripées, symboles)."""
        if len(data) < 52:
            return
        try:
            ei_class = data[4]
            ei_data = data[5]
            if ei_class not in (1, 2) or ei_data not in (1, 2):
                return
            endian = "<" if ei_data == 1 else ">"

            if ei_class == 2 and len(data) >= 64:
                e_phoff, e_shoff = struct.unpack_from(endian + "QQ", data, 32)
                e_phentsize, e_phnum, _, e_shnum = struct.unpack_from(endian + "HHHH", data, 54)
            elif ei_class == 1 and len(data) >= 52:
                e_phoff, e_shoff = struct.unpack_from(endian + "II", data, 28)
                e_phentsize, e_phnum, _, e_shnum = struct.unpack_from(endian + "HHHH", data, 42)
            else:
                return

            if e_shnum == 0 or e_shoff == 0:
                self.add("ELF : table des sections absente (binaire stripé/obfusqué)", 40, where)

            rwx_segments = 0
            if e_phoff > 0 and 0 < e_phnum < 64:
                for i in range(e_phnum):
                    off = e_phoff + i * e_phentsize
                    if off + e_phentsize > len(data):
                        break
                    if ei_class == 2:
                        p_type, p_flags = struct.unpack_from(endian + "II", data, off)
                    else:
                        p_type = struct.unpack_from(endian + "I", data, off)[0]
                        p_flags = struct.unpack_from(endian + "I", data, off + 24)[0]
                    if p_type == 1 and (p_flags & 0x7) == 0x7:
                        rwx_segments += 1

            if rwx_segments > 0:
                self.add("ELF : segment mémoire PT_LOAD inscriptible et exécutable (RWX)", 60, where,
                         f"{rwx_segments} segment(s) RWX".encode())

            found_syms = []
            sym_score = 0
            for sym, pts in ELF_DANGEROUS_SYMBOLS.items():
                if sym in data:
                    found_syms.append(sym.decode())
                    sym_score += pts
            if len(found_syms) >= 2 and sym_score >= 40:
                self.add("ELF : symboles système sensibles combinés", min(75, sym_score), where,
                         ", ".join(found_syms).encode())
        except struct.error:
            pass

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


def analyse(path, show_steps=False, hashes=None):
    tracker = StepTracker(enabled=show_steps, total_steps=5)
    s = Scanner(tracker=tracker, hashes=hashes)
    start = time.perf_counter()
    log(f"=== Début : {path}")
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_FILE + 1)
            # Empreinte du fichier entier, même au-delà de MAX_FILE.
            condense = hashlib.sha256(data)
            for bloc in iter(lambda: f.read(1024 * 1024), b""):
                condense.update(bloc)
        s.check_hash(condense.hexdigest(), path)
        if len(data) > MAX_FILE:
            s.add("Fichier trop gros : analyse partielle", 30, path)
            data = data[:MAX_FILE]

        basename = os.path.basename(path)
        ext = os.path.splitext(basename)[1].lower().lstrip(".")
        real = kind(data, ext)
        log(f"Lu : {len(data)} octets, type={real}, entropie={entropy(data):.2f}")

        # --- ÉTAPE 0 : Vérification nom, extension & en-tête ---
        if show_steps:
            tracker.start_step(0, "Vérification nom & type de fichier")
            before = s.alerts_count()
        if DOUBLE_EXT_RX.search(basename):
            s.add("Double extension trompeuse détectée", 80, path, basename.encode("utf-8", "replace"))
        if ext in EXPECTED and data and real not in EXPECTED[ext]:
            danger = real in ("exe", "elf", "dex") or real.startswith("script") or real == "code/script"
            s.add("Extension trompeuse", 70 if danger else 25, path, f".{ext} mais contenu {real}".encode())
        if show_steps:
            tracker.finish_step(s.alerts_count() - before)

        s.scan(data, basename, ext=ext)
        found = sorted(s.findings.values(), key=lambda x: -x["score"])
        score = compute_final_score(found)
        verdict = "MALVEILLANT PROBABLE" if score >= 75 else "SUSPECT" if score >= 35 else "RIEN DÉTECTÉ"
        log(f"=== Fin : {verdict} {score}/100 , {s.items} couche(s), "
            f"{time.perf_counter() - start:.3f} s")
        return {"fichier": path, "sha256": condense.hexdigest(), "type": real, "score": score, "verdict": verdict, "alertes": found}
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


AUTEUR = "Fabrice Faniry RANDT"
VERSION = "2.5"
COULEUR = False
TEINTES = {"rouge": "91", "vert": "92", "jaune": "93", "cyan": "96", "gris": "90", "gras": "1"}


def c(texte, *styles):
    if not COULEUR:
        return str(texte)
    return f"\033[{';'.join(TEINTES[s] for s in styles)}m{texte}\033[0m"


def teinte(score):
    return "rouge" if score >= 75 else "jaune" if score >= 35 else "vert"


def banniere():
    ligne = c("═" * 62, "cyan")
    print(ligne)
    print(c("  >_ SHELLHUNTER", "cyan", "gras") + c(f"  v{VERSION}", "gris"))
    print("  Détection statique de payloads, reverse shells et shellcodes")
    print(c(f"  Auteur : {AUTEUR}", "vert"))
    print(ligne)


def afficher(r):
    erreur = r["verdict"].startswith("ERREUR")
    col = "jaune" if erreur else teinte(r["score"])
    plein = round(r["score"] / 5)
    print(f"\n{c('┌─', col)} {c(propre(r['fichier']), 'gras')} {c('(' + r['type'] + ')', 'gris')}")
    print(f"{c('│', col)}  {c('█' * plein, col)}{c('░' * (20 - plein), 'gris')} "
          f"{r['score']:>3}/100  {c(propre(r['verdict']), col, 'gras')}")
    for a in r["alertes"]:
        print(f"{c('│', col)}  {c('●', teinte(a['score']))} {a['regle']} {c('+' + str(a['score']), 'gris')}")
        print(f"{c('│', col)}      {c('où     :', 'gris')} {a['ou']}")
        if a["preuve"]:
            print(f"{c('│', col)}      {c('preuve :', 'gris')} {c(a['preuve'], 'cyan')}")
    print(c("└" + "─" * 40, col))


def resume(results, duree):
    erreurs = sum(r["verdict"].startswith("ERREUR") for r in results)
    mal = sum(r["score"] >= 75 for r in results)
    sus = sum(35 <= r["score"] < 75 for r in results)
    print(c("\n  RÉSUMÉ", "cyan", "gras"))
    print(f"  Fichiers analysés : {len(results)}  ({duree:.2f} s)")
    print(c(f"  Malveillants probables : {mal}", "rouge"))
    print(c(f"  Suspects               : {sus}", "jaune"))
    print(c(f"  Rien détecté           : {len(results) - mal - sus - erreurs}", "vert"))
    if erreurs:
        print(c(f"  Erreurs                : {erreurs}", "jaune"))


def main():
    global COULEUR
    for flux in (sys.stdout, sys.stderr):
        if hasattr(flux, "reconfigure"):
            flux.reconfigure(errors="replace")
    opts = sys.argv[1:]
    if "-h" in opts or "--help" in opts:
        print(__doc__)
        return
    liste_hash = next((a[9:] for a in opts if a.startswith("--hashes=")), None)
    logfile = next((a[6:] for a in opts if a.startswith("--log=")), None)
    args = [a for a in opts if a not in ("--json", "-v", "--no-color") and not a.startswith(("--log=", "--hashes="))]
    en_json = "--json" in opts
    COULEUR = (sys.stdout.isatty() and not en_json and "--no-color" not in opts
               and "NO_COLOR" not in os.environ)
    if COULEUR and os.name == "nt":
        os.system("")
    if not en_json:
        banniere()
    if not args and not en_json and sys.stdin.isatty():
        try:
            saisie = input(c("\n  shellhunter> ", "vert", "gras") + "fichier ou dossier à analyser : ")
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if saisie.strip():
            args = [saisie.strip().strip("\"'")]
    if len(args) != 1 or not os.path.exists(args[0]):
        sys.exit("Cible absente ou introuvable. Aide : python shellhunter.py --help")
    target = os.path.realpath(args[0])
    if logfile and os.path.commonpath([target, os.path.realpath(logfile)]) == target:
        sys.exit("Placez le fichier journal hors de la cible analysée.")
    setup_log("-v" in opts, logfile)
    hashes = {}
    if liste_hash is not None:
        try:
            hashes = charger_empreintes(liste_hash)
        except OSError as e:
            sys.exit(f"Liste d'empreintes illisible : {e}")
        if not hashes:
            sys.exit("Aucune empreinte SHA-256 trouvée dans la liste.")

    results, debut = [], time.perf_counter()
    liste = list(files(args[0]))
    show_steps = sys.stderr.isatty() and not en_json and "-v" not in opts
    try:
        for i, path in enumerate(liste, 1):
            if show_steps:
                print(f"\n{c(f'[{i}/{len(liste)}]', 'cyan', 'gras')} Analyse de {c(propre(os.path.basename(path)), 'gras')}")
            try:
                r = analyse(path, show_steps=show_steps, hashes=hashes)
            except Exception as e:
                log(f"Erreur sur {path} : {e}", level=logging.ERROR)
                r = {"fichier": path, "type": "?", "score": 0,
                     "verdict": f"ERREUR : {e}", "alertes": []}
            results.append(r)
            if not en_json:
                afficher(r)
    except KeyboardInterrupt:
        sys.exit("\nAnalyse interrompue : résultats incomplets.")
    if en_json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        resume(results, time.perf_counter() - debut)
    sys.exit(1 if any(r["score"] >= 35 or r["verdict"].startswith("ERREUR") for r in results) else 0)


if __name__ == "__main__":
    main()