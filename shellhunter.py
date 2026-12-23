#!/usr/bin/env python3
"""ShellHunter : détection statique de payloads, reverse shells et shellcodes.
Auteur : Fabrice Faniry RANDT
Version : 2.1 (Analyse PE/ELF native, entropie locale, réduction des faux positifs, progression %)
Bibliothèque standard uniquement. Les fichiers analysés ne sont jamais exécutés.
Usage : python shellhunter.py <fichier|dossier> [--json] [-v] [--log=scan.log] [--no-color]
  -h, --help      affiche cette aide
  --no-color      désactive les couleurs
  -v              affiche les étapes du scan (sur stderr)
  --log=FICHIER   enregistre le journal détaillé dans un fichier
"""
import base64
import binascii
import codecs
import io
import json
import logging
import math
import os
import re
import struct
import sys
import time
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
    # Shells & Reverse Shells classiques
    ("Reverse shell /dev/tcp", 90, rb"/dev/(tcp|udp)/[\w.$\-{}]+/[\w$]+"),
    ("Netcat avec exécution de shell", 85, rb"\bn(c|cat|etcat)\b[^\n]{0,80}\s-[a-z]*[ec]\s+['\"]?(/bin/|cmd|powershell|(ba)?sh\b)"),
    ("Reverse shell par FIFO", 90, rb"mkfifo\s+\S+.{0,120}?\|\s*(/bin/)?(ba)?sh\b.{0,120}?\b(nc|ncat|openssl)\b"),
    ("Reverse shell OpenSSL chiffré", 90, rb"mkfifo\s+\S+.{0,150}?\bopenssl\s+s_client\b.{0,100}?-connect\b"),
    ("Reverse shell Telnet", 85, rb"telnet\s+[\w.\-]+\s+\d+\s*\|\s*(/bin/)?(ba)?sh\s*\|\s*telnet"),
    ("Reverse shell AWK", 85, rb"\bawk\b.{0,120}?/inet/(tcp|udp)/\d+/[\w.\-]+/\d+"),
    ("Shell interactif redirigé", 75, rb"\b(ba|z)?sh\s+-i\s*[0-9]?>&"),
    ("Socat avec exécution", 85, rb"\bsocat\b[^\n]{0,120}\bexec:"),

    # Langages de script (Python, PHP, Perl, Ruby, Node.js, Lua)
    ("Python : socket + shell", 85, rb"socket\.socket\(.{0,400}?(os\.dup2|pty\.spawn|subprocess\.(call|Popen|run))"),
    ("PHP : socket + exécution", 85, rb"fsockopen\s*\(.{0,300}?\b(exec|shell_exec|system|passthru|proc_open)\s*\("),
    ("Perl/Ruby reverse shell", 80, rb"(use\s+Socket.{0,300}?exec\s*\(?\s*['\"]/bin/|TCPSocket\.(new|open).{0,200}?(exec|/bin/))"),
    ("Node.js : child_process + socket", 85, rb"require\s*\(\s*['\"]child_process['\"]\s*\).{0,300}?require\s*\(\s*['\"]net['\"]\s*\)"),
    ("Lua : socket + os.execute", 80, rb"require\s*\(\s*['\"]socket['\"]\s*\).{0,250}?os\.execute"),

    # PowerShell & LOLBins Windows
    ("PowerShell TCPClient", 80, rb"Net\.Sockets\.TCPClient"),
    ("PowerShell encodé/caché", 65, rb"powershell(\.exe)?[^\n]{0,100}\s-(enc|encodedcommand|e|w\s+hidden|windowstyle\s+hidden)\b"),
    ("Contournement AMSI PowerShell", 85, rb"AmsiUtils|amsiInitFailed|AmsiScanBuffer"),
    ("PowerShell : réflexion mémoire", 75, rb"System\.Runtime\.InteropServices\.Marshal|GetDelegateForFunctionPointer"),
    ("LOLBin : exécution distante (mshta/rundll32/regsvr32)", 80,
     rb"\b(mshta|rundll32|regsvr32|certutil|bitsadmin)(\.exe)?\b[^\n]{0,120}?(http|https|javascript:|vbscript:|scrobj\.dll)"),
    ("Téléchargement furtif certutil/bitsadmin", 75, rb"\b(certutil\s+-urlcache\s+-split\s+-f|bitsadmin\s+/transfer)\b"),
    ("Téléchargement puis exécution", 70, rb"(curl|wget)\s[^\n|;]{0,200}\|\s*(sudo\s+)?(ba)?sh\b|IEX\s*\(.{0,100}?DownloadString"),

    # Webshells
    ("Webshell PHP", 85, rb"\b(eval|assert|system|exec|shell_exec|passthru)\s*\(\s*(base64_decode\s*\()?\s*\$_(GET|POST|REQUEST|COOKIE)"),
    ("Webshell PHP (preg_replace / create_function)", 85, rb"\b(preg_replace\s*\(\s*['\"].*?/e['\"]|create_function\s*\()"),
    ("Webshell PHP par variables dynamiques", 75, rb"\$[a-zA-Z_]\w*\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)"),
    ("Webshell JSP / ASPX", 85, rb"Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter|ProcessStartInfo.{0,200}?Request\["),
    ("Exécution de code encodé", 60, rb"(eval|exec)\s*\(\s*(base64\.b64decode|base64_decode|gzinflate|atob|zlib\.decompress)"),

    # Frameworks C2, Mobile, PDF & Post-exploitation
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
    b"shell_exec", b"passthru", b"DexClassLoader"
]

# APIs et symboles critiques pour l'analyse PE / ELF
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

# Packers connus dans les noms de sections PE
PACKER_SECTIONS = (b"UPX", b".vmp", b".aspack", b".adata", b".nsp", b".enigma", b".themida", b".mpress")

# Indices d'un fichier légitime (réduction des faux positifs)
BENIGN_INDICATORS = re.compile(
    rb"(Copyright \(c\)|MIT License|Apache License|GNU General Public License|"
    rb"Microsoft Corporation|Apple Inc\.|Google LLC|Canonical Ltd|"
    rb"VS_VERSION_INFO|StringFileInfo|@echo off\s+setlocal|#!/usr/bin/env pytest|"
    rb"unittest\.TestCase|setuptools\.setup)",
    re.I
)

DOUBLE_EXT_RX = re.compile(
    r"\.(pdf|jpg|jpeg|png|gif|docx?|xlsx?|pptx?|txt)\.(exe|bat|cmd|vbs|ps1|js|scr|apk|sh|elf|com|pif)$",
    re.I
)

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
}
EXPECTED = {
    "png": {"png"}, "jpg": {"jpg"}, "jpeg": {"jpg"}, "gif": {"gif"},
    "pdf": {"pdf"}, "apk": {"zip"}, "zip": {"zip"}, "docx": {"zip"},
    "xlsx": {"zip"}, "pptx": {"zip"}, "exe": {"exe"}, "dll": {"exe"},
    "lnk": {"lnk"},
}


def kind(data):
    return next((v for k, v in MAGIC.items() if data.startswith(k)), "inconnu")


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


class Scanner:
    def __init__(self, progress_cb=None):
        self.findings, self.seen = {}, set()
        self.budget, self.items = BUDGET, 0
        self.benign_score = 0
        self.progress_cb = progress_cb
        self._last_tick = 0.0
        self._work_done = 0
        self._work_total = 1

    def tick(self, step=1, pct_override=None):
        """Met à jour la progression en pourcentage en temps réel."""
        if not self.progress_cb:
            return
        self._work_done += step
        now = time.perf_counter()
        if now - self._last_tick >= 0.08 or pct_override is not None:
            self._last_tick = now
            if pct_override is not None:
                pct = pct_override
            else:
                pct = min(99, int(self._work_done * 100 / max(1, self._work_total)))
            self.progress_cb(pct)

    def add(self, name, score, where, proof=b""):
        if name not in self.findings:
            text = proof[:100].decode("latin-1")
            text = "".join(c if c.isprintable() else "." for c in text)
            where = "".join(c if c.isprintable() else "?" for c in where)
            self.findings[name] = {"regle": name, "score": score, "ou": where, "preuve": text}
            log(f"ALERTE +{score} {name} dans {where} : {text}", level=logging.WARNING)

    def child(self, data, where, depth):
        if len(data) < 8 or self.budget <= 0:
            return
        self.budget -= len(data)
        self.scan(data, where, depth + 1)

    def detect_benign_context(self, data):
        """Repère les marqueurs de fichiers légitimes (licences, éditeurs connus, métadonnées)."""
        matches = BENIGN_INDICATORS.findall(data[:200000])
        if matches:
            self.benign_score = min(25, len(set(m.lower() for m in matches)) * 8)

    def scan(self, data, where, depth=0):
        key = hash(data)
        if key in self.seen:
            return
        if depth > MAX_DEPTH or self.items >= MAX_ITEMS:
            self.add("Analyse incomplète (limite atteinte)", 30, where)
            return
        self.seen.add(key)
        self.items += 1
        k = kind(data)
        log(f"Couche {self.items} : {where} ({k}, {len(data)} octets)", depth)

        if depth == 0:
            self.detect_benign_context(data)
            self._work_total = len(RULES) + len(SHELLCODE) + 8
            self._work_done = 0
            self.tick(0, pct_override=2)
        else:
            # Fait progresser légèrement sur les couches internes (ex. entrées APK/ZIP)
            self._work_total += 1
            self.tick(1)

        for name, score, rx in RULES:
            if depth == 0:
                self.tick(1)
            if name.startswith("PDF") and b"%PDF" not in data[:1024] and "pdf" not in where.lower():
                continue
            if name == "Java/Android : exécution de shell" and k == "elf":
                continue
            m = rx.search(data)
            if m:
                self.add(name, score, where, m.group(0))

        for name, score, rx in SHELLCODE:
            if depth == 0:
                self.tick(1)
            if k in ("exe", "elf") and score <= 25 and len(data) > 65536:
                continue
            m = rx.search(data)
            if m:
                self.add(name, score, where, m.group(0).hex(" ").encode())

        if k == "exe":
            self.analyze_pe(data, where)
        elif k == "elf":
            self.analyze_elf(data, where)
        if depth == 0:
            self.tick(2)

        if " > xor " not in where:
            self.xor(data, where, depth)
        if depth == 0:
            self.tick(2)

        self.check_local_entropy(data, where, k)
        if depth == 0:
            self.tick(1)

        self.structure(data, where, depth, k)
        if depth == 0:
            self.tick(2)

        self.decode(data, where, depth, k)
        if depth == 0:
            self.tick(0, pct_override=100)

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
                    if sec_ent > 7.5 and not self.benign_score:
                        self.add("PE : section à très haute entropie (chiffrement/packing)", 40, where,
                                 f"{raw_name.decode('latin-1', 'replace')} (H={sec_ent:.2f})".encode())

            if packed_sections:
                self.add("PE : signature de packer détectée", 40, where, ", ".join(packed_sections).encode())
            if rwx_sections:
                score = 30 if self.benign_score else 55
                self.add("PE : section mémoire à la fois inscriptible et exécutable (RWX)", score, where,
                         ", ".join(rwx_sections).encode())

            found_apis = []
            api_score = 0
            for api, pts in PE_DANGEROUS_IMPORTS.items():
                if api in data:
                    found_apis.append(api.decode())
                    api_score += pts
            if len(found_apis) >= 2 and api_score >= 45:
                self.add("PE : combinaison d'APIs d'injection/évasion suspecte", min(80, api_score), where,
                         ", ".join(found_apis[:6]).encode())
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

    def xor(self, data, where, depth):
        """XOR à clé de 1 à 4 octets via invariant différentiel delta_xor."""
        found = set()
        for size in range(1, 5):
            if len(data) <= size:
                return
            delta = delta_xor(data, size)
            for mark in MARKERS:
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

    def structure(self, data, where, depth, k):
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

        if zipfile.is_zipfile(io.BytesIO(data)):
            self.unzip(data, where, depth)

        if k == "pdf":
            clean = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), data)
            if clean != data:
                self.child(clean, where + " > noms PDF décodés", depth)
            for i, m in enumerate(re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S)):
                self.child(inflate(m[1]), f"{where} > flux PDF {i}", depth)

        if data.startswith(b"\x1f\x8b"):
            self.child(inflate(data, 31), where + " > gzip", depth)

        if k in ("exe", "elf") and len(data) > 4096 and entropy(data) > 7.2:
            if self.benign_score >= 16:
                self.add("Binaire compressé avec métadonnées éditeur (installeur probable)", 20, where)
            else:
                self.add("Binaire compressé/chiffré sans métadonnées (packer probable)", 40, where)

    def unzip(self, data, where, depth):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                entries = z.infolist()[:MAX_ITEMS]
                if depth == 0 and entries:
                    self._work_total += len(entries)
                for info in entries:
                    if depth == 0:
                        self.tick(1)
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

    def decode(self, data, where, depth, k):
        """Désobfuscation récursive : UTF-16, base64, hex, URL, chr(), inversion, ROT13."""
        wide = b"\n".join(m[0][::2] for m in WIDE.finditer(data))
        self.child(wide, where + " > utf-16", depth)

        for i, m in enumerate(B64.finditer(data)):
            if i >= 300:
                break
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

        if len(re.findall(rb"%[0-9a-fA-F]{2}", data[:100000])) > 5:
            self.child(unquote_to_bytes(data), where + " > url", depth)

        chrs = re.findall(rb"(?:chr|fromCharCode)\s*\(\s*((?:\d{2,3}\s*,\s*)*\d{2,3})\s*\)", data)
        for seq in chrs[:50]:
            try:
                decoded = bytes(int(x) for x in seq.split(b",") if 0 < int(x) < 256)
                if len(decoded) >= 6:
                    self.child(decoded, where + " > chr()", depth)
            except ValueError:
                pass

        if len(data) <= MAX_UNPACK and " > inversé" not in where:
            rev = data[::-1]
            if any(m in rev for m in MARKERS):
                self.add("Payload inversé en mémoire", 65, where)
                self.child(rev, where + " > inversé", depth)

        if re.search(rb"rot13", data, re.I) and len(data) <= MAX_UNPACK and " > rot13" not in where:
            rot = codecs.encode(data.decode("latin-1"), "rot_13").encode("latin-1")
            self.child(rot, where + " > rot13", depth)

        if k == "inconnu" and data.count(b"\\x") >= 20:
            compact = re.sub(rb"""['"][\s+.\\]*b?['"]""", b"", data)
            if compact != data:
                self.child(compact, where + " > lignes jointes", depth)

        joined = re.sub(rb"""(['"])\s*[+.]\s*\1""", b"", data)
        if joined != data and k == "inconnu":
            self.child(joined, where + " > concaténation", depth)


def compute_final_score(findings, benign_score):
    """Calcule un score pondéré en limitant l'accumulation de faibles indices sur fichiers sains."""
    if not findings:
        return 0
    strong = [f for f in findings if f["score"] >= 45]
    weak = [f for f in findings if f["score"] < 45]

    base = findings[0]["score"]
    extra = 0.25 * sum(x["score"] for x in findings[1:])
    raw_score = base + extra

    if not strong and weak:
        raw_score = max(0, raw_score - benign_score)
        if len(weak) == 1 and weak[0]["score"] < 35:
            raw_score = min(30, raw_score)

    return min(100, int(round(raw_score)))


def analyse(path, progress_cb=None):
    s = Scanner(progress_cb=progress_cb)
    start = time.perf_counter()
    log(f"=== Début : {path}")
    if progress_cb:
        progress_cb(0)
    with open(path, "rb") as f:
        data = f.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        s.add("Fichier trop gros : analyse partielle", 30, path)
        data = data[:MAX_FILE]

    basename = os.path.basename(path)
    ext = os.path.splitext(basename)[1].lower().lstrip(".")
    real = kind(data)
    log(f"Lu : {len(data)} octets, type={real}, entropie={entropy(data):.2f}")

    if DOUBLE_EXT_RX.search(basename):
        s.add("Double extension trompeuse détectée", 80, path, basename.encode("utf-8", "replace"))

    if ext in EXPECTED and data and real not in EXPECTED[ext]:
        danger = real in ("exe", "elf", "dex")
        s.add("Extension trompeuse", 70 if danger else 25, path, f".{ext} mais contenu {real}".encode())

    s.scan(data, basename)
    if progress_cb:
        progress_cb(100)
    found = sorted(s.findings.values(), key=lambda x: -x["score"])
    score = compute_final_score(found, s.benign_score)
    verdict = "MALVEILLANT PROBABLE" if score >= 75 else "SUSPECT" if score >= 35 else "RIEN DÉTECTÉ"
    log(f"=== Fin : {verdict} {score}/100 (atténuation bénigne={s.benign_score}), {s.items} couche(s), "
        f"{time.perf_counter() - start:.3f} s")
    return {"fichier": path, "type": real, "score": score, "verdict": verdict, "alertes": found}


def files(target):
    if os.path.isfile(target):
        yield target
    for root, _, names in os.walk(target):
        for n in names:
            p = os.path.join(root, n)
            if os.path.isfile(p) and not os.path.islink(p):
                yield p


AUTEUR = "Fabrice Faniry RANDT"
VERSION = "2.1"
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


def progression(i, total, path, pct=0):
    """Affiche une barre de progression visuelle avec pourcentage en temps réel."""
    if sys.stderr.isatty():
        nom = propre(os.path.basename(path))[:24]
        global_pct = min(100, int(((i - 1) + pct / 100.0) * 100 / max(1, total)))
        rempli = round(global_pct / 5)
        barre = c("━" * rempli, "cyan") + c("─" * (20 - rempli), "gris")
        ligne = f"\r  [{i}/{total}] {barre} {c(f'{global_pct:>3}%', 'cyan', 'gras')}  {nom:<24}"
        print(ligne, end="", file=sys.stderr, flush=True)


def effacer():
    if sys.stderr.isatty():
        print("\r" + " " * 78 + "\r", end="", file=sys.stderr, flush=True)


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
    logfile = next((a[6:] for a in opts if a.startswith("--log=")), None)
    args = [a for a in opts if a not in ("--json", "-v", "--no-color") and not a.startswith("--log=")]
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

    results, debut = [], time.perf_counter()
    liste = list(files(args[0]))
    show_prog = not en_json and "-v" not in opts
    try:
        for i, path in enumerate(liste, 1):
            cb = (lambda pct, idx=i, tot=len(liste), p=path: progression(idx, tot, p, pct)) if show_prog else None
            if cb:
                cb(0)
            try:
                r = analyse(path, progress_cb=cb)
            except Exception as e:
                log(f"Erreur sur {path} : {e}", level=logging.ERROR)
                r = {"fichier": path, "type": "?", "score": 0,
                     "verdict": f"ERREUR : {e}", "alertes": []}
            results.append(r)
            if not en_json:
                effacer()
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
