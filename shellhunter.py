#!/usr/bin/env python3
"""ShellHunter : détection statique de payloads et reverse shells.
Auteur : Fabrice Faniry RANDT
Bibliothèque standard uniquement. Les fichiers analysés ne sont jamais exécutés.
Usage : python shellhunter.py <fichier|dossier> [--json] [-v] [--log=scan.log] [--no-color]
  -h, --help      affiche cette aide
  --no-color      désactive les couleurs
  -v              affiche les étapes du scan (sur stderr)
  --log=FICHIER   enregistre le journal détaillé dans un fichier
"""
import base64, binascii, io, json, logging, math, os, re, sys, time, zipfile, zlib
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
    ("Reverse shell /dev/tcp", 90, rb"/dev/(tcp|udp)/[\w.$\-{}]+/[\w$]+"),
    ("Netcat avec exécution de shell", 85, rb"\bn(c|cat|etcat)\b[^\n]{0,80}\s-[a-z]*[ec]\s+['\"]?(/bin/|cmd|powershell|(ba)?sh\b)"),
    ("Reverse shell par FIFO", 90, rb"mkfifo\s+\S+.{0,120}?\|\s*(/bin/)?(ba)?sh\b.{0,120}?\b(nc|ncat|openssl)\b"),
    ("Shell interactif redirigé", 75, rb"\b(ba|z)?sh\s+-i\s*[0-9]?>&"),
    ("Socat avec exécution", 85, rb"\bsocat\b[^\n]{0,120}\bexec:"),
    ("Python : socket + shell", 85, rb"socket\.socket\(.{0,400}?(os\.dup2|pty\.spawn|subprocess\.(call|Popen|run))"),
    ("PHP : socket + exécution", 85, rb"fsockopen\s*\(.{0,300}?\b(exec|shell_exec|system|passthru|proc_open)\s*\("),
    ("Perl/Ruby reverse shell", 80, rb"(use\s+Socket.{0,300}?exec\s*\(?\s*['\"]/bin/|TCPSocket\.(new|open).{0,200}?(exec|/bin/))"),
    ("PowerShell TCPClient", 80, rb"Net\.Sockets\.TCPClient"),
    ("PowerShell encodé/caché", 65, rb"powershell(\.exe)?[^\n]{0,100}\s-(enc|encodedcommand|e|w\s+hidden|windowstyle\s+hidden)\b"),
    ("Téléchargement puis exécution", 70, rb"(curl|wget)\s[^\n|;]{0,200}\|\s*(sudo\s+)?(ba)?sh\b|IEX\s*\(.{0,100}?DownloadString"),
    ("Webshell PHP", 85, rb"\b(eval|assert|system|exec|shell_exec|passthru)\s*\(\s*(base64_decode\s*\()?\s*\$_(GET|POST|REQUEST|COOKIE)"),
    ("Exécution de code encodé", 60, rb"(eval|exec)\s*\(\s*(base64\.b64decode|base64_decode|gzinflate|atob|zlib\.decompress)"),
    ("Charge Meterpreter/Metasploit", 90, rb"meterpreter|com[./]metasploit[./]stage|ReflectiveLoader"),
    ("Java/Android : exécution de shell", 40, rb"Ljava/lang/Runtime;.{0,2000}?/system/bin/sh|/system/bin/sh"),
    ("Chargement dynamique de code Android", 25, rb"DexClassLoader"),
    ("API d'injection Windows", 60, rb"VirtualAllocEx.{0,3000}?(WriteProcessMemory|CreateRemoteThread)"),
    ("PDF : lancement de programme", 70, rb"/Launch\b"),
    ("PDF : JavaScript", 35, rb"/(JavaScript|JS)\b\s*[(<\d]"),
    ("PDF : action automatique", 15, rb"/(OpenAction|AA)\b"),
    ("Permission Android sensible", 15, rb"android\.permission\.(SEND_SMS|READ_SMS|RECORD_AUDIO|BIND_ACCESSIBILITY_SERVICE|REQUEST_INSTALL_PACKAGES)"),
]]

# Structures de shellcode (octets bruts : casse stricte)
SHELLCODE = [(n, s, re.compile(p)) for n, s, p in [
    ("Shikata Ga Nai (décodeur XOR polymorphe)", 85,
     rb"\xd9\x74\x24\xf4(?=[\s\S]{0,20}?[\x58-\x5f])(?=[\s\S]{0,32}?\x31[\x40-\x7f])"),
    ("Décodeur XOR x64", 80, rb"\x48\x8d\x05\xef\xff\xff\xff[\s\S]{0,4}?\x48\x31"),
    ("Décodeur XOR jmp/call/pop", 75,
     rb"\xeb[\x08-\x30][\x58-\x5f][\s\S]{0,12}?[\x30\x31\x80][\s\S]{1,6}?\xe2[\x80-\xff][\s\S]{0,8}?\xe8[\s\S]\xff\xff\xff"),
    ("GetPC call+4 (encodeur)", 60, rb"\xe8\xff\xff\xff\xff\xc0"),
    ("Amorce de shellcode Windows (block_api)", 85,
     rb"\xfc\xe8[\x82\x89\x8f]\x00\x00\x00|\xfc\x48\x83\xe4\xf0\xe8"),
    ("Résolution d'API par hachage ROR13", 70, rb"\xc1\xcf\x0d\x01\xc7|\x41\xc1\xc9\x0d\x41\x01\xc1"),
    ("Shellcode Linux execve /bin/sh", 80, rb"\x68//sh\x68/bin|\x48[\xb8-\xbf]/bin/(/sh|sh\x00)(?=[\s\S]{0,32}?\x0f\x05)"),
    ("Accès au PEB (indice faible)", 20, rb"\x64\xa1\x30\x00\x00\x00"),
    ("Traîneau NOP", 25, rb"\x90{32,}"),
]]

# Textes connus recherchés sous un chiffrement XOR
MARKERS = [b"This program cannot be run", b"/dev/tcp/", b"/system/bin/sh", b"/bin/sh -i",
           b"cmd.exe /c", b"powershell -", b"socket.socket", b"meterpreter",
           b"VirtualAlloc", b"CreateRemoteThread", b"WSAStartup"]

B64 = re.compile(rb"[A-Za-z0-9+/]{24,}={0,2}")
HEX = re.compile(rb"(?:(?:\\x|0x)?[0-9a-fA-F]{2}[, ]?){20,}")
WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
IMAGES = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8")
MAGIC = {b"MZ": "exe", b"\x7fELF": "elf", b"%PDF": "pdf", b"PK\x03\x04": "zip",
         b"\x89PNG": "png", b"\xff\xd8\xff": "jpg", b"GIF8": "gif", b"dex\n": "dex"}
EXPECTED = {"png": {"png"}, "jpg": {"jpg"}, "jpeg": {"jpg"}, "gif": {"gif"},
            "pdf": {"pdf"}, "apk": {"zip"}, "zip": {"zip"}, "docx": {"zip"},
            "exe": {"exe"}, "dll": {"exe"}}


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
    def __init__(self):
        self.findings, self.seen = {}, set()
        self.budget, self.items = BUDGET, 0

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

    def scan(self, data, where, depth=0):
        key = hash(data)
        if key in self.seen:
            return
        if depth > MAX_DEPTH or self.items >= MAX_ITEMS:
            self.add("Analyse incomplète (limite atteinte)", 30, where)
            return
        self.seen.add(key)
        self.items += 1
        log(f"Couche {self.items} : {where} ({kind(data)}, {len(data)} octets)", depth)

        for name, score, rx in RULES:
            # les marqueurs PDF n'ont de sens que dans un PDF
            if name.startswith("PDF") and b"%PDF" not in data[:1024] and "pdf" not in where.lower():
                continue
            m = rx.search(data)
            if m:
                self.add(name, score, where, m.group(0))

        for name, score, rx in SHELLCODE:
            m = rx.search(data)
            if m:
                self.add(name, score, where, m.group(0).hex(" ").encode())

        if " > xor " not in where:
            self.xor(data, where, depth)
        self.structure(data, where, depth)
        self.decode(data, where, depth)

    def xor(self, data, where, depth):
        """XOR à clé de 1 à 4 octets, sans essayer toutes les clés.
        Comme (a^k)^(b^k) == a^b, la différence entre octets distants de la
        longueur de clé ne dépend pas de la clé : on y cherche les marqueurs."""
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
                    continue          # clé nulle = texte en clair
                found.add(key)
                self.add("Contenu chiffré par XOR", 65, where,
                         f"clé 0x{key.hex()} -> {mark.decode()} (position {pos})".encode("latin-1"))
                plain = data[:MAX_UNPACK]
                stream = (key * (len(plain) // size + 1))[:len(plain)]
                plain = (int.from_bytes(plain, "big") ^ int.from_bytes(stream, "big")).to_bytes(len(plain), "big")
                self.child(plain, f"{where} > xor 0x{key.hex()}", depth)

    def structure(self, data, where, depth):
        k = kind(data)
        # Données cachées après la fin d'une image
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
            # Noms PDF obfusqués : /J#61vaScript -> /JavaScript
            clean = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), data)
            if clean != data:
                self.child(clean, where + " > noms PDF décodés", depth)
            for i, m in enumerate(re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S)):
                self.child(inflate(m[1]), f"{where} > flux PDF {i}", depth)

        if data.startswith(b"\x1f\x8b"):
            self.child(inflate(data, 31), where + " > gzip", depth)

        if k in ("exe", "elf") and len(data) > 4096 and entropy(data) > 7.2:
            self.add("Binaire compressé/chiffré (packer probable)", 35, where)

    def unzip(self, data, where, depth):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist()[:MAX_ITEMS]:
                    if info.is_dir():
                        continue
                    if info.flag_bits & 1:
                        self.add("Archive chiffrée (contenu non vérifiable)", 30, where)
                        continue
                    if info.file_size > MAX_UNPACK or self.budget <= 0:
                        self.add("Analyse incomplète (limite atteinte)", 30, where)
                        continue
                    try:
                        with z.open(info) as f:   # lecture en mémoire, sans extraction
                            content = f.read(MAX_UNPACK)
                    except Exception:
                        self.add("Entrée d'archive illisible", 20, where)
                        continue
                    self.child(content, f"{where} > {info.filename}", depth)
        except Exception:
            self.add("Archive corrompue ou malformée", 25, where)

    def decode(self, data, where, depth):
        """Désobfuscation récursive : UTF-16, base64, hexadécimal, URL, concaténations."""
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
        # shellcode écrit en texte sur plusieurs lignes : "\x.." "\x.."
        if kind(data) == "inconnu" and data.count(b"\\x") >= 20:
            compact = re.sub(rb"""['"][\s+.\\]*b?['"]""", b"", data)
            if compact != data:
                self.child(compact, where + " > lignes jointes", depth)
        joined = re.sub(rb"""(['"])\s*[+.]\s*\1""", b"", data)
        if joined != data and kind(data) == "inconnu":
            self.child(joined, where + " > concaténation", depth)


def analyse(path):
    s = Scanner()
    start = time.perf_counter()
    log(f"=== Début : {path}")
    with open(path, "rb") as f:
        data = f.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        s.add("Fichier trop gros : analyse partielle", 30, path)
        data = data[:MAX_FILE]
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    real = kind(data)
    log(f"Lu : {len(data)} octets, type={real}, entropie={entropy(data):.2f}")
    if ext in EXPECTED and data and real not in EXPECTED[ext]:
        danger = real in ("exe", "elf", "dex")
        s.add("Extension trompeuse", 70 if danger else 25, path, f".{ext} mais contenu {real}".encode())
    s.scan(data, os.path.basename(path))
    found = sorted(s.findings.values(), key=lambda x: -x["score"])
    # Score : indice le plus fort + 25 % des autres, plafonné à 100
    score = min(100, int(found[0]["score"] + 0.25 * sum(x["score"] for x in found[1:]))) if found else 0
    verdict = "MALVEILLANT PROBABLE" if score >= 75 else "SUSPECT" if score >= 35 else "RIEN DÉTECTÉ"
    log(f"=== Fin : {verdict} {score}/100, {s.items} couche(s), "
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
VERSION = "2.0"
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


def progression(i, total, path):
    if sys.stderr.isatty():
        nom = propre(os.path.basename(path))[:30]
        print(f"\r  [{i}/{total}] analyse de {nom:<30}", end="", file=sys.stderr, flush=True)


def effacer():
    if sys.stderr.isatty():
        print("\r" + " " * 60 + "\r", end="", file=sys.stderr, flush=True)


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
        os.system("")                 # active les couleurs ANSI sous Windows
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
    try:
        for i, path in enumerate(liste, 1):
            if not en_json and "-v" not in opts:
                progression(i, len(liste), path)
            try:
                r = analyse(path)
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