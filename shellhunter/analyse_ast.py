"""Analyse AST des sources Python."""
import ast
import base64
import codecs
import io
import tokenize
import warnings
from collections import Counter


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
