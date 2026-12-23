"""Identification des types de fichiers."""
import re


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
