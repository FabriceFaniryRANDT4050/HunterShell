"""Analyse des binaires Windows (PE)."""
import struct

from .outils import entropy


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


PACKER_SECTIONS = (b"UPX", b".vmp", b".aspack", b".adata", b".nsp", b".enigma", b".themida", b".mpress")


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


class AnalysePE:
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
