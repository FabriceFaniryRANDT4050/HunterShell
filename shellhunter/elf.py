"""Analyse des binaires Linux (ELF)."""
import struct


ELF_DANGEROUS_SYMBOLS = {
    b"memfd_create": 30,
    b"ptrace": 25,
    b"execve": 15,
    b"mprotect": 15,
    b"LD_PRELOAD": 25,
}


class AnalyseELF:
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
