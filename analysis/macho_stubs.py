#!/usr/bin/env python3
"""Print Mach-O stub address -> imported symbol name for a thin slice."""

import struct
import sys
from pathlib import Path


def main():
    data = Path(sys.argv[1]).read_bytes()
    cputype = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x01000007
    magic, _ct, _sub, _ft, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
        "<IiiIIIII", data, 0
    )
    if magic == 0xCAFEBABE:
        n = struct.unpack_from(">I", data, 4)[0]
        for i in range(n):
            ct, _cs, off, _size, _a = struct.unpack_from(">iiIII", data, 8 + i * 20)
            if ct == cputype:
                data = data[off:]
                break
    sym = indirect = None
    sections = {}
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == 0x2:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, pos + 8)
            sym = (symoff, nsyms, stroff, strsize)
        elif cmd == 0xB:  # LC_DYSYMTAB
            indirectoff, nindirect = struct.unpack_from("<II", data, pos + 56)
            indirect = (indirectoff, nindirect)
        elif cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            sp = pos + 72
            for _j in range(nsects):
                name = data[sp : sp + 16].split(b"\0")[0].decode()
                addr, size = struct.unpack_from("<QQ", data, sp + 32)
                r1 = struct.unpack_from("<I", data, sp + 68)[0]
                sections[name] = (addr, size, r1)
                sp += 80
        pos += cmdsize

    symoff, nsyms, stroff, strsize = sym
    indirectoff, nindirect = indirect
    strings = data[stroff : stroff + strsize]
    names = []
    for i in range(nsyms):
        strx = struct.unpack_from("<I", data, symoff + i * 16)[0]
        end = strings.find(b"\0", strx)
        names.append(strings[strx:end].decode("utf-8", "replace"))

    addr, size, first = sections["__stubs"]
    for i in range(size // 6):
        idx = struct.unpack_from("<I", data, indirectoff + (first + i) * 4)[0]
        if idx < len(names):
            print(f"{addr + i * 6:016x} {names[idx]}")


if __name__ == "__main__":
    main()
