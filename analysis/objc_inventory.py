#!/usr/bin/env python3
"""Extract Objective-C class/method metadata from a Mach-O universal binary.

Uses only the Python standard library. Reads the x86_64 slice because its
method lists use absolute pointers (the arm64 slice uses relative ones).
No analysis engine, decompiler, or third-party package is required.
"""

import json
import struct
import sys
from pathlib import Path

LC_SEGMENT_64 = 0x19
BASE = 0x100000000
CHAIN_TAG = 1 << 52


def fat_slice(data, cputype):
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        n = struct.unpack_from(">I", data, 4)[0]
        for i in range(n):
            off = 8 + i * 20
            ct, _cs, o, size, _align = struct.unpack_from(">iiIII", data, off)
            if ct == cputype:
                return o, size
        raise ValueError(f"cputype {cputype} not in fat binary")
    return 0, len(data)


def resolve(ptr):
    """Undo chained-fixup tagging used in the __objc_* pointer tables.

    Three encodings occur in this binary: ordinary VM addresses, chained
    pointers with a tag in the high bits, and image-relative offsets.
    """
    if ptr >= CHAIN_TAG:
        return BASE + (ptr & (CHAIN_TAG - 1))
    if 0x1000 <= ptr < BASE:
        return BASE + ptr
    return ptr


class MachO:
    def __init__(self, data, offset):
        self.data = data
        self.offset = offset
        magic, ct, _sub, _ft, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
            "<IiiIIIII", data, offset
        )
        if magic != 0xFEEDFACF:
            raise ValueError(f"not a 64-bit Mach-O at {offset}: {magic:x}")
        self.segments = []
        self.sections = {}
        pos = offset + 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, pos)
            if cmd == LC_SEGMENT_64:
                name = data[pos + 8 : pos + 24].split(b"\0")[0].decode()
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                    "<QQQQ", data, pos + 24
                )
                nsects = struct.unpack_from("<I", data, pos + 64)[0]
                seg = {
                    "name": name,
                    "vmaddr": vmaddr,
                    "vmsize": vmsize,
                    "fileoff": fileoff,
                    "filesize": filesize,
                }
                self.segments.append(seg)
                sp = pos + 72
                for j in range(nsects):
                    sname = data[sp : sp + 16].split(b"\0")[0].decode()
                    sseg = data[sp + 16 : sp + 32].split(b"\0")[0].decode()
                    addr, size = struct.unpack_from("<QQ", data, sp + 32)
                    foff = struct.unpack_from("<I", data, sp + 48)[0]
                    self.sections[(sseg, sname)] = {
                        "addr": addr,
                        "size": size,
                        "fileoff": foff,
                        "index": j,
                    }
                    sp += 80
            pos += cmdsize

    def has(self, seg, sect):
        return (seg, sect) in self.sections

    def raw(self, seg, sect):
        s = self.sections[(seg, sect)]
        start = self.offset + s["fileoff"]
        return self.data[start : start + s["size"]]

    def off(self, addr):
        for seg in self.segments:
            if seg["vmaddr"] <= addr < seg["vmaddr"] + seg["filesize"]:
                return self.offset + seg["fileoff"] + (addr - seg["vmaddr"])
        raise KeyError(f"address {addr:#x} not in a mapped file range")

    def u32(self, addr):
        return struct.unpack_from("<I", self.data, self.off(addr))[0]

    def u64(self, addr):
        return struct.unpack_from("<Q", self.data, self.off(addr))[0]

    def i32(self, addr):
        return struct.unpack_from("<i", self.data, self.off(addr))[0]

    def cstr(self, addr, limit=4096):
        p = self.off(addr)
        end = self.data.find(b"\0", p, p + limit)
        if end < 0:
            end = p + limit
        return self.data[p:end].decode("utf-8", "replace")


def method_list(m, addr):
    if not addr:
        return []
    entsize = m.u32(addr)
    count = m.u32(addr + 4)
    out = []
    for i in range(count):
        e = addr + 8 + i * entsize
        if entsize == 24:
            name, types, imp = resolve(m.u64(e)), resolve(m.u64(e + 8)), resolve(m.u64(e + 16))
        elif entsize == 12:
            name = e + m.i32(e)
            types = e + 4 + m.i32(e + 4)
            imp = e + 8 + m.i32(e + 8)
            name, types, imp = resolve(name), resolve(types), resolve(imp)
        else:
            continue
        out.append(
            {
                "name": m.cstr(name),
                "types": m.cstr(types) if types else "",
                "imp": hex(imp),
            }
        )
    return out


def ivar_list(m, addr):
    if not addr:
        return []
    entsize = m.u32(addr)
    count = m.u32(addr + 4)
    out = []
    for i in range(count):
        e = addr + 8 + i * entsize
        name = resolve(m.u64(e + 8))
        typ = resolve(m.u64(e + 16))
        out.append({"name": m.cstr(name), "type": m.cstr(typ) if typ else ""})
    return out


def property_list(m, addr):
    if not addr:
        return []
    entsize = m.u32(addr)
    count = m.u32(addr + 4)
    out = []
    for i in range(count):
        e = addr + 8 + i * entsize
        name = resolve(m.u64(e))
        attrs = resolve(m.u64(e + 8))
        out.append({"name": m.cstr(name), "attributes": m.cstr(attrs) if attrs else ""})
    return out


def protocol_names(m, addr):
    if not addr:
        return []
    count = m.u64(addr)
    out = []
    for i in range(count):
        p = resolve(m.u64(addr + 8 + i * 8))
        if p:
            out.append(m.cstr(resolve(m.u64(p + 8))))
    return out


def classes(m):
    blob = m.raw("__DATA_CONST", "__objc_classlist")
    out, skipped = [], []
    for i in range(0, len(blob), 8):
        try:
            cls = resolve(struct.unpack_from("<Q", blob, i)[0])
            if not cls:
                continue
            ro = resolve(m.u64(cls + 32))
            if not ro:
                continue
            name = m.cstr(resolve(m.u64(ro + 24)))
            if not name or not name[0].isalnum() and name[0] != "_":
                raise ValueError("implausible class name")
            rec = {
                "name": name,
                "instanceSize": m.u32(ro + 8),
                "methods": method_list(m, resolve(m.u64(ro + 32))),
                "protocols": protocol_names(m, resolve(m.u64(ro + 40))),
                "ivars": ivar_list(m, resolve(m.u64(ro + 48))),
                "properties": property_list(m, resolve(m.u64(ro + 64))),
            }
            out.append(rec)
        except (KeyError, ValueError, IndexError, struct.error) as exc:
            skipped.append({"index": i // 8, "error": str(exc)})
    return out, skipped


def categories(m):
    if not m.has("__DATA_CONST", "__objc_catlist"):
        return []
    blob = m.raw("__DATA_CONST", "__objc_catlist")
    out, skipped = [], []
    for i in range(0, len(blob), 8):
        try:
            cat = resolve(struct.unpack_from("<Q", blob, i)[0])
            if not cat:
                continue
            name = m.cstr(resolve(m.u64(cat)))
            cls = resolve(m.u64(cat + 8))
            try:
                clsname = m.cstr(resolve(m.u64(cls + 32))) if cls else ""
            except (KeyError, ValueError, IndexError, struct.error):
                clsname = ""  # class reference is a lazy bind, not a VM address
            out.append(
                {
                    "name": name,
                    "class": clsname,
                    "instanceMethods": method_list(m, resolve(m.u64(cat + 16))),
                    "classMethods": method_list(m, resolve(m.u64(cat + 24))),
                }
            )
        except (KeyError, ValueError, IndexError, struct.error) as exc:
            skipped.append({"index": i // 8, "error": str(exc)})
    return out, skipped


def main():
    binary = Path(sys.argv[1])
    outdir = Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    data = binary.read_bytes()
    off, _size = fat_slice(data, 0x01000007)  # CPU_TYPE_X86_64
    m = MachO(data, off)

    cls, skipped = classes(m)
    cats, skipped_cats = categories(m)
    result = {
        "source": str(binary),
        "slice": "x86_64",
        "classes": cls,
        "categories": cats,
        "skipped_classlist_entries": skipped,
        "skipped_category_entries": skipped_cats,
    }
    (outdir / "objc_inventory.json").write_text(json.dumps(result, indent=1))
    all_names = [c["name"] for c in result["classes"]]
    method_names = sorted({x["name"] for c in result["classes"] for x in c["methods"]})
    (outdir / "class_names.txt").write_text("\n".join(sorted(set(all_names))) + "\n")
    (outdir / "method_names.txt").write_text("\n".join(method_names) + "\n")

    for section, filename in (
        ("__objc_classname", "objc_classname_section.txt"),
        ("__objc_methname", "objc_methname_section.txt"),
    ):
        blob = m.raw("__TEXT", section)
        strings = [s.decode("utf-8", "replace") for s in blob.split(b"\0") if s]
        (outdir / filename).write_text("\n".join(strings) + "\n")
        print(f"{section}_strings={len(strings)}")

    print(f"classes={len(result['classes'])} categories={len(result['categories'])}")
    print(f"methods={sum(len(c['methods']) for c in result['classes'])}")
    print(f"unique_methods={len(method_names)}")
    print(f"skipped_classlist={len(skipped)} skipped_categories={len(skipped_cats)}")


if __name__ == "__main__":
    main()
