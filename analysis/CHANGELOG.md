# Session notes — 2026-12-04

Reverse engineered the installed NoteTaker 5.0.4 app at
`/Applications/NoteTaker.localized/NoteTaker.app` using native tools only.

Added:

- `objc_inventory.py` — standard-library Mach-O parser for Objective-C class, ivar, property, protocol, category and method metadata. Reads the x86_64 slice and resolves chained fixup pointers.
- `macho_stubs.py` — maps `__stubs` addresses to imported symbol names via `LC_SYMTAB` / `LC_DYSYMTAB`.
- Generated outputs: `objc_inventory.json`, `class_names.txt`, `method_names.txt`, `objc_classname_section.txt`, `objc_methname_section.txt`, `stub_map.txt`.
- `NOTETAKER_RE.md` — findings report.

Known incompleteness: 69 of 210 `__objc_classlist` entries were not decoded by the parser (Swift/mangled and protocol entries). No runtime observation was performed.
