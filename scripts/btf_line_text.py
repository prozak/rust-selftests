#!/usr/bin/env python3
"""Give one object's BTF line records their source-line text.

LLVM's BTF writer reads the text of each line record from the source file
named by the DIFile. The build remaps the checkout to /rust-selftests (so
the objects do not depend on where the checkout is), and llc finds no file
there: every Rust object's line records have empty text. A test that reads
that text (prog_tests/patch_list.c looks for `MARK(` in it) needs it, so a
progs/<name>.rs carrying the line `// BTF_LINE_TEXT` gets its own source
embedded in its DIFile (the `source:` field, which the BTF writer prefers
to the file). Only that file's DIFile: an include!d hand file stays as it
is. No path is added to the object.

Usage: btf_line_text.py <file.ll> <progs/name.rs>   (rewrites file.ll)
"""
import re
import sys

MARKER = re.compile(r"^// BTF_LINE_TEXT\s*$", re.M)


def ir_string(text):
    """`text` as the body of an LLVM IR string constant: printable ASCII
    as is except `\\` and `"`, everything else as `\\XX` per UTF-8 byte."""
    out = []
    for b in text.encode("utf-8"):
        c = chr(b)
        if 0x20 <= b < 0x7F and c not in '\\"':
            out.append(c)
        else:
            out.append(f"\\{b:02X}")
    return "".join(out)


def embed(ir, filename, text):
    """`ir` with `text` as the source of the DIFile named `filename`."""
    pattern = r'(!DIFile\(filename: "' + re.escape(filename) + r'"[^)\n]*)\)'
    matches = list(re.finditer(pattern, ir))
    if len(matches) != 1:
        raise ValueError(f"{filename}: expected one DIFile, found {len(matches)}")
    m = matches[0]
    if "source:" in m.group(1):
        raise ValueError(f"{filename}: the DIFile has a source already")
    return ir[:m.start()] + m.group(1) + f', source: "{ir_string(text)}")' + ir[m.end():]


if __name__ == "__main__":
    path, source = sys.argv[1:]
    with open(source, encoding="utf-8") as f:
        text = f.read()
    if MARKER.search(text):
        with open(path) as f:
            ir = f.read()
        ir = embed(ir, source, text)
        with open(path, "w") as f:
            f.write(ir)
