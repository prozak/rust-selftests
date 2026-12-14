"""Hermetic tests for translint's maps-sections class: a built object must
not carry two ELF sections of one map-section name (rustc puts an immutable
`static` map in a second, read-only `.maps`, which libbpf's linker never
looks at; issue #75).

No build tree: the objects are synthesized here and read back with the
prover's own ELF reader.
"""
import os
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import translint  # noqa: E402
from bpfelf import BpfElf  # noqa: E402

W, A = 0x1, 0x2


def write_object(path, sections):
    """An ELF64 LE relocatable with the null section, one 32-byte PROGBITS
    section per (name, flags, [symbol names]) in order, then .symtab,
    .strtab and .shstrtab. Each symbol is a GLOBAL OBJECT at offset 0 of
    its section (plus a STT_SECTION symbol per section, as llc emits)."""
    shstr, strtab = b"\0", b"\0"

    def add(table, text):
        return len(table), table + text.encode() + b"\0"

    names = []
    for sname, _flags, _syms in sections:
        off, shstr = add(shstr, sname)
        names.append(off)
    syms = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
    nlocal = 1
    for i in range(len(sections)):
        syms += struct.pack("<IBBHQQ", 0, 3, 0, i + 1, 0, 0)   # STT_SECTION
        nlocal += 1
    for i, (_sname, _flags, symnames) in enumerate(sections):
        for y in symnames:
            off, strtab = add(strtab, y)
            syms += struct.pack("<IBBHQQ", off, (1 << 4) | 1, 0, i + 1, 0, 32)
    symtab_name, shstr = add(shstr, ".symtab")
    strtab_name, shstr = add(shstr, ".strtab")
    shstr_name, shstr = add(shstr, ".shstrtab")

    body = bytearray()
    data_off = []
    for _ in sections:
        data_off.append(64 + len(body))
        body += b"\0" * 32
    symtab_off = 64 + len(body)
    body += syms
    strtab_off = 64 + len(body)
    body += strtab
    shstr_off = 64 + len(body)
    body += shstr
    while len(body) % 8:
        body += b"\0"
    shoff = 64 + len(body)
    n = len(sections) + 4
    symtab_idx = len(sections) + 1

    out = bytearray(b"\x7fELF\x02\x01\x01" + b"\0" * 9)
    out += struct.pack("<HHI", 1, 247, 1)                    # ET_REL, EM_BPF
    out += struct.pack("<QQQ", 0, 0, shoff)
    out += struct.pack("<IHHHHHH", 0, 64, 0, 0, 64, n, n - 1)
    out += body

    def shdr(name_off, typ, flags, off, size, link=0, info=0, align=1, ent=0):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, 0, off, size,
                           link, info, align, ent)

    out += shdr(0, 0, 0, 0, 0, align=0)
    for i, (_sname, flags, _syms) in enumerate(sections):
        out += shdr(names[i], 1, flags, data_off[i], 32, align=8)
    out += shdr(symtab_name, 2, 0, symtab_off, len(syms),
                link=symtab_idx + 1, info=nlocal, align=8, ent=24)
    out += shdr(strtab_name, 3, 0, strtab_off, len(strtab))
    out += shdr(shstr_name, 3, 0, shstr_off, len(shstr))
    with open(path, "wb") as f:
        f.write(bytes(out))


@pytest.fixture
def lint_obj(tmp_path, monkeypatch):
    """Write bld/t.bpf.o under a scratch repo and run the class on it."""
    (tmp_path / "bld").mkdir()
    monkeypatch.setattr(translint, "REPO", str(tmp_path))

    def run(sections):
        write_object(str(tmp_path / "bld" / "t.bpf.o"), sections)
        return translint.check_maps_sections("t")
    return run


def test_the_helper_lists_every_section_of_a_duplicated_name(tmp_path):
    obj = str(tmp_path / "t.bpf.o")
    write_object(obj, [(".maps", W | A, ["hash", "ringbuf"]),
                       (".text", A | 0x4, []),
                       (".maps", A, ["array"])])
    assert translint.duplicate_map_sections(BpfElf(obj)) == {
        ".maps": [(1, W | A, ["hash", "ringbuf"]), (3, A, ["array"])]}


def test_one_maps_section_is_clean(lint_obj):
    assert lint_obj([(".maps", W | A, ["hash", "array"])]) == []


def test_a_read_only_second_maps_section_is_an_error(lint_obj):
    (level, text), = lint_obj([(".maps", W | A, ["hash"]),
                               (".maps", A, ["array"])])
    assert level == "ERROR"
    assert text.startswith("2 sections named .maps (flags WA, A): ")
    assert "will not find array " in text and "hash" not in text
    assert "static mut" in text and "\n" not in text


def test_the_maps_the_linker_misses_are_named_whatever_the_order(lint_obj):
    (_level, text), = lint_obj([(".maps", A, ["array"]),
                                (".maps", W | A, ["hash", "ringbuf"])])
    assert "(flags A, WA)" in text and "will not find hash, ringbuf " in text


@pytest.mark.parametrize("sections", [
    [(".maps", W | A, ["hash", "ringbuf"]), (".maps", A, ["array"])],
    [(".maps", A, ["array"]), (".maps", W | A, ["hash", "ringbuf"])]],
    ids=["writable-first", "read-only-first"])
def test_the_map_to_make_mutable_is_the_read_only_one_whatever_the_order(
        lint_obj, sections):
    (_level, text), = lint_obj(sections)
    fix = text.split(" — ", 1)[1]
    assert "the immutable `static` map(s) array `static mut`" in fix
    assert "hash" not in fix and "ringbuf" not in fix
    assert "\n" not in text


def test_all_writable_sections_name_no_map_as_immutable(lint_obj):
    (_level, text), = lint_obj([(".maps", W | A, ["hash"]),
                                (".maps", W | A, ["array"])])
    assert "will not find array " in text
    fix = text.split(" — ", 1)[1]
    assert "every `static` map in .maps must be `static mut`" in fix
    assert "immutable" not in fix and "hash" not in fix and "array" not in fix


def test_flag_letters_include_retain_and_exclude():
    assert translint.flag_letters(W | A | 0x200000 | 0x80000000) == "WARE"


@pytest.mark.parametrize("other", [".maps.foo", ".rodata", ".data"])
def test_a_differently_named_section_is_clean(lint_obj, other):
    assert lint_obj([(".maps", W | A, ["hash"]), (other, A, ["x"])]) == []


def test_a_duplicated_maps_subsection_is_an_error(lint_obj):
    (level, text), = lint_obj([(".maps.foo", W | A, ["a"]),
                               (".maps", W | A, ["hash"]),
                               (".maps.foo", A, ["b"])])
    assert level == "ERROR" and "sections named .maps.foo" in text


@pytest.mark.parametrize("allow", [False, True])
def test_lint_reports_the_class_and_honours_allow(tmp_path, monkeypatch, allow):
    for d in ("bld", "progs", "c"):
        (tmp_path / d).mkdir()
    monkeypatch.setattr(translint, "REPO", str(tmp_path))
    monkeypatch.setattr(translint, "C_OBJ_DIR", str(tmp_path / "c"))
    monkeypatch.setattr(translint, "C_PROGS", str(tmp_path / "c"))
    write_object(str(tmp_path / "bld" / "t.bpf.o"),
                 [(".maps", W | A, ["hash"]), (".maps", A, ["array"])])
    (tmp_path / "progs" / "t.rs").write_text(
        "// translint: allow(maps-sections) test\n" if allow else "\n")
    got = [(lvl, cls) for lvl, cls, _ in translint.lint("t")]
    assert got == ([] if allow else [("ERROR", "maps-sections")])


def test_a_missing_or_unreadable_object_is_skipped(lint_obj, tmp_path):
    assert translint.check_maps_sections("absent") == []
    (tmp_path / "bld" / "junk.bpf.o").write_bytes(b"not an elf")
    assert translint.check_maps_sections("junk") == []
