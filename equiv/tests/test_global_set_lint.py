"""Hermetic tests for translint's global-set class: the Rust object must
define the C object's global data symbols. The internalize pass keeps only
the C object's global names, so a license spelled `_license` where the C
says `LICENSE` vanishes and the object loads as non-GPL (issue #70); a
`LICENSE` that keeps its name but leaves the license section does too.

No build tree: the comparison is a pure function over name -> section
dicts, the symbol filter runs on a stand-in for a parsed object, and the
lint() wiring runs on a stubbed reader.
"""
import os
import struct
import sys
from types import SimpleNamespace

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import translint  # noqa: E402
from bpfelf import Section, Symbol  # noqa: E402

LOCAL, GLOBAL, WEAK = 0, 1, 2
NOTYPE, OBJECT, FUNC, SECTION = 0, 1, 2, 3
DEFAULT, INTERNAL, HIDDEN, PROTECTED = 0, 1, 2, 3
MISSING = translint.GLOBAL_SET_MISSING_LEVEL


def test_missing_globals_are_warnings_until_the_corpus_is_fixed():
    # Issue #70: the intended level is ERROR; it stays WARN until the
    # corpus hits listed on #70 are fixed. Promoting means changing the
    # constant AND this assertion.
    assert translint.GLOBAL_SET_MISSING_LEVEL == "WARN"


def compare(want, got, got_sections=None):
    if got_sections is None:
        got_sections = set(got.values())
    return translint.compare_global_sets(want, got, got_sections)


def test_equal_sets_are_clean():
    s = {"LICENSE": "license", "counter": ".bss", "cfg": ".rodata"}
    assert compare(s, dict(s)) == []


def test_a_missing_license_with_no_license_section_loads_as_non_gpl():
    (level, text), = compare({"LICENSE": "license", "x": ".bss"},
                             {"x": ".bss"}, {".bss", ".text"})
    assert level == MISSING
    assert text == ("C global 'LICENSE' (license section) is missing: the "
                    "Rust object has no license and loads as non-GPL")


def test_a_license_under_another_name_is_named_and_warned_as_extra():
    got = compare({"LICENSE": "license"}, {"_license": "license"})
    assert got == [
        (MISSING, "C global 'LICENSE' (license section) is missing: the "
                  "Rust object names its license '_license' instead"),
        ("WARN", "extra global '_license' (license): the skeleton gets a "
                 "member the C object has not")]
    assert "non-GPL" not in got[0][1]


def test_a_license_section_without_a_global_is_not_called_absent():
    (level, text), = compare({"LICENSE": "license"}, {}, {"license"})
    assert level == MISSING
    assert "license section has no global symbol" in text
    assert "non-GPL" not in text and "has no license section" not in text


@pytest.mark.parametrize("sec", [".bss", ".data", ".rodata", ".maps"])
def test_a_missing_data_global_is_an_error(sec):
    (level, text), = compare({"done": sec, "pid": ".bss"}, {"pid": ".bss"})
    assert level == MISSING
    assert text == f"C global 'done' ({sec}) is missing from the Rust object"


def test_an_extra_rust_global_is_only_a_warning():
    assert compare({"pid": ".bss"}, {"pid": ".bss", "scratch": ".data"}) == [
        ("WARN", "extra global 'scratch' (.data): the skeleton gets a member "
                 "the C object has not")]


def test_a_shared_non_license_name_in_another_section_is_not_reported():
    # private-layout and maps-sections own where these sit
    assert compare({"cfg": ".rodata", "m": ".maps"},
                   {"cfg": ".data", "m": ".bss"}) == []


@pytest.mark.parametrize("sec", [".data", ".rodata"])
def test_a_license_with_the_c_name_outside_license_loads_as_non_gpl(sec):
    # a LICENSE that lost #[link_section = "license"] keeps its name (the
    # internalize pass keeps it) but the object has no license section
    (level, text), = compare({"LICENSE": "license", "x": ".bss"},
                             {"LICENSE": sec, "x": ".bss"},
                             {sec, ".bss", ".text"})
    assert level == MISSING
    assert text == (f"C global 'LICENSE' (license section) is in {sec}: the "
                    f"Rust object has no license and loads as non-GPL")


def test_a_misplaced_license_beside_a_license_section_is_not_non_gpl():
    (level, text), = compare({"LICENSE": "license"}, {"LICENSE": ".data"},
                             {".data", "license"})
    assert level == MISSING
    assert text == ("C global 'LICENSE' (license section) is in .data: "
                    "outside the Rust object's license section")
    assert "non-GPL" not in text


def test_a_license_in_license_on_both_sides_is_clean():
    assert compare({"LICENSE": "license"}, {"LICENSE": "license"},
                   {"license", ".text"}) == []


def test_findings_are_missing_first_then_extra_each_sorted_by_name():
    got = compare({"b": ".bss", "a": ".bss"}, {"z": ".bss", "y": ".data"})
    assert [(lvl, t.split("'")[1]) for lvl, t in got] == [
        (MISSING, "a"), (MISSING, "b"), ("WARN", "y"), ("WARN", "z")]


def test_a_misplaced_license_sorts_with_the_missing_globals():
    got = compare({"c": ".bss", "LICENSE": "license", "a": ".bss"},
                  {"LICENSE": ".rodata", "z": ".bss"})
    assert [(lvl, t.split("'")[1]) for lvl, t in got] == [
        (MISSING, "LICENSE"), (MISSING, "a"), (MISSING, "c"), ("WARN", "z")]


def fake_elf(symbols):
    """A parsed-object stand-in: sections 0 (null) .. 4 and a .symtab, and
    one Symbol per (name, bind, type, shndx[, visibility]). The symtab's
    data carries each symbol's st_other, which BpfElf does not parse."""
    names = ["", ".text", ".bss", "license", ".maps"]
    syms = [t if len(t) == 5 else t + (DEFAULT,) for t in symbols]
    symtab = b"".join(struct.pack("<IBBHQQ", 0, (bind << 4) | typ, vis,
                                  shndx, 0, 8)
                      for _n, bind, typ, shndx, vis in syms)
    sections = [Section(i, n, 1, 0, 0, 0, 0, 0, 0, b"")
                for i, n in enumerate(names)]
    sections.append(Section(len(names), ".symtab", 2, 0, 0, len(symtab), 0,
                            0, 24, symtab))
    return SimpleNamespace(
        sections=sections,
        symbols=[Symbol(i, name, 0, 8, bind, typ, shndx)
                 for i, (name, bind, typ, shndx, _vis) in enumerate(syms)])


def test_global_and_weak_defined_objects_are_collected():
    elf = fake_elf([("pid", GLOBAL, OBJECT, 2),
                    ("LICENSE", GLOBAL, OBJECT, 3),
                    ("__bpf_usdt_specs", WEAK, OBJECT, 4)])
    assert translint.global_objects(elf) == {
        "pid": ".bss", "LICENSE": "license", "__bpf_usdt_specs": ".maps"}


@pytest.mark.parametrize("sym", [
    ("hidden_static", LOCAL, OBJECT, 2),
    ("prog", GLOBAL, FUNC, 1),
    ("weak_fn", WEAK, FUNC, 1),
    ("ext", GLOBAL, OBJECT, 0),
    ("weak_ext", WEAK, OBJECT, 0),
    (".bss", LOCAL, SECTION, 2),
    ("label", GLOBAL, NOTYPE, 2),
    ("", GLOBAL, OBJECT, 2),
    ("ghead", GLOBAL, OBJECT, 2, HIDDEN),
    ("glock", GLOBAL, OBJECT, 2, INTERNAL),
    ("weak_hidden", WEAK, OBJECT, 2, HIDDEN)],
    ids=["local", "func", "weak-func", "undefined", "weak-undefined",
         "section", "notype", "unnamed", "hidden", "internal",
         "weak-hidden"])
def test_other_symbols_are_ignored(sym):
    elf = fake_elf([("pid", GLOBAL, OBJECT, 2), sym])
    assert translint.global_objects(elf) == {"pid": ".bss"}


def test_a_protected_global_counts():
    elf = fake_elf([("pid", GLOBAL, OBJECT, 2, PROTECTED)])
    assert translint.global_objects(elf) == {"pid": ".bss"}


def test_an_object_without_a_symtab_reads_every_symbol_as_default():
    elf = fake_elf([("pid", GLOBAL, OBJECT, 2)])
    elf.sections.pop()
    assert translint.global_objects(elf) == {"pid": ".bss"}


def hidden_pair(c_syms, rust_syms):
    return compare(translint.global_objects(fake_elf(c_syms)),
                   translint.global_objects(fake_elf(rust_syms)))


def test_a_hidden_c_global_missing_in_rust_is_not_reported():
    # C `private(A) struct bpf_spin_lock glock;` is GLOBAL HIDDEN; the Rust
    # translation's private static is LOCAL with a mangled name
    assert hidden_pair([("pid", GLOBAL, OBJECT, 2),
                        ("glock", GLOBAL, OBJECT, 2, HIDDEN)],
                       [("pid", GLOBAL, OBJECT, 2),
                        ("_RNvCs1_4t5glock", LOCAL, OBJECT, 2)]) == []


def test_a_hidden_rust_global_is_not_an_extra():
    assert hidden_pair([("pid", GLOBAL, OBJECT, 2)],
                       [("pid", GLOBAL, OBJECT, 2),
                        ("glock", GLOBAL, OBJECT, 2, HIDDEN)]) == []


def test_a_special_section_index_is_shown_as_the_number():
    elf = fake_elf([("abs", GLOBAL, OBJECT, 0xfff1)])
    assert translint.global_objects(elf) == {"abs": "shndx 0xfff1"}


@pytest.fixture
def scratch(tmp_path, monkeypatch):
    """A scratch repo whose objects global_set() is stubbed to describe:
    `objs` maps 'c' / 'rust' to (globals, sections) or None (unreadable)."""
    for d in ("bld", "progs", "c"):
        (tmp_path / d).mkdir()
    monkeypatch.setattr(translint, "REPO", str(tmp_path))
    monkeypatch.setattr(translint, "C_OBJ_DIR", str(tmp_path / "c"))
    monkeypatch.setattr(translint, "C_PROGS", str(tmp_path / "c"))
    objs = {}

    def stub(path):
        c_dir = str(tmp_path / "c") + os.sep
        return objs.get("c" if path.startswith(c_dir) else "rust")
    monkeypatch.setattr(translint, "global_set", stub)
    return tmp_path, objs


@pytest.mark.parametrize("allow", [False, True])
def test_lint_reports_the_class_and_honours_allow(scratch, allow):
    tmp_path, objs = scratch
    objs["c"] = ({"LICENSE": "license"}, {"license"})
    objs["rust"] = ({}, {".text"})
    (tmp_path / "progs" / "t.rs").write_text(
        "// translint: allow(global-set) test\n" if allow else "\n")
    got = [(lvl, cls) for lvl, cls, _ in translint.lint("t")]
    assert got == ([] if allow else [(MISSING, "global-set")])


@pytest.mark.parametrize("missing", ["c", "rust"])
def test_an_unreadable_object_is_skipped(scratch, missing):
    _tmp_path, objs = scratch
    objs["c"] = ({"LICENSE": "license"}, {"license"})
    objs["rust"] = ({}, set())
    objs[missing] = None
    assert list(translint.check_global_set("t")) == []


def test_global_set_reads_nothing_from_an_absent_or_junk_file(tmp_path):
    assert translint.global_set(str(tmp_path / "absent.bpf.o")) is None
    junk = tmp_path / "junk.bpf.o"
    junk.write_bytes(b"not an elf")
    assert translint.global_set(str(junk)) is None
