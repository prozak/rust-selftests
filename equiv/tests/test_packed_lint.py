"""Hermetic tests for translint's packed class: a `#[repr(packed)]` Rust
struct must have the layout of the same-named struct in the C object's BTF
(issue #21). `packed` where the C struct has padding shrinks it and moves
its members, so a map value or a kernel struct is read at the wrong place;
`packed` on a struct whose C layout needs none only lowers its alignment.

No build tree: the source scan and the comparison are pure functions, the
BTF reader runs on synthesized objects, and the lint() wiring runs on a
stubbed reader.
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


# ---- the source side ------------------------------------------------------

@pytest.mark.parametrize("src", [
    "#[repr(C, packed)]\nstruct Hdr { a: u8 }",
    "#[repr(packed)]\nstruct Hdr { a: u8 }",
    "#[repr(C, packed(1))]\nstruct Hdr { a: u8 }",
    "#[repr(packed, C)]\nstruct Hdr { a: u8 }",
    "#[repr( C , packed )]\npub struct Hdr { a: u8 }",
    "#[repr(C, packed)]\npub(crate) struct Hdr { a: u8 }",
    "#[repr(C, packed)]\n#[derive(Clone, Copy)]\n#[derive(Debug)]\n"
    "#[allow(dead_code)]\nstruct Hdr { a: u8 }",
    "#[repr(C)]\n#[repr(packed)]\nstruct Hdr { a: u8 }",
    "#[derive(Clone, Copy)]\n#[repr(C, packed)]\nstruct Hdr { a: u8 }",
    "#[repr(C, packed)]\n#[doc = \"[x]\"]\nstruct Hdr { a: u8 }",
], ids=["C-packed", "packed", "packed-1", "packed-C", "spaces-pub",
        "pub-crate", "attrs-between", "two-reprs", "derive-before", "doc"])
def test_each_packed_spelling_is_found(src):
    assert translint.packed_types(src) == [("struct", "Hdr", 1)]


def test_a_packed_union_is_found():
    assert translint.packed_types(
        "#[repr(C, packed)]\n#[derive(Clone, Copy)]\npub union U { a: u32 }"
    ) == [("union", "U", 1)]


@pytest.mark.parametrize("src, n", [
    ("#[repr(C, packed(4))]\nstruct Hdr { a: u32 }", 4),
    ("#[repr(packed(2))]\nstruct Hdr { a: u32 }", 2),
    ("#[repr(C)]\n#[repr(packed( 2 ))]\nstruct Hdr { a: u32 }", 2),
], ids=["packed-4", "packed-2", "two-reprs-packed-2"])
def test_packed_n_is_found_with_its_n(src, n):
    assert translint.packed_types(src) == [("struct", "Hdr", n)]


@pytest.mark.parametrize("src", [
    "#[repr(C, packed)]\n#[btf]\nstruct Hdr { a: u32 }",
    "#[btf]\n#[repr(C, packed)]\nstruct Hdr { a: u32 }",
    "#[btf]\n#[derive(Clone, Copy)]\n#[repr(C, packed)]\nstruct Hdr { a: u32 }",
    "#[repr(C, packed)]\n#[derive(Clone, Copy)]\n#[btf]\nstruct Hdr { a: u32 }",
    "#[btf(flavor = v1)]\n#[repr(C, packed)]\nstruct Hdr { a: u32 }",
    "#[repr(C, packed(2))]\n#[btf_macros::btf]\nstruct Hdr { a: u32 }",
], ids=["after", "before", "before-derive", "after-derive", "flavor",
        "qualified"])
def test_a_btf_type_is_skipped(src):
    # #[btf] views are partial CO-RE views of kernel structs, relocated at load
    assert translint.packed_types(src) == []


def test_btf_tag_is_not_btf():
    assert translint.packed_types(
        '#[btf_tag(decl_tag = "x")]\n#[repr(C, packed)]\nstruct Hdr { a: u8 }'
    ) == [("struct", "Hdr", 1)]


def test_a_btf_type_does_not_hide_the_next_one():
    src = ("#[btf]\n#[repr(C, packed)]\nstruct A { a: u8 }\n"
           "#[repr(C, packed)]\nstruct B { b: u8 }\n")
    assert translint.packed_types(src) == [("struct", "B", 1)]


@pytest.mark.parametrize("src", [
    "#[repr(C)]\nstruct Hdr { a: u32 }",
    "#[repr(C, align(8))]\nstruct Hdr { a: u32 }",
    "#[repr(C, packed)]\nconst X: u8 = 0;\nstruct Hdr { a: u32 }",
    "#[repr(C, packed)]\nenum E { A }",
], ids=["repr-C", "align", "not-the-next-item", "enum"])
def test_other_reprs_are_not_this_class(src):
    assert translint.packed_types(src) == []


def test_several_types_in_order():
    src = ("#[repr(C, packed)]\nstruct A { a: u8 }\n"
           "#[repr(C)]\nstruct B { b: u32 }\n"
           "#[repr(C, packed)]\n#[derive(Clone, Copy)]\nunion C { c: u8 }\n")
    assert translint.packed_types(src) == [("struct", "A", 1),
                                           ("union", "C", 1)]


def test_a_comment_mentioning_packed_is_not_a_type(tmp_path, monkeypatch):
    # lint() strips comments before scanning; check through check_packed's
    # input the way lint() builds it
    raw = ("// #[repr(C, packed)]\n// struct Hdr { a: u8 }\n"
           "/* #[repr(packed)]\nstruct Other { a: u8 } */\n"
           "#[repr(C)]\nstruct Plain { a: u8 }\n")
    seen = []
    monkeypatch.setattr(translint, "check_packed",
                        lambda name, rs: seen.append(translint.packed_types(rs)) or [])
    lint_scratch(tmp_path, monkeypatch, raw)
    translint.lint("t")
    assert seen == [[]]


# ---- the comparison --------------------------------------------------------

def L(size, members, natural=True, kind="struct"):
    """A layout: members as (name, byte offset) or (name, bit offset, 'bit')."""
    return (kind, size,
            tuple((m[0], m[1] if len(m) == 3 else 8 * m[1]) for m in members),
            natural)


PADDED_C = L(16, [("a", 0), ("b", 4), ("c", 8)])          # natural, padded
PACKED_RUST = L(13, [("a", 0), ("b", 1), ("c", 5)])


def test_a_rust_only_type_is_not_compared():
    assert translint.compare_packed("Hdr", None, [PACKED_RUST]) == []
    assert translint.compare_packed("Hdr", [], [PACKED_RUST]) == []
    assert translint.compare_packed("Hdr", [], []) == []


def test_a_type_missing_from_the_rust_btf_is_a_note():
    assert translint.compare_packed("iphdr", [PADDED_C], None) == [
        ("NOTE", "iphdr: struct, repr(packed), but not in the Rust object's "
                 "BTF — not compared with the C struct")]
    assert translint.compare_packed("u", [PADDED_C], [], kind="union") == [
        ("NOTE", "u: union, repr(packed), but not in the Rust object's "
                 "BTF — not compared with the C struct")]


def test_packing_a_padded_c_struct_is_a_warning():
    assert translint.compare_packed("X", [PADDED_C], [PACKED_RUST]) == [
        ("WARN", "X: struct, repr(packed) layout differs from the C struct: "
                 "size 13, C 16; member 'b' at byte 1, C 4; "
                 "member 'c' at byte 5, C 8")]


def test_only_the_size_may_differ():
    (level, text), = translint.compare_packed(
        "X", [L(8, [("a", 0), ("b", 4)])], [L(5, [("a", 0), ("b", 4)])])
    assert level == "WARN"
    assert text.endswith("from the C struct: size 5, C 8")


def test_at_most_four_members_are_listed():
    c = L(64, [(f"m{i}", 8 * i) for i in range(6)])
    rust = L(64, [(f"m{i}", 8 * i + 1) for i in range(6)])
    (_level, text), = translint.compare_packed("X", [c], [rust])
    assert text.count("member '") == 4
    assert text.endswith("member 'm3' at byte 25, C 24; ...")


def test_an_offset_off_a_byte_boundary_is_shown_in_bits():
    c = L(4, [("lo", 0, "bit"), ("hi", 4, "bit")])
    rust = L(4, [("lo", 0, "bit"), ("hi", 12, "bit")])
    (_level, text), = translint.compare_packed("X", [c], [rust])
    assert text.endswith("member 'hi' at bit 12, C 4")


def test_members_only_one_side_has_are_not_compared():
    # a Rust `_pad`, and C's anonymous union (unnamed in BTF)
    c = L(16, [("a", 0), ("", 4), ("b", 8)], natural=False)
    rust = L(16, [("a", 0), ("_pad", 4), ("b", 8)])
    assert translint.compare_packed("X", [c], [rust]) == []


def test_a_layout_the_c_struct_needs_no_packing_for_is_a_note():
    c = L(8, [("a", 0), ("b", 4)], natural=True)
    rust = L(8, [("a", 0), ("b", 4)], natural=True)
    assert translint.compare_packed("X", [c], [rust]) == [
        ("NOTE", "X: struct, repr(packed) changes no size or offset (the C "
                 "layout needs no packing) — it only lowers the alignment to "
                 "1; drop it unless the C declaration is packed")]


def test_a_match_on_other_member_names_is_no_note():
    # Rust `a: u8, rest: u32` (rest at byte 1) against a natural C struct of
    # `a` and four u8s: only `a` is compared, the layouts "match", but
    # dropping `packed` would move `rest` — the Rust layout is not natural
    c = L(8, [("a", 0), ("b", 1), ("c", 2), ("d", 3), ("e", 4)], natural=True)
    rust = L(8, [("a", 0), ("rest", 1)], natural=False)
    assert translint.compare_packed("X", [c], [rust]) == []


def test_packed_n_that_moves_a_member_is_a_warning():
    # #[repr(C, packed(2))] struct s { a: u8, b: u32 }: 6 bytes, b at 2
    c = L(8, [("a", 0), ("b", 4)])
    rust = L(6, [("a", 0), ("b", 2)], natural=False)
    assert translint.compare_packed("s", [c], [rust], pack=2) == [
        ("WARN", "s: struct, repr(packed(2)) layout differs from the C "
                 "struct: size 6, C 8; member 'b' at byte 2, C 4")]


def test_packed_n_matching_a_natural_c_layout_is_silent():
    # packed(2) on { u16 a; u16 b; } changes nothing, and does not lower the
    # alignment to 1: no "drop it" note
    c = L(4, [("a", 0), ("b", 2)])
    rust = L(4, [("a", 0), ("b", 2)])
    assert translint.compare_packed("s", [c], [rust], pack=2) == []
    assert translint.compare_packed("s", [c], [rust], pack=1) != []


@pytest.mark.parametrize("c, rust", [
    ([PADDED_C], None),
    ([PADDED_C], [PACKED_RUST]),
    ([L(8, [("a", 0), ("b", 4)])], [L(8, [("a", 0), ("b", 4)])]),
], ids=["not-in-rust", "warn", "note"])
@pytest.mark.parametrize("kind", ["struct", "union"])
def test_each_message_opens_with_the_bare_type_name(c, rust, kind):
    # emit() matches allow(packed:<text before the first colon>)
    if kind == "union":
        c = [(kind,) + ly[1:] for ly in c]
        rust = rust and [(kind,) + ly[1:] for ly in rust]
    (_level, text), = translint.compare_packed("hdr", c, rust, kind=kind)
    assert text.split(":", 1)[0] == "hdr"


def test_a_match_with_a_packed_c_struct_is_clean():
    c = L(12, [("a", 0), ("b", 4)], natural=False)   # int a; long long b; packed
    assert translint.compare_packed("s", [c], [L(12, [("a", 0), ("b", 4)])]) == []


def test_any_of_several_c_types_of_the_name_may_match():
    other = L(16, [("a", 0), ("b", 8)])
    packed = L(12, [("a", 0), ("b", 4)], natural=False)
    rust = L(12, [("a", 0), ("b", 4)])
    assert translint.compare_packed("s", [other, packed], [rust]) == []


def test_a_union_does_not_match_a_struct_of_the_name():
    c = L(4, [("a", 0)], kind="union")
    rust = L(4, [("a", 0)])
    assert translint.compare_packed("X", [c], [rust]) == [
        ("WARN", "X: struct, repr(packed) layout differs from the C union: "
                 "kind struct, C union")]


def test_a_mismatch_is_reported_against_a_c_type_of_the_same_kind():
    union = L(4, [("a", 0)], kind="union")
    struct_ = L(8, [("a", 0)])
    (_level, text), = translint.compare_packed("X", [union, struct_],
                                               [L(5, [("a", 0)])])
    assert text.endswith("from the C struct: size 5, C 8")


def test_each_rust_type_of_the_name_is_compared_once():
    good = L(12, [("a", 0), ("b", 4)])
    bad = L(9, [("a", 0), ("b", 1)])
    c = [L(12, [("a", 0), ("b", 4)], natural=False)]
    got = translint.compare_packed("s", c, [bad, good, bad])
    assert [lvl for lvl, _ in got] == ["WARN"]


# ---- the object side: a synthetic BTF --------------------------------------

class Btf:
    """Accumulates BTF types; ids start at 1 in the order they are added."""

    def __init__(self):
        self.types, self.strings, self.n = b"", b"\0", 0

    def s(self, text):
        if not text:
            return 0
        off = len(self.strings)
        self.strings += text.encode() + b"\0"
        return off

    def add(self, raw):
        self.types += raw
        self.n += 1
        return self.n

    def int(self, name, size, bits=None):
        return self.add(struct.pack("<IIII", self.s(name), 1 << 24, size,
                                    8 * size if bits is None else bits))

    def ptr(self, to):
        return self.add(struct.pack("<III", 0, 2 << 24, to))

    def array(self, elem, n):
        return self.add(struct.pack("<III", 0, 3 << 24, 0)
                        + struct.pack("<III", elem, elem, n))

    def typedef(self, name, to):
        return self.add(struct.pack("<III", self.s(name), 8 << 24, to))

    def comp(self, name, size, members, union=False, kflag=False):
        """members: (name, type id, bit offset[, bitfield size])."""
        raw = struct.pack("<III", self.s(name),
                          (int(kflag) << 31) | ((5 if union else 4) << 24)
                          | len(members), size)
        for m in members:
            off = m[2] | (m[3] << 24 if len(m) == 4 else 0)
            raw += struct.pack("<III", self.s(m[0]), m[1], off)
        return self.add(raw)

    def write(self, path):
        btf = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(self.types),
                          len(self.types), len(self.strings))
        btf += self.types + self.strings
        shstr = b"\0.BTF\0.shstrtab\0"
        shoff = 64 + len(btf) + len(shstr)
        out = bytearray(b"\x7fELF\x02\x01\x01" + b"\0" * 9)
        out += struct.pack("<HHI", 1, 247, 1)                # ET_REL, EM_BPF
        out += struct.pack("<QQQ", 0, 0, shoff)
        out += struct.pack("<IHHHHHH", 0, 64, 0, 0, 64, 3, 2)
        out += btf + shstr

        def shdr(name_off, typ, off, size, align):
            return struct.pack("<IIQQQQIIQQ", name_off, typ, 0, 0, off, size,
                               0, 0, align, 0)

        out += shdr(0, 0, 0, 0, 0)
        out += shdr(1, 1, 64, len(btf), 4)                   # .BTF
        out += shdr(6, 3, 64 + len(btf), len(shstr), 1)      # .shstrtab
        open(path, "wb").write(bytes(out))


def read(tmp_path, b, names):
    obj = str(tmp_path / "t.bpf.o")
    b.write(obj)
    return translint.struct_layouts(obj, names)


def test_reads_size_members_and_a_padded_struct_as_natural(tmp_path):
    b = Btf()
    u8, u32 = b.int("u8", 1), b.int("u32", 4)
    b.comp("hdr", 8, [("a", u8, 0), ("b", u32, 32)])
    b.comp("other", 1, [("x", u8, 0)])
    assert read(tmp_path, b, {"hdr"}) == {
        "hdr": [("struct", 8, (("a", 0), ("b", 32)), True)]}


def test_a_misaligned_member_is_not_natural(tmp_path):
    b = Btf()
    u8, u32 = b.int("u8", 1), b.int("u32", 4)
    b.comp("hdr", 5, [("a", u8, 0), ("b", u32, 8)])
    (layout,) = read(tmp_path, b, {"hdr"})["hdr"]
    assert layout[3] is False


def test_a_size_short_of_the_alignment_is_not_natural(tmp_path):
    # int a; long long b; __attribute__((packed)): b sits at 4 (not 8)
    b = Btf()
    u32, u64 = b.int("int", 4), b.int("long long", 8)
    b.comp("s", 12, [("a", u32, 0), ("b", u64, 32)])
    b.comp("t", 12, [("b", u64, 0), ("a", u32, 64)])     # only the tail short
    got = read(tmp_path, b, {"s", "t"})
    assert got["s"][0][3] is False and got["t"][0][3] is False


def test_alignment_follows_pointers_arrays_typedefs_and_nesting(tmp_path):
    b = Btf()
    u8, u16 = b.int("u8", 1), b.int("u16", 2)
    p = b.ptr(u8)
    arr = b.array(u16, 3)                                 # align 2
    td = b.typedef("__be16", u16)
    inner = b.comp("inner", 16, [("p", p, 0), ("c", u8, 64)])   # align 8
    b.comp("ok", 32, [("a", u8, 0), ("arr", arr, 16), ("t", td, 64),
                      ("in", inner, 128)])
    b.comp("bad_arr", 7, [("a", u8, 0), ("arr", arr, 8)])
    b.comp("bad_nest", 17, [("a", u8, 0), ("in", inner, 8)])
    b.comp("bad_ptr", 12, [("a", u8, 0), ("p", p, 32)])
    got = read(tmp_path, b, {"ok", "bad_arr", "bad_nest", "bad_ptr"})
    assert {n: ls[0][3] for n, ls in got.items()} == {
        "ok": True, "bad_arr": False, "bad_nest": False, "bad_ptr": False}


def test_int128_aligns_to_16(tmp_path):
    # struct { __u64 a; __int128 b; }: b at 8 / size 24 needs packing,
    # b at 16 / size 32 is what C gives it
    b = Btf()
    u64, i128 = b.int("__u64", 8), b.int("__int128", 16)
    b.comp("packed", 24, [("a", u64, 0), ("b", i128, 64)])
    b.comp("natural", 32, [("a", u64, 0), ("b", i128, 128)])
    got = read(tmp_path, b, {"packed", "natural"})
    assert got["packed"][0][3] is False and got["natural"][0][3] is True
    # natural=True on the Rust side so only the C layout decides the note
    rust = ("struct", 24, (("a", 0), ("b", 64)), True)
    assert translint.compare_packed("packed", got["packed"], [rust]) == []


def test_bitfields_count_as_aligned(tmp_path):
    # struct iphdr { __u8 ihl:4, version:4; __u8 tos; __be16 tot_len; ... }
    b = Btf()
    u8, u16 = b.int("u8", 1), b.int("u16", 2)
    b.comp("iphdr", 4, [("ihl", u8, 0, 4), ("version", u8, 4, 4),
                        ("tos", u8, 8), ("tot_len", u16, 16)], kflag=True)
    bf = b.int("int", 4, bits=3)                          # non-kflag bitfield
    b.comp("legacy", 4, [("x", bf, 0), ("y", bf, 3)])
    got = read(tmp_path, b, {"iphdr", "legacy"})
    assert got["iphdr"] == [("struct", 4, (("ihl", 0), ("version", 4),
                                           ("tos", 8), ("tot_len", 16)), True)]
    assert got["legacy"][0][3] is True


def test_several_types_of_a_name_and_unions(tmp_path):
    b = Btf()
    u8, u32 = b.int("u8", 1), b.int("u32", 4)
    b.comp("s", 8, [("a", u8, 0), ("b", u32, 32)])
    b.comp("s", 5, [("a", u8, 0), ("b", u32, 8)])
    b.comp("u", 4, [("a", u8, 0), ("b", u32, 0)], union=True)
    b.comp("e", 0, [])
    got = read(tmp_path, b, {"s", "u", "e", "absent"})
    assert [ly[1] for ly in got["s"]] == [8, 5]
    assert got["u"] == [("union", 4, (("a", 0), ("b", 0)), True)]
    assert got["e"] == [("struct", 0, (), True)]
    assert "absent" not in got


def test_an_absent_junk_or_btf_less_object_reads_as_none(tmp_path):
    assert translint.struct_layouts(str(tmp_path / "absent.bpf.o"), {"s"}) is None
    junk = tmp_path / "junk.bpf.o"
    junk.write_bytes(b"not an elf")
    assert translint.struct_layouts(str(junk), {"s"}) is None


# ---- the lint() wiring -----------------------------------------------------

def lint_scratch(tmp_path, monkeypatch, src):
    for d in ("bld", "progs", "c"):
        (tmp_path / d).mkdir(exist_ok=True)
    monkeypatch.setattr(translint, "REPO", str(tmp_path))
    monkeypatch.setattr(translint, "C_OBJ_DIR", str(tmp_path / "c"))
    monkeypatch.setattr(translint, "C_PROGS", str(tmp_path / "c"))
    (tmp_path / "progs" / "t.rs").write_text(src)


@pytest.fixture
def scratch(tmp_path, monkeypatch):
    """A scratch repo whose struct_layouts() is stubbed: `objs` maps 'c' /
    'rust' to name -> layouts, or None (unreadable)."""
    objs = {"c": {}, "rust": {}}
    calls = []

    def stub(path, names):
        calls.append((path, set(names)))
        c_dir = str(tmp_path / "c") + os.sep
        return objs["c" if path.startswith(c_dir) else "rust"]
    monkeypatch.setattr(translint, "struct_layouts", stub)

    def run(src):
        lint_scratch(tmp_path, monkeypatch, src)
        return [m for m in translint.lint("t") if m[1] == "packed"]
    return run, objs, calls


SRC = "#[repr(C, packed)]\n#[derive(Clone, Copy)]\nstruct hdr { a: u8, b: u32 }\n"


@pytest.mark.parametrize("allow", [False, True])
def test_lint_reports_the_class_and_honours_allow(scratch, allow):
    run, objs, _calls = scratch
    objs["c"] = {"hdr": [PADDED_C]}
    objs["rust"] = {"hdr": [PACKED_RUST]}
    got = run(("// translint: allow(packed) the C is packed too\n" if allow
               else "") + SRC)
    assert got == ([] if allow else [
        ("WARN", "packed", "hdr: struct, repr(packed) layout differs from the "
                           "C struct: size 13, C 16; member 'b' at byte 1, C "
                           "4; member 'c' at byte 5, C 8")])


@pytest.mark.parametrize("allow, silenced", [
    ("packed:hdr", True), ("packed:other", False), ("packed:struct", False)])
def test_lint_honours_a_per_type_allow(scratch, allow, silenced):
    run, objs, _calls = scratch
    objs["c"] = {"hdr": [PADDED_C]}
    objs["rust"] = {"hdr": [PACKED_RUST]}
    got = run(f"// translint: allow({allow}) the C is packed too\n" + SRC)
    assert [lvl for lvl, _cls, _text in got] == ([] if silenced else ["WARN"])


def test_lint_skips_a_btf_view(scratch):
    run, objs, calls = scratch
    objs["c"] = {"hdr": [PADDED_C]}
    objs["rust"] = {"hdr": [PACKED_RUST]}
    assert run("#[btf]\n" + SRC) == []
    assert calls == []


def test_lint_passes_packed_n_through(scratch):
    run, objs, _calls = scratch
    objs["c"] = {"hdr": [L(8, [("a", 0), ("b", 4)])]}
    objs["rust"] = {"hdr": [L(6, [("a", 0), ("b", 2)], natural=False)]}
    got = run("#[repr(C, packed(2))]\nstruct hdr { a: u8, b: u32 }\n")
    assert got == [("WARN", "packed", "hdr: struct, repr(packed(2)) layout "
                    "differs from the C struct: size 6, C 8; member 'b' at "
                    "byte 2, C 4")]


def test_lint_notes_a_type_not_in_the_rust_btf(scratch):
    run, objs, _calls = scratch
    objs["c"] = {"hdr": [PADDED_C]}
    assert run(SRC) == [("NOTE", "packed", "hdr: struct, repr(packed), but not "
                         "in the Rust object's BTF — not compared with the C "
                         "struct")]


@pytest.mark.parametrize("missing", ["c", "rust"])
def test_an_unreadable_object_is_skipped(scratch, missing):
    run, objs, _calls = scratch
    objs["c"] = {"hdr": [PADDED_C]}
    objs["rust"] = {"hdr": [PACKED_RUST]}
    objs[missing] = None
    assert run(SRC) == []


def test_no_packed_type_reads_no_object(scratch):
    run, _objs, calls = scratch
    assert run("#[repr(C)]\nstruct hdr { a: u8 }\n") == []
    assert calls == []


def test_the_pristine_c_object_is_read_mid_swap(scratch, tmp_path):
    run, objs, calls = scratch
    (tmp_path / "c").mkdir(exist_ok=True)
    (tmp_path / "c" / "t.bpf.o.corig").write_bytes(b"")
    run(SRC)
    assert calls[0] == (str(tmp_path / "c" / "t.bpf.o.corig"), {"hdr"})
