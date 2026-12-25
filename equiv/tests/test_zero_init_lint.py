"""Hermetic tests for translint's zero-init class: a stack buffer the C
object zeroes before a helper writes into it must be zeroed by the Rust
object too (issue #20). A helper that fails or fills less than the buffer
may leave the rest as it was, so the two programs can read different bytes.

No build tree: the instruction walk runs on hand-assembled bytes, the
comparison is a pure function, the object reader runs on a synthesized ELF
and the lint() wiring on a stubbed reader.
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

COMM = 16              # bpf_get_current_comm(buf, size)
GETSOCKOPT = 57        # bpf_getsockopt(ctx, level, optname, optval, optlen)


def insn(op, dst=0, src=0, off=0, imm=0):
    return struct.pack("<BBhi", op, src << 4 | dst, off, imm)


def mov(dst, imm):
    return insn(0xB7, dst, imm=imm)


def mov_reg(dst, src):
    return insn(0xBF, dst, src)


def add(dst, imm):
    return insn(0x07, dst, imm=imm)


def st(off, imm=0, dst=10, op=0x7A):                     # u64 by default
    return insn(op, dst, off=off, imm=imm)


def stx(off, src, dst=10, op=0x7B):
    return insn(op, dst, src, off)


def call(helper, src=0):
    return insn(0x85, src=src, imm=helper)


def lddw(dst, value, src=0):
    return (insn(0x18, dst, src, imm=struct.unpack("<i", struct.pack(
        "<I", value & 0xFFFFFFFF))[0]) + insn(0, imm=value >> 32))


EXIT = insn(0x95)
COMM_CALL = (mov_reg(1, 10), add(1, -16), mov(2, 16), call(COMM))


def sites(*insns, relocated=()):
    return translint.output_buffer_sites(b"".join(insns), set(relocated))


# ---- the instruction walk --------------------------------------------------

def test_a_buffer_zeroed_by_immediate_stores():
    assert sites(st(-16), st(-8), *COMM_CALL, EXIT) == [(COMM, 16, "zeroed")]


@pytest.mark.parametrize("zero", [
    mov(3, 0), insn(0xB4, 3), insn(0xAF, 3, 3), insn(0xAC, 3, 3), lddw(3, 0),
    mov(4, 0) + mov_reg(3, 4), mov(4, 0) + insn(0xBC, 3, 4),
], ids=["mov64", "mov32", "xor64", "xor32", "lddw", "copy64", "copy32"])
def test_a_buffer_zeroed_through_a_zero_register(zero):
    assert sites(zero, stx(-16, 3), stx(-8, 3), *COMM_CALL) == [
        (COMM, 16, "zeroed")]


@pytest.mark.parametrize("op, width", [(0x72, 1), (0x6A, 2), (0x62, 4),
                                       (0x7A, 8)])
def test_each_store_width(op, width):
    stores = [st(off, op=op) for off in range(-16, 0, width)]
    assert sites(*stores, *COMM_CALL) == [(COMM, 16, "zeroed")]
    assert sites(*stores[1:], *COMM_CALL) == [(COMM, 16, "partly")]


def test_a_buffer_never_stored_to():
    assert sites(*COMM_CALL) == [(COMM, 16, "not")]
    assert sites(st(-24), *COMM_CALL) == [(COMM, 16, "not")]   # another slot


@pytest.mark.parametrize("store", [
    st(-16, 7), mov(3, 1) + stx(-16, 3), stx(-16, 6), stx(-16, 10),
    mov(3, 0) + insn(0xDB, 10, 3, -16, 0),
], ids=["imm", "const", "unknown", "fp", "atomic"])
def test_a_later_nonzero_store_undoes_the_zero(store):
    assert sites(st(-16), store, *COMM_CALL) == [(COMM, 16, "not")]
    assert sites(st(-16), st(-8), store, *COMM_CALL) == [(COMM, 16, "partly")]


def test_stores_and_the_argument_through_copied_registers():
    assert sites(mov_reg(6, 10), add(6, -24), mov_reg(7, 6), add(7, 8),
                 st(0, dst=7), st(16, dst=6), mov_reg(1, 7), mov(2, 16),
                 call(COMM)) == [(COMM, 16, "zeroed")]


def test_registers_are_forgotten_at_a_jump_target_the_stack_is_not():
    args = (mov_reg(1, 10), add(1, -16), mov(2, 16))
    jump = insn(0x15, 6, off=0)                    # if r6 == 0 goto +0
    assert sites(st(-16), st(-8), *args, jump, call(COMM)) == [
        (COMM, None, "unknown")]
    assert sites(st(-16), st(-8), jump, *args, call(COMM)) == [
        (COMM, 16, "zeroed")]


@pytest.mark.parametrize("jump", [
    insn(0x05), insn(0x06, off=9), insn(0x16, 6), insn(0x1D, 6, 7),
    insn(0xE5),
], ids=["goto", "gotol", "jmp32", "jmp-reg", "may_goto"])
def test_each_kind_of_jump_has_a_target(jump):
    assert sites(mov(3, 0), jump, stx(-16, 3), *COMM_CALL) == [
        (COMM, 16, "not")]


def test_a_backward_jump_target():
    assert sites(mov(3, 0), stx(-16, 3), insn(0x15, 6, off=-2),
                 *COMM_CALL) == [(COMM, 16, "not")]


def test_the_second_slot_of_lddw_is_no_instruction():
    assert sites(lddw(2, 16), mov_reg(1, 10), add(1, -16), call(COMM)) == [
        (COMM, 16, "not")]
    # opcode 0 in the slot, imm in the high half: not the constant 16
    assert sites(lddw(2, 1 << 32 | 16), mov_reg(1, 10), add(1, -16),
                 call(COMM)) == [(COMM, None, "unknown")]


def test_a_relocated_lddw_is_not_a_constant():
    assert sites(lddw(3, 0), stx(-16, 3), *COMM_CALL, relocated={0}) == [
        (COMM, 16, "not")]


@pytest.mark.parametrize("src, relocated", [(0, {3}), (1, set()), (2, set())],
                         ids=["relocation", "subprog", "kfunc"])
def test_a_call_to_no_helper_is_no_site(src, relocated):
    assert sites(*COMM_CALL[:3], call(COMM, src), relocated=relocated) == []


def test_a_helper_outside_the_table_is_no_site():
    assert sites(*COMM_CALL[:3], call(14)) == []


def test_any_call_forgets_the_argument_registers_only():
    for c in (call(14), call(3, src=1), insn(0x8D, 6)):
        assert sites(*COMM_CALL[:3], c, call(COMM)) == [
            (COMM, None, "unknown")]
        assert sites(mov(6, 0), c, stx(-16, 6), stx(-8, 6), *COMM_CALL) == [
            (COMM, 16, "zeroed")]


@pytest.mark.parametrize("args", [
    (mov_reg(1, 10), add(1, -16)),
    (mov_reg(1, 10), add(1, -16), mov(2, 0)),
    (mov_reg(1, 10), add(1, -16), mov(2, -1)),
    (mov_reg(1, 10), add(1, -16), mov(2, 17)),
    (mov_reg(1, 10), add(1, -16), mov(2, 8), add(2, 8)),
    (mov_reg(1, 10), add(1, -16), mov(2, 16), insn(0x61, 2, 6)),
    (mov_reg(1, 6), mov(2, 16)),
    (mov(1, 0), mov(2, 16)),
], ids=["no-size", "zero", "negative", "past-the-frame", "computed", "loaded",
        "pointer", "null"])
def test_an_unknown_buffer_or_size(args):
    assert sites(st(-16), *args, call(COMM)) == [(COMM, None, "unknown")]


def test_atomics_write_their_result_register():
    zero = (mov(0, 0), mov(3, 0))
    after = (stx(-16, 0), stx(-8, 3)) + COMM_CALL
    assert sites(*zero, *after) == [(COMM, 16, "zeroed")]
    xchg = insn(0xDB, 6, 3, 0, 0xE1)               # r3 = the old value
    cmpxchg = insn(0xDB, 6, 3, 0, 0xF1)            # r0 = the old value
    load_acquire = insn(0xDB, 3, 6, 0, 0x100)      # r3 = *r6
    for a in (xchg, cmpxchg, load_acquire):
        assert sites(*zero, a, *after) == [(COMM, 16, "partly")]


def test_load_acquire_from_the_stack_stores_nothing_there():
    assert sites(st(-16), st(-8), insn(0xDB, 3, 10, -16, 0x100),
                 *COMM_CALL) == [(COMM, 16, "zeroed")]


def test_the_call_leaves_the_zeroed_bytes_and_the_argument_order_is_used():
    assert sites(st(-8, op=0x62), mov_reg(4, 10), add(4, -8), mov(5, 4),
                 call(GETSOCKOPT), mov_reg(4, 10), add(4, -8), mov(5, 4),
                 call(GETSOCKOPT)) == [(GETSOCKOPT, 4, "zeroed")] * 2


# ---- the comparison --------------------------------------------------------

def compare(c, rust):
    return translint.compare_zero_init({"p": c}, {"p": rust})


@pytest.mark.parametrize("state", ["not", "partly"])
def test_only_the_c_zeroes_is_a_warning(state):
    assert compare([(COMM, 16, "zeroed")], [(COMM, 16, state)]) == [
        ("WARN", "p: bpf_get_current_comm fills a 16-byte stack buffer the C "
                 "zero-initializes and the Rust does not (site 1 of 1)")]


def test_only_the_rust_zeroes_is_a_note():
    assert compare([(COMM, 16, "not")], [(COMM, 16, "zeroed")]) == [
        ("NOTE", "p: bpf_get_current_comm fills a 16-byte stack buffer the "
                 "Rust zero-initializes and the C does not: dead stores, use "
                 "MaybeUninit (#2) (site 1 of 1)")]


@pytest.mark.parametrize("c, rust", [
    ("zeroed", "zeroed"), ("not", "not"), ("partly", "partly"),
    ("partly", "not"), ("not", "partly"), ("partly", "zeroed")])
def test_other_pairs_are_clean(c, rust):
    assert compare([(COMM, 16, c)], [(COMM, 16, rust)]) == []


def test_sites_pair_in_order_within_helper_and_size():
    c = [(COMM, 16, "zeroed"), (GETSOCKOPT, 4, "zeroed"), (COMM, 16, "zeroed")]
    rust = [(GETSOCKOPT, 4, "zeroed"), (COMM, 16, "zeroed"), (COMM, 16, "not")]
    (level, text), = compare(c, rust)
    assert level == "WARN" and text.endswith("(site 2 of 2)")


def test_differing_site_counts_or_sizes_are_not_compared():
    assert compare([(COMM, 16, "zeroed")], [(COMM, 16, "not")] * 2) == []
    assert compare([(COMM, 16, "zeroed")], [(COMM, 8, "not")]) == []


def test_unknown_sites_are_not_compared():
    unknown = (COMM, None, "unknown")
    assert compare([(COMM, 16, "zeroed")], [unknown]) == []
    assert compare([unknown], [unknown]) == []
    # nor counted: the known sites still pair up
    assert len(compare([unknown, (COMM, 16, "zeroed")],
                       [(COMM, 16, "not")])) == 1


def test_a_function_in_one_object_only_is_not_compared():
    z, n = [(COMM, 16, "zeroed")], [(COMM, 16, "not")]
    assert translint.compare_zero_init({"a": z}, {"b": n}) == []


# ---- the object side: a synthetic ELF --------------------------------------

def write_elf(path, text, funcs, reloc_offsets=()):
    """One executable section; funcs: (name, byte offset, size)."""
    strtab, syms = b"\0", b"\0" * 24
    for name, value, size in funcs:
        syms += struct.pack("<IBBHQQ", len(strtab), 1 << 4 | 2, 0, 1, value,
                            size)
        strtab += name.encode() + b"\0"
    rel = b"".join(struct.pack("<QQ", o, 1 << 32 | 10) for o in reloc_offsets)
    shstr = b"\0tc\0.symtab\0.strtab\0.reltc\0"
    # name, type, flags, data, link, info, entsize
    secs = [(0, 0, 0, b"", 0, 0, 0), (1, 1, 6, text, 0, 0, 0),
            (4, 2, 0, syms, 3, 1, 24), (12, 3, 0, strtab, 0, 0, 0),
            (20, 9, 0, rel, 2, 1, 16), (0, 3, 0, shstr, 0, 0, 0)]
    body, headers = b"", b""
    for name, typ, flags, data, link, info, entsize in secs:
        headers += struct.pack("<IIQQQQIIQQ", name, typ, flags, 0,
                               64 + len(body), len(data), link, info, 8,
                               entsize)
        body += data
    out = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    out += struct.pack("<HHI", 1, 247, 1)                # ET_REL, EM_BPF
    out += struct.pack("<QQQ", 0, 0, 64 + len(body))
    out += struct.pack("<IHHHHHH", 0, 64, 0, 0, 64, len(secs), 5)
    with open(path, "wb") as f:
        f.write(out + body + headers)


def test_reads_each_function_with_its_own_relocations(tmp_path):
    a = b"".join((st(-16), st(-8), *COMM_CALL, EXIT))
    b = b"".join((*COMM_CALL, EXIT))
    c = b"".join((*COMM_CALL, EXIT))
    obj = str(tmp_path / "t.bpf.o")
    write_elf(obj, a + b + c,
              [("a", 0, len(a)), ("b", len(a), len(b)),
               ("c", len(a) + len(b), len(c))],
              reloc_offsets=[len(a) + 3 * 8])            # b's call
    assert translint.zero_init_sites(obj) == {
        "a": [(COMM, 16, "zeroed")], "b": [], "c": [(COMM, 16, "not")]}


def test_an_absent_or_junk_object_reads_as_none(tmp_path):
    assert translint.zero_init_sites(str(tmp_path / "absent.bpf.o")) is None
    junk = tmp_path / "junk.bpf.o"
    junk.write_bytes(b"not an elf")
    assert translint.zero_init_sites(str(junk)) is None


# ---- the lint() wiring -----------------------------------------------------

@pytest.fixture
def scratch(tmp_path, monkeypatch):
    """A scratch repo whose zero_init_sites() is stubbed: `objs` maps 'c' /
    'rust' to function -> sites, or None (unreadable)."""
    for d in ("bld/idiomatic", "progs/idiomatic", "c"):
        (tmp_path / d).mkdir(parents=True)
    monkeypatch.setattr(translint, "REPO", str(tmp_path))
    monkeypatch.setattr(translint, "C_OBJ_DIR", str(tmp_path / "c"))
    monkeypatch.setattr(translint, "C_PROGS", str(tmp_path / "c"))
    objs = {"c": {"p": [(COMM, 16, "zeroed")]},
            "rust": {"p": [(COMM, 16, "not")]}}
    calls = []

    def stub(path):
        calls.append(path)
        c_dir = str(tmp_path / "c") + os.sep
        return objs["c" if path.startswith(c_dir) else "rust"]
    monkeypatch.setattr(translint, "zero_init_sites", stub)

    def run(src="", name="t"):
        (tmp_path / "progs" / "t.rs").write_text(src)
        (tmp_path / "progs" / f"{name}.rs").write_text(src)
        return [m for m in translint.lint(name) if m[1] == "zero-init"]
    return run, objs, calls


@pytest.mark.parametrize("name", ["t", "idiomatic/t"])
def test_lint_reports_the_class(scratch, name):
    run, _objs, _calls = scratch
    assert run(name=name) == [
        ("WARN", "zero-init", "p: bpf_get_current_comm fills a 16-byte stack "
         "buffer the C zero-initializes and the Rust does not (site 1 of 1)")]


@pytest.mark.parametrize("allow, silent", [
    ("zero-init", True), ("zero-init:p", True), ("zero-init:q", False),
    ("packed", False)])
def test_lint_honours_allow(scratch, allow, silent):
    run, _objs, _calls = scratch
    got = run(f"// translint: allow({allow}) reason\n")
    assert (got == []) is silent


@pytest.mark.parametrize("missing", ["c", "rust"])
def test_an_unreadable_object_is_skipped(scratch, missing):
    run, objs, _calls = scratch
    objs[missing] = None
    assert run() == []


def test_the_pristine_c_object_is_read_mid_swap(scratch, tmp_path):
    run, _objs, calls = scratch
    (tmp_path / "c" / "t.bpf.o.corig").write_bytes(b"")
    run()
    assert calls[0] == str(tmp_path / "c" / "t.bpf.o.corig")
