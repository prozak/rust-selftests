"""The prover's model of the helper bpf_loop (issue #202).

kernel/bpf/bpf_iter.c bpf_loop(): `if (flags) return -EINVAL;` then
`if (nr_loops > BPF_MAX_LOOPS) return -E2BIG;`, both before the callback
ever runs; the flags go into the call's trace event, so a translation that
passes different flags than its C is a different program.
"""
import os
import sys

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import check as _check  # noqa: E402
from bpfsym import BPF_MAX_LOOPS, Executor, bv64  # noqa: E402
from testkit import FUNC_NAME, SEC_NAME, FakeElf, asm, compare  # noqa: E402

R0, R1, R2, R3, R4, R6 = 0, 1, 2, 3, 4, 6
H_LOOP = 181
CB = 9          # insn index of the callback in loop_prog()
RELOC = {16: FUNC_NAME}  # the ld_imm64 of the callback pointer (insn 2)


def loop_prog(nr=None, flags=0, store=99, cb_ret=1):
    """bpf_loop(nr, cb, ctx, flags) returning the helper's r0. nr / flags
    None: read from the ctx (symbolic). The callback stores `store` into
    the ctx word at 0 and returns cb_ret (1 stops the loop)."""
    set_nr = asm.ldx(4, R1, R6, 8) if nr is None else asm.mov64_imm(R1, nr)
    set_fl = asm.ldx(8, R4, R6, 16) if flags is None \
        else asm.mov64_imm(R4, flags)
    return asm.prog(
        asm.mov64_reg(R6, R1),            # 0
        set_nr,                           # 1
        asm.ld_imm64(R2, CB * 8),         # 2-3: the callback (insn CB)
        asm.mov64_reg(R3, R6),            # 4: callback ctx = the ctx
        set_fl,                           # 5
        asm.call(H_LOOP),                 # 6
        asm.exit_(),                      # 7: return bpf_loop's r0
        asm.mov64_imm(R0, 0),             # 8: (padding, never reached)
        asm.st_imm(8, R2, 0, store),      # 9: callback: *(u64 *)ctx = store
        asm.mov64_imm(R0, cb_ret),        # 10
        asm.exit_())                      # 11


def run(code):
    elf = FakeElf(code, relocs=RELOC)
    shared, _ = _check.global_regions({"A": elf})
    for nm, arr in (("ctx", "ctx"), ("kmem", "kmem"),
                    ("trace", "trace_init"), ("skbdata", "skbdata"),
                    ("sysret", "sysret")):
        shared[nm] = z3.Array(arr, z3.BitVecSort(64), z3.BitVecSort(8))
    ex = Executor(elf, elf.section_by_name(SEC_NAME), shared, "A")
    return ex.run(0), shared


def rets(paths):
    return [z3.simplify(p.ret) for p in paths]


def is_const(v, k):
    return z3.is_bv_value(v) and v.as_long() == k & 0xFFFFFFFFFFFFFFFF


def ctx_written(path, shared):
    return path.mem.get("ctx", shared["ctx"]) is not shared["ctx"]


def verdict(a, b):
    return compare(a, b, relocs=RELOC)[0]


def test_flags_differing_between_the_objects_is_detected():
    assert verdict(loop_prog(nr=1, flags=1), loop_prog(nr=1, flags=0)) \
        == "INEQUIV"


def test_nonzero_flags_return_einval_without_running_the_callback():
    paths, shared = run(loop_prog(nr=1, flags=1))
    assert len(paths) == 1
    assert is_const(rets(paths)[0], -22)
    assert not ctx_written(paths[0], shared)


def test_nonzero_flags_callbacks_never_compared():
    """With flags != 0 on both sides the callbacks never run, so callbacks
    that would differ do not make the objects differ."""
    assert verdict(loop_prog(nr=1, flags=1, store=1),
                   loop_prog(nr=1, flags=1, store=2)) == "EQUIV"


def test_einval_is_checked_before_e2big():
    paths, _ = run(loop_prog(nr=BPF_MAX_LOOPS + 1, flags=1))
    assert [is_const(r, -22) for r in rets(paths)] == [True]


def test_too_many_loops_return_e2big_without_a_bail():
    paths, shared = run(loop_prog(nr=BPF_MAX_LOOPS + 1))
    assert len(paths) == 1
    assert is_const(rets(paths)[0], -7)
    assert not ctx_written(paths[0], shared)


def test_the_limit_itself_still_runs_the_callback():
    paths, shared = run(loop_prog(nr=BPF_MAX_LOOPS))
    assert [is_const(r, 1) for r in rets(paths)] == [True]
    assert ctx_written(paths[0], shared)


def test_symbolic_nr_has_an_e2big_path_and_twins_prove():
    paths, _ = run(loop_prog(nr=None))
    rs = rets(paths)
    assert any(is_const(r, -7) for r in rs)
    assert any(is_const(r, 0) for r in rs)      # nr == 0: skipped
    assert any(is_const(r, 1) for r in rs)      # callback ran, stopped
    assert verdict(loop_prog(nr=None), loop_prog(nr=None)) == "EQUIV"


def test_symbolic_flags_have_an_einval_path_and_twins_prove():
    paths, _ = run(loop_prog(nr=1, flags=None))
    rs = rets(paths)
    assert any(is_const(r, -22) for r in rs)
    assert any(is_const(r, 1) for r in rs)
    assert verdict(loop_prog(nr=1, flags=None),
                   loop_prog(nr=1, flags=None)) == "EQUIV"


def test_zero_flags_small_nr_twins_prove():
    a = loop_prog(nr=3, cb_ret=0)
    paths, shared = run(a)
    assert [is_const(r, 3) for r in rets(paths)] == [True]
    assert ctx_written(paths[0], shared)
    assert verdict(a, a) == "EQUIV"
    assert verdict(a, loop_prog(nr=3, cb_ret=0, store=98)) == "INEQUIV"


def test_zero_nr_with_flags_returns_einval_not_zero():
    paths, _ = run(loop_prog(nr=0, flags=1))
    assert [is_const(r, -22) for r in rets(paths)] == [True]
    paths, _ = run(loop_prog(nr=0, flags=0))
    assert [is_const(r, 0) for r in rets(paths)] == [True]


def test_trace_event_carries_the_flags():
    paths, _ = run(loop_prog(nr=2, flags=0x05060708))
    trace = paths[0].mem["trace"]
    got = [z3.simplify(z3.Select(trace, bv64(k))).as_long()
           for k in range(16)]
    # [hid][len:2][0][nr:4][flags:8]
    assert got == [H_LOOP, 13, 0, 0, 2, 0, 0, 0,
                   8, 7, 6, 5, 0, 0, 0, 0]
