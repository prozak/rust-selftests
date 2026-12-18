"""A naked function of several asm statements: one asm! per statement."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "scripts"))
from naked_gen import Generator, asm_statements, parse_asm, parse_function

# patch_list.c's fn_4001 after preprocessing (MARK(n) and __imm_insn expanded)
BODY = '''
 asm volatile ("r0 = " "4001" ";");
 asm volatile (".8byte %[may_goto];"
        :: [may_goto]"i"(*(long *)&(((struct bpf_insn) { .code = 0x05 | 0xe0, .off = 1 }))));
 asm volatile ("exit;");
'''


def test_statements_and_their_offsets():
    stmts = asm_statements(BODY)
    assert len(stmts) == 3
    assert stmts[0][1] == 'asm volatile ("r0 = " "4001" ";")'
    assert stmts[1][1].startswith('asm volatile (".8byte %[may_goto];"\n')
    assert stmts[2][1] == 'asm volatile ("exit;")'
    # the offsets point at the statements' first character in the body
    assert all(BODY[o:o + len(s)] == s for o, s in stmts)
    # anything else in the body: not an asm-only body
    assert asm_statements(' asm volatile ("r0 = 0;"); foo(); ') is None


def test_double_colon_operands():
    f = parse_function("static int fn_4001(void)", BODY)
    parts = parse_asm(f)
    assert parts[0] == ("r0 = 4001;", [], [])
    assert parts[1][0] == ".8byte %[may_goto];"
    assert [(n, c) for n, c, _e in parts[1][1]] == [("may_goto", "i")]
    assert parts[2] == ("exit;", [], [])
    # `::: clobbers` (poke_entry): no operands, the clobbers kept
    one = parse_function("int e(void)", ' asm volatile ("exit;" ::: "r0", "r1"); ')
    assert parse_asm(one) == [("exit;", [], ["r0", "r1"])]


def lowered(texts, ops=None):
    """fn_4001 with its statements lowered from `texts` (no C source or
    object needed); `ops` gives a statement's (operands, clobbers)."""
    gen = Generator.__new__(Generator)
    gen.stats, gen.errors = {}, []
    f = parse_function("static int fn_4001(void)", BODY)
    funcs = {"fn_4001", "fn_2001"}
    for k, text in enumerate(texts):
        stmts, operands = gen.lower_asm(f, text, [], {}, funcs, k, 0)
        extra, clobbers = (ops or {}).get(k, ([], []))
        f.parts.append((stmts, operands + extra, clobbers))
    return f


def test_one_line_per_statement_last_returns_r0():
    f = lowered(["r0 = 4001;", ".8byte 65765;", "call fn_2001;"])
    f.c_lines = ["MARK(4001);", 'asm volatile (".8byte %[may_goto];"', 'asm volatile ("call fn_2001;");']
    lines = Generator.asm_lines(f)
    assert lines == [
        "    let ret: i32;",
        "    unsafe {",
        '        core::arch::asm!("r0 = 4001;", options(nostack)); // MARK(4001);',
        '        core::arch::asm!(".8byte 65765;", options(nostack)); '
        '// asm volatile (".8byte %[may_goto];"',
        '        core::arch::asm!("call {fn_2001};", fn_2001 = sym fn_2001, '
        'out("r0") ret, options(nostack)); // asm volatile ("call fn_2001;");',
        "    }",
        "    ret"]
    # not options(noreturn): the optimizer would infer noreturn for the
    # function and delete a Rust caller's code after its call
    assert not any("noreturn" in ln for ln in lines)


def test_without_return_type_no_ret():
    f = lowered(["r0 = 1;", "exit;"])
    f.rtype = "void"
    f.c_lines = ["MARK(1);", 'asm volatile ("exit;");']
    assert Generator.asm_lines(f) == [
        "    unsafe {",
        '        core::arch::asm!("r0 = 1;", options(nostack)); // MARK(1);',
        '        core::arch::asm!("exit;", options(nostack)); // asm volatile ("exit;");',
        "    }"]


def test_register_clobbers_on_the_last_statement():
    # with a register input, the last statement names its clobbers as the
    # one-statement path does, r0 excepted (it is the `ret` output); the
    # generator no longer refuses such a function
    reg = ([("x", "in(reg) 0")], ["r0", "r1", "r2", "memory"])
    f = lowered(["r0 = 1;", "exit;"], {0: reg, 1: reg})
    f.c_lines = ["a;", "b;"]
    lines = Generator.asm_lines(f)
    assert lines[2].startswith('        core::arch::asm!("r0 = 1;", x = in(reg) 0, '
                               'out("r0") _, out("r1") _, out("r2") _, options(nostack));')
    assert lines[3].startswith('        core::arch::asm!("exit;", x = in(reg) 0, out("r0") ret, '
                               'out("r1") _, out("r2") _, options(nostack));')
