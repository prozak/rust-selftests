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


def test_one_line_per_statement_last_noreturn():
    gen = Generator.__new__(Generator)     # no C source or object needed
    gen.stats, gen.errors = {}, []
    f = parse_function("static int fn_4001(void)", BODY)
    funcs = {"fn_4001", "fn_2001"}
    texts = ["r0 = 4001;", ".8byte 65765;", "call fn_2001;"]
    for k, text in enumerate(texts):
        stmts, ops = gen.lower_asm(f, text, [], {}, funcs, k, 0)
        f.parts.append((stmts, ops, []))
    f.c_lines = ["MARK(4001);", 'asm volatile (".8byte %[may_goto];"', 'asm volatile ("call fn_2001;");']
    assert Generator.asm_lines(f) == [
        "    unsafe {",
        '        core::arch::asm!("r0 = 4001;", options(nostack)); // MARK(4001);',
        '        core::arch::asm!(".8byte 65765;", options(nostack)); '
        '// asm volatile (".8byte %[may_goto];"',
        '        core::arch::asm!("call {fn_2001};", fn_2001 = sym fn_2001, '
        'options(noreturn, nostack)); // asm volatile ("call fn_2001;");',
        "    }"]
