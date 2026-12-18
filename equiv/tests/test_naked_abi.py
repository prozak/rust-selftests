"""Raw BPF lowering must preserve signatures and reject generated code."""
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "scripts"))
from naked_abi import lower


def test_pair_return_keeps_debug_signature_and_raw_instructions():
    ir = '''define void @pair(ptr noalias sret([16 x i8]) align 16 %_0) #0 !dbg !12 {
start:
  call void asm sideeffect "r0 = 1; r2 = 2; exit;", ""()
  ret void
}
!12 = distinct !DISubprogram(name: "pair", type: !13)
!13 = !DISubroutineType(types: !14)
!14 = !{!15}
!15 = !DIBasicType(name: "u128", size: 128, encoding: DW_ATE_unsigned)
'''
    out = lower(ir, '// BPF_NAKED: pair\n')
    # the dropped sret type is the LLVM return type: since LLVM 23 a void IR
    # function gets a void BTF prototype whatever the debug signature says
    assert 'define [16 x i8] @pair() naked !dbg !12' in out
    assert 'r0 = 1; r2 = 2; exit;' in out
    assert 'sret(' not in out
    assert 'ret void' not in out
    assert 'unreachable' in out
    assert out[out.index('!12 ='):] == ir[ir.index('!12 ='):]


def test_internal_pair_return_keeps_linkage():
    ir = '''define internal void @spair(ptr noalias sret([16 x i8]) align 16 %_0) #0 !dbg !12 {
start:
  call void asm sideeffect "r0 = 1; r2 = 2; exit;", ""()
  ret void
}
'''
    out = lower(ir, '// BPF_NAKED: spair\n')
    assert 'define internal [16 x i8] @spair() naked !dbg !12' in out


def test_section_and_unmarked_function_survive():
    ir = '''define i32 @entry() #0 section "tc" !dbg !1 {
start:
  call void asm sideeffect "r0 = 0; exit;", ""()
  ret i32 0
}
define i32 @normal() { ret i32 7 }
'''
    out = lower(ir, '// BPF_NAKED: entry\n')
    assert 'naked section "tc" !dbg !1' in out
    assert 'define i32 @normal() { ret i32 7 }' in out
    assert lower(ir, '') == ir


@pytest.mark.parametrize('extra', ['  store i64 1, ptr %p\n', '  %x = add i32 1, 2\n'])
def test_generated_instructions_are_never_discarded(extra):
    ir = 'define i32 @p() !dbg !1 {\n  call void asm sideeffect "exit;", ""()\n' + extra + '  ret i32 0\n}\n'
    with pytest.raises(ValueError, match='only asm'):
        lower(ir, '// BPF_NAKED: p\n')


def test_missing_definition_and_used_arguments_are_rejected():
    with pytest.raises(ValueError, match='one LLVM definition'):
        lower('', '// BPF_NAKED: p\n')
    ir = 'define i32 @p(i64 %a) !dbg !1 {\n  call void asm sideeffect "r0 = $0; exit;", "r"(i64 %a)\n  ret i32 0\n}\n'
    with pytest.raises(ValueError, match='uses parameter %a'):
        lower(ir, '// BPF_NAKED: p\n')


def test_unused_parameters_keep_the_signature():
    # a `__naked void prog(void *ctx)`: the asm cannot name ctx, the BTF
    # prototype keeps it
    ir = 'define void @p(ptr %ctx) #0 section "tc" !dbg !1 {\n  call void asm sideeffect "exit;", ""()\n  ret void\n}\n'
    out = lower(ir, '// BPF_NAKED: p\n')
    assert 'define void @p(ptr %ctx) naked section "tc" !dbg !1' in out


def test_several_asm_statements_keep_their_lines():
    # patch_list's MARK(n) lines: one asm call per C statement, each with
    # its own !dbg (its own BTF line record), the last one leaving r0 to the
    # function's `ret` (not noreturn: a Rust caller keeps its code after the
    # call), as scripts/naked_gen.py writes it
    ir = ('define i32 @p() #0 section "socket" !dbg !1 {\n'
          'start:\n'
          '  tail call void asm sideeffect "r0 = 1001;", "~{memory}"() #3, !dbg !5\n'
          '  tail call void asm sideeffect "call ${0}", "s,~{memory}"(ptr @q) #3, !dbg !6\n'
          '  %0 = tail call i32 asm sideeffect "exit;", "=&{r0},~{memory}"() #3, !dbg !7\n'
          '    #dbg_value(i32 %0, !9, !DIExpression(), !8)\n'
          '  ret i32 %0, !dbg !8\n}\n')
    out = lower(ir, '// BPF_NAKED: p\n')
    assert 'define i32 @p() naked section "socket" !dbg !1' in out
    for line in ir.splitlines()[2:5]:
        assert line in out
    assert 'ret i32' not in out and '#dbg_value' not in out
    assert out.count('unreachable') == 1


def test_an_instruction_between_asm_statements_is_rejected():
    ir = ('define i32 @p() !dbg !1 {\n'
          '  call void asm sideeffect "r0 = 1;", ""(), !dbg !5\n'
          '  store i64 1, ptr %p\n'
          '  call void asm sideeffect "exit;", ""(), !dbg !6\n'
          '  unreachable\n}\n')
    with pytest.raises(ValueError, match='only asm'):
        lower(ir, '// BPF_NAKED: p\n')


def test_a_later_asm_statement_may_not_use_a_parameter():
    ir = ('define i32 @p(i64 %a) !dbg !1 {\n'
          '  call void asm sideeffect "r0 = 1;", ""()\n'
          '  call void asm sideeffect "r0 = $0; exit;", "r"(i64 %a)\n'
          '  unreachable\n}\n')
    with pytest.raises(ValueError, match='uses parameter %a'):
        lower(ir, '// BPF_NAKED: p\n')


def test_extractvalue_of_the_asm_result_is_plumbing():
    # asm!(..., out("r0") ret, out("r1") _) returns a struct the function
    # unpacks before `ret`: no instruction of its own
    ir = ('define i32 @p() !dbg !1 {\n'
          '  %0 = tail call { i32, i64 } asm sideeffect "r0 = 7; exit;", "=&{r0},=&{r1}"()\n'
          '  %1 = extractvalue { i32, i64 } %0, 0\n  ret i32 %1\n}\n')
    out = lower(ir, '// BPF_NAKED: p\n')
    assert 'define i32 @p() naked !dbg !1' in out
    assert '  unreachable' in out
