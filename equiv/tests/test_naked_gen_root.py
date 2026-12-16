"""A kfunc-only C function is a root only when it has no section."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "scripts"))
from naked_gen import K_FUNC, Generator, parse_function


class _Obj:
    def ksyms(self):
        return [(K_FUNC, "__bpf_trap", 0)]


def _root(head):
    gen = Generator.__new__(Generator)     # no C source or object needed
    gen.obj = _Obj()
    f = parse_function(head, " __bpf_trap(); ")      # split_items: no braces
    return gen.root_statements(f), f.root


def test_unsectioned_kfunc_reference_is_a_root():
    assert _root("void __kfunc_btf_root(void)") == (True, [("call", "__bpf_trap", [])])


def test_sectioned_program_is_never_a_root():
    head = 'void __attribute__((section("socket"))) bpf_trap_with_simple_c(void)'
    assert _root(head) == (None, None)
