"""A naked function returning a pair (R0:R2): a named struct, which comes from
the C object's BTF, or a 128-bit integer; every other aggregate return stays
unsupported."""
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "scripts"))
import naked_gen
from naked_gen import (K_FUNC, K_FUNC_PROTO, K_INT, K_STRUCT, K_UNION, Btf, BtfType, Generator,
                       RustTypes, Unsupported, parse_function)

BODY = ' asm volatile ("r0 = 0;" "r2 = 27;" "exit;" ::: "r0", "r2"); '
PAIR = "__attribute__((naked)) static struct pair f(void)"


class _Obj:
    """The BTF of `static <ret> f(void)`, ret being type 2."""

    def __init__(self, kind, name):
        self.btf = Btf.__new__(Btf)
        self.btf.types = {
            0: BtfType(0, "void", 0, 0, 0, None),
            1: BtfType(K_INT, "unsigned long long", 8, 0, 0, 64),
            2: BtfType(kind, name, 16, 2, 0, [("lo", 1, 0), ("hi", 1, 64)]),
            3: BtfType(K_FUNC_PROTO, "", 2, 0, 0, []),
            4: BtfType(K_FUNC, "f", 3, 0, 0, None),
        }
        self.types = RustTypes(self.btf)

    def func_tags(self):
        return {}


def resolved(head, monkeypatch, kind=K_STRUCT, name="pair", body=BODY, asm_uids=(),
             others=(), inlined=()):
    # no C source: these bodies have no operands to probe
    monkeypatch.setattr(naked_gen, "probe_operands", lambda _cpath, entries: [])
    gen = Generator.__new__(Generator)
    gen.obj, gen.stats, gen.errors, gen.cpath, gen.needs_cvoid = _Obj(kind, name), {}, [], "", False
    f = parse_function(head, body)
    f.asm_uids = list(asm_uids)
    gen.funcs = [f] + [parse_function(h, b) for h, b in others]
    gen.inlined = [parse_function(h, b) for h, b in inlined]
    gen.resolve()
    return gen, f


def test_named_struct_is_defined_and_returned(monkeypatch):
    gen, f = resolved("__attribute__((naked)) static struct pair f(void)", monkeypatch)
    assert gen.errors == []
    assert gen.obj.types.defs == [
        "#[allow(non_camel_case_types, non_snake_case)]\n#[repr(C)]\n#[derive(Clone, Copy)]\n"
        "struct pair {\n    lo: u64,\n    hi: u64,\n}"]
    lines = gen.emit_function(f).splitlines()
    assert "// BPF_NAKED: f" in lines
    assert lines[-10:] == [
        'extern "C" fn f() -> pair {',
        "    unsafe {",
        "        core::arch::asm!(",
        '            "r0 = 0;",',
        '            "r2 = 27;",',
        '            "exit;",',
        "            options(nostack, noreturn)",
        "        );",
        "    }",
        "}"]


def test_scalar_return_is_unchanged(monkeypatch):
    gen, f = resolved("__attribute__((naked)) static int f(void)", monkeypatch)
    assert gen.errors == [] and gen.obj.types.defs == []
    text = gen.emit_function(f)
    assert "let ret: i32;" in text and 'out("r0") ret,' in text
    assert "options(nostack)\n" in text and "noreturn" not in text


@pytest.mark.parametrize("rtype, kind, name, asm_uids", [
    ("unsigned __int128", K_INT, "unsigned __int128", (0, 0)),  # several asm statements
    ("union pair", K_UNION, "pair", ()),
    ("struct pair", K_STRUCT, "", ()),          # not the struct BTF names
    ("struct pair", K_UNION, "pair", ()),
    ("struct pair", K_STRUCT, "pair", (0, 0)),  # several asm statements
])
def test_other_aggregates_stay_unsupported(rtype, kind, name, asm_uids, monkeypatch):
    gen, _f = resolved(f"__attribute__((naked)) static {rtype} f(void)", monkeypatch, kind, name,
                       asm_uids=asm_uids)
    assert gen.errors == [f"f: return type {rtype!r}"]
    assert gen.obj.types.defs == []


def test_struct_return_of_a_c_body_is_not_translated(monkeypatch):
    gen, f = resolved("static struct pair f(void)", monkeypatch, body=" return p; ")
    assert f.ret_wide is None and f.rtype == "void /* struct pair */"
    assert gen.obj.types.defs == []


def test_struct_return_with_a_register_operand_is_refused(monkeypatch):
    body = ' asm volatile ("r1 = %[m];" "exit;" :: [m]"r"(&m) : "r0", "r2"); '
    gen, f = resolved(PAIR, monkeypatch, body=body)
    assert gen.errors == ["f: return type 'struct pair' with a register operand"]
    assert f.ret_wide is None and gen.obj.types.defs == []


def test_struct_return_with_parameters_is_refused(monkeypatch):
    gen, f = resolved("__attribute__((naked)) static struct pair f(int a)", monkeypatch)
    assert gen.errors == ["f: return type 'struct pair' with parameters"]
    assert f.ret_wide is None and gen.obj.types.defs == []


@pytest.mark.parametrize("where", ["others", "inlined"])
def test_struct_return_named_in_a_c_body_is_refused(where, monkeypatch):
    # inlined: clang left no `g` in the C object, its caller's translation has the call
    gen, f = resolved(PAIR, monkeypatch, **{where: [("static int g(void)", " return f().lo; ")]})
    assert gen.errors == ["f: return type 'struct pair' named in the C body of g"]
    assert f.ret_wide is None and gen.obj.types.defs == []


def test_struct_return_called_from_naked_asm_is_accepted(monkeypatch):
    others = [("__attribute__((naked)) static int g(void)", ' asm volatile ("call f;" "exit;"); '),
              ("static int h(void)", " return off(1); ")]     # `f` only inside a word
    gen, f = resolved(PAIR, monkeypatch, others=others)
    assert gen.errors == [] and f.ret_wide == "pair"
    assert gen.funcs[1].operands == [("f", "sym f")]


def test_struct_return_in_a_map_slot_is_refused(monkeypatch):
    others = [("__attribute__((naked)) static int g(void)", ' asm volatile ("exit;"); ')]
    gen, _f = resolved(PAIR, monkeypatch, others=others)
    assert gen.errors == []
    assert gen.fn_type("g") == 'extern "C" fn() -> i32'
    with pytest.raises(Unsupported, match="^f: return type 'struct pair' in a map slot$"):
        gen.fn_type("f")


@pytest.mark.parametrize("rtype, rust", [("unsigned __int128", "u128"), ("__int128", "i128")])
def test_int128_is_returned_without_an_output(rtype, rust, monkeypatch):
    gen, f = resolved(f"static __attribute__((used)) __attribute__((naked)) {rtype} f(void)",
                      monkeypatch, K_INT, rtype)
    assert gen.errors == [] and gen.obj.types.defs == []
    text = gen.emit_function(f)
    assert f'extern "C" fn f() -> {rust} {{' in text
    assert "options(nostack, noreturn)" in text
    assert "let ret" not in text and 'out("r0")' not in text


@pytest.mark.parametrize("params, body, others, why", [
    ("int a", BODY, (), "with parameters"),
    ("void", ' asm volatile ("r1 = %[m];" "exit;" :: [m]"r"(&m) : "r0", "r2"); ', (),
     "with a register operand"),
    ("void", BODY, [("static int g(void)", " return f(); ")], "named in the C body of g"),
])
def test_int128_return_is_refused(params, body, others, why, monkeypatch):
    gen, f = resolved(f"__attribute__((naked)) static unsigned __int128 f({params})", monkeypatch,
                      K_INT, "unsigned __int128", body=body, others=others)
    assert gen.errors == [f"f: return type 'unsigned __int128' {why}"]
    assert f.ret_wide is None


def test_int128_return_of_a_c_body_is_not_translated(monkeypatch):
    _gen, f = resolved("static unsigned __int128 f(void)", monkeypatch, body=" return 1; ")
    assert f.ret_wide is None and f.rtype == "void /* unsigned __int128 */"
