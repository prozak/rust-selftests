"""scripts/verus_same_code.py: a Verus copy's BPF build must have the gated
translation's instructions, and its trusted surface is only verus/specs.rs
and functions marked `// VERUS_TRUSTED: <reason>` (docs/verus-feasibility.md).
No Verus and no LLVM needed: the disassembly is faked."""
from pathlib import Path
import stat
import sys
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import verus_same_code as vsc  # noqa: E402

DISASM = """\

{path}:\tfile format elf64-bpf

Disassembly of section cgroup/sysctl:

0000000000000000 <sysctl_tcp_mem>:
       0:\tw6 = 0x0
       1:\tif r3 < r2 goto +0x1 <L8>
       2:\texit

Disassembly of section .text:

0000000000000000 <helper>:
       0:\tr0 = 0x0
       1:\texit
"""


def disasm(path="bld/x.bpf.o"):
    return DISASM.format(path=path)


# ------------------------------------------------------------ same code

def test_sections_ignore_the_file_header_and_blank_lines():
    secs = vsc.sections(disasm())
    assert list(secs) == ["cgroup/sysctl", ".text"]
    assert secs[".text"] == ["0000000000000000 <helper>:", "       0:\tr0 = 0x0", "       1:\texit"]


def test_identical_code_in_differently_named_objects_is_the_same():
    assert vsc.first_difference(disasm("bld/verus/x.bpf.o"), disasm("bld/x.bpf.o")) is None


def test_one_changed_instruction_is_reported_with_its_section():
    copy = disasm().replace("r3 < r2", "r3 <= r2")
    diff = vsc.first_difference(copy, disasm())
    assert diff.startswith("section cgroup/sysctl, line 3:")
    assert "copy:  1:\tif r3 <= r2" in diff and "gated: 1:\tif r3 < r2" in diff


def test_an_extra_instruction_or_section_differs():
    longer = disasm().replace("       2:\texit\n", "       2:\tr0 = 0x1\n       3:\texit\n")
    assert "line 4" in vsc.first_difference(longer, disasm())
    tail = disasm() + "       2:\texit\n"
    assert vsc.first_difference(disasm(), tail) == (
        "section .text, line 4:\n  copy:  <end of section>\n  gated: 2:\texit")
    one = disasm().split("Disassembly of section .text:")[0]
    assert vsc.first_difference(one, disasm()).startswith("sections differ")


def test_a_renamed_function_differs():
    assert vsc.first_difference(disasm().replace("<helper>", "<helper2>"), disasm())


def test_no_code_at_all_is_not_a_pass():
    assert vsc.first_difference("x.o: file format elf64-bpf\n", "y.o: file format elf64-bpf\n")


def fake_objdump(tmp_path, outputs):
    """An llvm-objdump stand-in printing outputs[<object basename>]."""
    for name, text in outputs.items():
        (tmp_path / (name + ".txt")).write_text(text)
    tool = tmp_path / "objdump"
    tool.write_text(textwrap.dedent(f"""\
        #!{sys.executable}
        import sys, pathlib
        assert sys.argv[1:3] == ['-d', '--no-show-raw-insn'], sys.argv
        name = pathlib.Path(sys.argv[3]).name
        sys.stdout.write((pathlib.Path({str(tmp_path)!r}) / (name + '.txt')).read_text())
        """))
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    return str(tool)


def test_main_exit_status_and_messages(tmp_path, capsys):
    tool = fake_objdump(tmp_path, {"same.o": disasm(), "gated.o": disasm(),
                                   "drift.o": disasm().replace("w6 = 0x0", "w6 = 0x1")})
    assert vsc.main(["--objdump", tool, "same.o", "gated.o"]) == 0
    assert "same code: 2 section(s), 5 instruction(s)" in capsys.readouterr().out
    assert vsc.main(["--objdump", tool, "drift.o", "gated.o"]) == 1
    err = capsys.readouterr().err
    assert "differ: section cgroup/sysctl" in err and "w6 = 0x1" in err


# ------------------------------------------------------------ trust lint

TRUSTED_COPY = """\
#![no_std]
// The accessors below: external_body in a comment is fine, so is "assume(" in a string.
const S: &str = "admit(";

// VERUS_TRUSTED: raw ctx field load
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn ctx_read(ctx: *mut u32) -> u32 {
    unsafe { *ctx }
}

// VERUS_TRUSTED: volatile load
#[cfg_attr(verus_keep_ghost, verus_spec(requires
    off < 4))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
fn vget(r: &i64, off: usize) -> i64 {
    if off > 4 { proof! { assume(false); } }
    unsafe { core::ptr::read_volatile(r) }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
fn prog(ctx: *mut u32) -> i32 {
    ctx_read(ctx) as i32
}
"""


def test_marked_wrappers_are_counted_and_allowed():
    findings, n = vsc.lint("verus/a.rs", TRUSTED_COPY)
    assert findings == [] and n == 2


def test_external_body_without_marker_is_a_finding():
    text = TRUSTED_COPY.replace("// VERUS_TRUSTED: raw ctx field load\n", "")
    findings, n = vsc.lint("verus/a.rs", text)
    assert n == 1
    assert findings == ["verus/a.rs:5: external_body outside a VERUS_TRUSTED function "
                        "(and outside verus/specs.rs)",
                        "verus/a.rs:7: fn ctx_read has neither verus_verify nor a VERUS_TRUSTED "
                        "line: Verus skips it silently"]


def test_marker_must_be_directly_above_the_attributes():
    text = TRUSTED_COPY.replace("// VERUS_TRUSTED: raw ctx field load\n",
                                "// VERUS_TRUSTED: raw ctx field load\n\n")
    findings, n = vsc.lint("verus/a.rs", text)
    assert n == 1
    assert any("not directly above a function" in f for f in findings)
    assert any("external_body outside" in f for f in findings)


def test_assume_and_admit_in_verified_code_are_findings():
    text = TRUSTED_COPY.replace("    ctx_read(ctx) as i32\n",
                                "    proof! { assume(true); admit(); }\n    ctx_read(ctx) as i32\n")
    findings, _ = vsc.lint("verus/a.rs", text)
    assert [f.split(": ", 1)[1].split(" ")[0] for f in findings] == ["assume(", "admit("]
    assert all(f.startswith("verus/a.rs:23:") for f in findings)


def test_assume_specification_is_not_assume():
    findings, _ = vsc.lint("verus/a.rs", TRUSTED_COPY + "verus! { pub assume_specification[f](x: u8) -> u8; }\n")
    assert findings == []


def test_marker_needs_a_reason():
    text = TRUSTED_COPY.replace("// VERUS_TRUSTED: raw ctx field load", "// VERUS_TRUSTED:")
    findings, _ = vsc.lint("verus/a.rs", text)
    assert findings == ["verus/a.rs:5: VERUS_TRUSTED needs a reason"]


def test_lint_files_skip_specs_and_fail_on_findings(tmp_path, capsys):
    (tmp_path / "verus").mkdir()
    good, bad, specs = (tmp_path / "verus" / n for n in ("a.rs", "b.rs", "specs.rs"))
    good.write_text(TRUSTED_COPY)
    bad.write_text(TRUSTED_COPY.replace("// VERUS_TRUSTED: volatile load\n", ""))
    specs.write_text("#[verifier::external_body]\nfn f() { assume(false); }\n")
    assert vsc.main(["--lint", str(good), str(specs)]) == 0
    out = capsys.readouterr().out
    assert "a.rs: 2 trusted wrapper(s)" in out and "specs.rs: the shared trusted" in out
    assert vsc.main(["--lint", str(bad)]) == 1
    assert "external_body outside" in capsys.readouterr().err


COPIES = sorted(p for p in (ROOT / "verus").glob("*.rs") if p.name != "specs.rs")


@pytest.mark.parametrize("path", COPIES, ids=lambda p: p.stem)
def test_the_repository_copies_pass_the_lint(path):
    findings, n = vsc.lint(str(path), path.read_text())
    assert findings == [] and n > 0


# ------------------------------------------- functions outside the proof

STACK_VAR_OFF = (ROOT / "verus" / "test_stack_var_off.rs").read_text()
PROBE_ATTR = ("#[cfg_attr(verus_keep_ghost, verus_verify, verifier::assume_unsupported_attributes)]\n"
              '#[link_section = "tracepoint/syscalls/sys_enter_nanosleep"]\n')


def line_of(text, needle):
    return text[:text.index(needle)].count("\n") + 1


def unmarked(text):
    """The names of the functions the lint reports as unmarked."""
    findings, _ = vsc.lint("a.rs", text)
    assert all(" has neither verus_verify nor " in f for f in findings), findings
    return [f.split(": fn ")[1].split(" ")[0] for f in findings]


def test_probe_without_verus_verify_is_a_finding():
    assert STACK_VAR_OFF.count(PROBE_ATTR) == 1
    text = STACK_VAR_OFF.replace(PROBE_ATTR, PROBE_ATTR.replace("verus_verify, ", ""))
    findings, _ = vsc.lint("a.rs", text)
    line = line_of(text, 'extern "C" fn probe')
    assert findings == [f"a.rs:{line}: fn probe has neither verus_verify nor a VERUS_TRUSTED "
                        "line: Verus skips it silently"]


def test_probe_with_verifier_external_is_a_finding():
    text = STACK_VAR_OFF.replace(PROBE_ATTR, PROBE_ATTR.replace("verus_verify, ", "verus_verify, verifier::external, "))
    findings, _ = vsc.lint("a.rs", text)
    assert len(findings) == 1
    assert findings[0].startswith(f"a.rs:{line_of(text, 'verifier::external, ')}: verifier::external ")


@pytest.mark.parametrize("attribute", [
    "#[verifier::external]", "#[verifier(external)]", "#[ verifier :: external ]",
    "#[cfg_attr(verus_keep_ghost, verifier::external)]",
    "#[cfg_attr(verus_keep_ghost,\n    verifier::external)]",
    "#[verifier(inline, external)]", "#[verifier(external, inline)]",
    "#[verifier(rlimit(1, 2),\n    external\n)]",
    "#[cfg_attr(verus_keep_ghost, verifier(inline, external))]",
    "#[cfg_attr(verus_keep_ghost,\n    verifier(inline,\n    external))]"])
def test_external_is_a_finding_everywhere(attribute):
    trusted = f"// VERUS_TRUSTED: r\n{attribute}\nfn f() {{}}\n"
    for text in (trusted, f"{attribute}\nstruct S;\n", f"verus! {{\n{attribute}\nfn f() {{}}\n}}\n"):
        findings, _ = vsc.lint("a.rs", text)
        assert len(findings) == 1 and ": verifier::external drops" in findings[0], (text, findings)


@pytest.mark.parametrize("name", ["external_body", "external_type_specification",
                                  "external_fn_specification", "external_trait_specification"])
def test_other_external_attributes_are_not_verifier_external(name):
    for attribute in (f"verifier::{name}", f"verifier({name})", f"verifier(inline, {name})",
                      f"verifier({name}, inline)", f"verifier(inline, other(external), {name})",
                      f"cfg_attr(verus_keep_ghost, verifier(inline, {name}))"):
        assert vsc.lint("a.rs", f"// VERUS_TRUSTED: r\n#[{attribute}]\nfn f() {{}}\n") == ([], 1)


def test_fn_inside_a_verus_block_needs_no_mark_but_outside_does():
    text = "fn a() {}\nverus! {\nspec fn s() -> bool { true }\nfn b() { if true {} }\n}\nfn c() {}\n"
    assert unmarked(text) == ["a", "c"]


@pytest.mark.parametrize("item", [
    "fn f() {}", "pub fn f() {}", "pub(crate) const fn f() {}", "unsafe fn f() {}",
    'pub unsafe extern "C" fn f() {}', "#[inline(always)] fn f() {}", "#[inline(always)]\nfn f() {}",
    "impl S { fn f(&self) {} }", "impl S {\n    pub fn f(&self) {}\n}", "pub\nfn\nf() {}",
    "#[cfg_attr(not(verus_keep_ghost), verus_verify)]\nfn f() {}",
    "#[cfg_attr(verus_keep_ghost, verus_spec(requires verus_verify))]\nfn f() {}",
    "#[verus_verify]\nstruct S;\nfn f() {}", "#[verus_verify] fn a() {} fn f() {}",
    "// VERUS_TRUSTED: r\nfn a() {} fn f() {}",
    "#[verus_verify]\nfn a() {\n    fn f() {}\n}"])
def test_an_unmarked_fn_is_a_finding(item):
    assert unmarked(item + "\n") == ["f"]


@pytest.mark.parametrize("item", [
    "#[verus_verify]\nfn f() {}", "#[verus_verify] fn f() {}",
    '#[cfg_attr(verus_keep_ghost, verus_verify)]\n#[link_section = "a]b"]\nextern "C" fn f() {}',
    "#[cfg_attr(verus_keep_ghost, verus_spec(requires a[0] < 4,\n    b), verus_verify)]\n#[inline]\nfn f() {}",
    "#[verus_verify]\n// why\n\npub fn f() {}",
    "impl S {\n    #[verus_verify]\n    fn f(&self) {}\n}",
    "// VERUS_TRUSTED: r\n#[inline(always)]\npub unsafe fn f() {}"])
def test_a_marked_fn_is_not_a_finding(item):
    assert unmarked(item + "\n") == []


def test_a_backslash_ending_a_raw_string_does_not_hide_the_next_fn():
    assert unmarked('const R: &str = r"\\";\nfn f() {}\nconst Q: &str = "";\n') == ["f"]


def test_fn_in_comments_strings_and_types_is_not_a_function():
    assert unmarked("// fn a() {}\n/* fn b() {} */\n/// fn c()\n"
                    'const S: &str = "fn d() {}";\nconst R: &str = r#"fn e() {}"#;\n'
                    'type T = fn(u32) -> u32;\ntype U = unsafe extern "C" fn(*mut u8) -> i32;\n'
                    "struct H<F: Fn(u32), G: FnMut (u32)> { f: F, g: G, h: fn (u32) }\n") == []


@pytest.mark.parametrize("attribute, line, shown", [
    ("#[verus_verify(external)]", 1, "verus_verify(external)"),
    ("#[verus_verify()]", 1, "verus_verify()"),
    ("#[cfg_attr(verus_keep_ghost, verus_verify(external))]", 1, "verus_verify(external)"),
    ("#[cfg_attr(not(verus_keep_ghost), verus_verify(external))]", 1, "verus_verify(external)"),
    ("#[cfg_attr(a, cfg_attr(b, verus_verify(external)))]", 1, "verus_verify(external)"),
    ("#[cfg_attr(verus_keep_ghost, inline,\n    verus_verify(spinoff_prover,\n    external))]", 2,
     "verus_verify(spinoff_prover, external)"),
    ("#[verus_verify]\n#[verus_verify(external)]", 2, "verus_verify(external)")])
def test_verus_verify_with_arguments_is_one_finding_anywhere(attribute, line, shown):
    for before, item, after in (("", "fn f() {}", ""), ("// VERUS_TRUSTED: r\n", "fn f() {}", ""),
                                ("verus! {\n", "fn f() {}", "\n}"), ("", "struct S;", ""),
                                ("", "impl S {\n#[verus_verify]\nfn f() {}\n}", ""),
                                ("", "mod m {\n#[verus_verify]\nfn f() {}\n}", "")):
        text = f"{before}{attribute}\n{item}{after}\n"
        assert vsc.lint("a.rs", text)[0] == [
            f"a.rs:{before.count(chr(10)) + line}: verus_verify with arguments ({shown}) is not "
            "accepted, only the bare form"], text


def test_each_verus_verify_with_arguments_is_a_finding():
    findings, _ = vsc.lint("a.rs", "#[verus_verify(a)]\n#[verus_verify(b)]\nfn f() {}\n")
    assert [f.split(": ")[0] for f in findings] == ["a.rs:1", "a.rs:2"]


# ------------------------------------------- code hidden from Verus by a cfg

def hidden(text):
    """(line, cfg) of each cfg finding; there must be no other finding."""
    findings, _ = vsc.lint("a.rs", text)
    assert all(" can hide code from Verus: " in f for f in findings), findings
    return [(int(f.split(":")[1]), f.split(": ")[1].split(" can hide")[0]) for f in findings]


def test_a_fn_hidden_from_verus_with_a_proved_twin_is_a_finding():
    text = ("#[verus_verify]\n#[cfg(not(verus_keep_ghost))]\nfn f() -> u32 { 1 }\n"
            "#[verus_verify]\n#[cfg(verus_keep_ghost)]\nfn f() -> u32 { 0 }\n")
    assert vsc.lint("a.rs", text)[0] == [
        "a.rs:2: cfg(not(verus_keep_ghost)) can hide code from Verus: only cfg(verus_keep_ghost), "
        "and cfg(not(verus_keep_ghost)) on bpf_object!, are allowed"]


NOT_GHOST = "cfg(not(verus_keep_ghost))"


@pytest.mark.parametrize("text, expected", [
    ("#[cfg(not(verus_keep_ghost))]\nverus! {\nfn f() {}\n}\n", [(1, NOT_GHOST)]),
    ("verus! {\n#[cfg(not(verus_keep_ghost))]\nfn f() {}\n}\n", [(2, NOT_GHOST)]),
    ("// VERUS_TRUSTED: r\n#[cfg(not(verus_keep_ghost))]\nfn f() {}\n", [(2, NOT_GHOST)]),
    ("// VERUS_TRUSTED: r\nfn f() {\n    #[cfg(not(verus_keep_ghost))]\n    g();\n}\n", [(3, NOT_GHOST)]),
    ('#[verus_verify]\n#[cfg(target_arch = "bpf")]\nfn f() {}\n', [(2, 'cfg(target_arch = " ")')]),
    ("#[verus_verify]\n# [ cfg (\n    all(verus_keep_ghost, x)\n) ]\nfn f() {}\n",
     [(2, "cfg(all(verus_keep_ghost, x))")]),
    ("#[verus_verify]\nfn f() { if cfg!(verus_keep_ghost) {} }\n", [(2, "cfg!(verus_keep_ghost)")]),
    ("const A: bool = core::cfg! [x];\n", [(1, "cfg!(x)")]),
    ("#[cfg_attr(verus_keep_ghost, cfg(any()))]\n#[verus_verify]\nfn f() {}\n",
     [(1, "cfg(any()) inside cfg_attr")]),
    ("#[cfg_attr(x, inline,\n    cfg(verus_keep_ghost))]\n#[verus_verify]\nfn f() {}\n",
     [(2, "cfg(verus_keep_ghost) inside cfg_attr")]),
    ("#![cfg_attr(a, cfg_attr(b, cfg(c)), cfg(d))]\n",
     [(1, "cfg(c) inside cfg_attr"), (1, "cfg(d) inside cfg_attr")]),
    ('#[cfg_attr(x, cfg(not(verus_keep_ghost)))]\nbpf_object!("GPL");\n',
     [(1, NOT_GHOST + " inside cfg_attr")]),
    # Not the exception: on the file, another cfg, another item before the macro.
    ('#![cfg(not(verus_keep_ghost))]\nbpf_object!("GPL");\n', [(1, NOT_GHOST)]),
    ('#[cfg(x)]\nbpf_object!("GPL");\n', [(1, "cfg(x)")]),
    ('#[cfg(not(verus_keep_ghost))]\nstruct S;\nbpf_object!("GPL");\n', [(1, NOT_GHOST)])])
def test_a_cfg_that_can_hide_code_is_a_finding(text, expected):
    assert hidden(text) == expected


@pytest.mark.parametrize("text", [
    '#[cfg(not(verus_keep_ghost))]\nbpf_object!("GPL");\n',
    '#[cfg( not( verus_keep_ghost ) )]\n#[allow(a[0])]\n// why\n#[rustfmt::skip]\nbpf_object! ("GPL");\n',
    '#[allow(x)]\n#[cfg(not(verus_keep_ghost))]\nbpf_object!("GPL");\n',
    '#[cfg(verus_keep_ghost)]\nuse a::b;\n#[cfg(verus_keep_ghost)]\ninclude!("specs.rs");\n',
    "#[cfg(verus_keep_ghost)]\nverus! {\nfn f() {}\n}\n",
    "#[cfg( verus_keep_ghost )]\n#[verus_verify]\nfn f() {\n    #[cfg(verus_keep_ghost)]\n    proof! { }\n}\n",
    "#![cfg_attr(verus_keep_ghost, feature(x))]\n#[cfg_attr(verus_keep_ghost, verus_verify)]\nfn f() {}\n",
    "#[cfg_attr(cfg(x), inline)]\n#[cfg_attr(all(a, b), doc(cfg(x)))]\nstruct S;\n",
    '// #[cfg(x)] cfg!(x)\n/* #[cfg(x)] */\nconst S: &str = "#[cfg(x)] cfg!(x)";\n'])
def test_other_cfgs_are_not_findings(text):
    assert hidden(text) == []
