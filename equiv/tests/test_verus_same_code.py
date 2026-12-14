"""scripts/verus_same_code.py: a Verus copy's BPF build must have the gated
translation's instructions, and its trusted surface is only verus/specs.rs
and functions marked `// VERUS_TRUSTED: <reason>` (docs/verus-feasibility.md).
No Verus and no LLVM needed: the disassembly is faked."""
from pathlib import Path
import stat
import sys
import textwrap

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
                        "(and outside verus/specs.rs)"]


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


def test_the_repository_copies_pass_the_lint():
    for path in sorted((ROOT / "verus").glob("*.rs")):
        if path.name != "specs.rs":
            findings, n = vsc.lint(str(path), path.read_text())
            assert findings == [] and n > 0, (path, findings)
