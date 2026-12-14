"""Idiomatic variants (progs/idiomatic/<n>.rs, TRANSLATING.md) are named
idiomatic/<n> by the prover guard and the linter, and judged against the C
side of <n>; a plain name resolves exactly as before."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "equiv"))
import guard  # noqa: E402
import translint  # noqa: E402
from test_maps_sections_lint import A, W, write_object  # noqa: E402


def md5(path):
    return hashlib.md5(Path(path).read_bytes()).hexdigest()


# ------------------------------------------------------------------ guard

def test_split_name_and_objects(tmp_path):
    repo, c_dir = str(tmp_path), str(tmp_path / "c")
    assert guard.split_name("a", repo) == ("a", "a", os.path.join(repo, "bld", "a.bpf.o"))
    assert guard.split_name("idiomatic/a", repo) == (
        "idiomatic/a", "a", os.path.join(repo, "bld", "idiomatic", "a.bpf.o"))
    assert guard.objects("a", c_dir, repo) == (os.path.join(c_dir, "a.bpf.o"),
                                               os.path.join(repo, "bld", "a.bpf.o"))
    assert guard.objects("idiomatic/a", c_dir, repo) == (
        os.path.join(c_dir, "a.bpf.o"), os.path.join(repo, "bld", "idiomatic", "a.bpf.o"))


def test_check_args_name_both_objects_only_for_a_variant(tmp_path):
    repo, c_dir = str(tmp_path), str(tmp_path / "c")
    assert guard.check_args("a", c_dir, repo) == ["a"]
    assert guard.check_args("idiomatic/a", c_dir, repo) == [
        "idiomatic/a", "--rust-obj", os.path.join(repo, "bld", "idiomatic", "a.bpf.o"),
        "--c-obj", os.path.join(c_dir, "a.bpf.o")]


@pytest.fixture
def guard_stack(tmp_path, monkeypatch):
    """A scratch repo with a, its variant and one C object; check.py is
    replaced by a recorder that reports every program equivalent."""
    repo, c_dir = tmp_path / "repo", tmp_path / "c"
    for p in (repo / "bld/idiomatic", repo / "equiv/results", c_dir):
        p.mkdir(parents=True)
    (c_dir / "a.bpf.o").write_text("C")
    (repo / "bld/a.bpf.o").write_text("Rust")
    (repo / "bld/idiomatic/a.bpf.o").write_text("idiomatic Rust")
    (repo / "bld/vmlinux.btf").write_text("not an object")
    monkeypatch.setattr(guard, "REPO", str(repo))
    monkeypatch.setattr(guard, "DEFAULT_C_DIR", str(c_dir))
    monkeypatch.setattr(guard, "BASELINE", str(repo / "equiv/results/baseline.tsv"))
    monkeypatch.setattr(guard, "tool_hash", lambda: "tool")
    checks = []

    def fake_check(argv, **kwargs):
        args = argv[3:]
        checks.append(args)
        return subprocess.CompletedProcess(
            argv, 0, f"  EQUIV    s:f  [ok]\n{args[0]}: 1/1 program(s) proved equivalent\n", "")

    monkeypatch.setattr(guard.subprocess, "run", fake_check)
    return repo, c_dir, checks


def run_guard(monkeypatch, *names):
    monkeypatch.setattr(sys, "argv", ["guard.py", "--jobs", "1", *names])
    return guard.main()


def test_guard_proves_a_variant_against_its_c_object_under_its_own_row(guard_stack, monkeypatch):
    repo, c_dir, checks = guard_stack
    assert run_guard(monkeypatch) == 0
    variant = str(repo / "bld/idiomatic/a.bpf.o")
    assert sorted(checks) == [
        ["a", "--timeout", "30000"],
        ["idiomatic/a", "--rust-obj", variant, "--c-obj", str(c_dir / "a.bpf.o"),
         "--timeout", "30000"]]
    rows = guard.load_baseline()
    assert set(rows) == {"a", "idiomatic/a"}
    assert rows["idiomatic/a"]["r"] == md5(variant)
    assert rows["idiomatic/a"]["c"] == rows["a"]["c"] == md5(c_dir / "a.bpf.o")
    assert rows["a"]["r"] == md5(repo / "bld/a.bpf.o")
    assert rows["idiomatic/a"]["verdict"] == "EQUIV"


def test_guard_with_a_named_variant_leaves_the_first_translation_alone(guard_stack, monkeypatch):
    repo, _, checks = guard_stack
    assert run_guard(monkeypatch, "idiomatic/a") == 0
    assert [c[0] for c in checks] == ["idiomatic/a"]
    assert set(guard.load_baseline()) == {"idiomatic/a"}


def test_guard_reports_a_missing_variant_object(guard_stack, monkeypatch, capsys):
    repo, _, checks = guard_stack
    (repo / "bld/idiomatic/a.bpf.o").unlink()
    assert run_guard(monkeypatch, "idiomatic/a") == 0
    assert checks == [] and "1 missing objects" in capsys.readouterr().out


def test_built_names_without_variants_are_the_old_list(tmp_path):
    (tmp_path / "bld").mkdir()
    for f in ("b.bpf.o", "a.bpf.o", "a.bc", "vmlinux.btf"):
        (tmp_path / "bld" / f).write_text("")
    assert guard.built_names(str(tmp_path)) == ["a", "b"]
    (tmp_path / "bld/idiomatic").mkdir()
    (tmp_path / "bld/idiomatic/b.bpf.o").write_text("")
    (tmp_path / "bld/idiomatic/b.bc").write_text("")
    assert guard.built_names(str(tmp_path)) == ["a", "b", "idiomatic/b"]


# -------------------------------------------------------------- translint

@pytest.fixture
def lint_repo(tmp_path, monkeypatch):
    repo, c = tmp_path / "repo", tmp_path / "c"
    for p in (repo / "progs/idiomatic", repo / "bld/idiomatic", c):
        p.mkdir(parents=True)
    monkeypatch.setattr(translint, "REPO", str(repo))
    monkeypatch.setattr(translint, "C_OBJ_DIR", str(c))
    monkeypatch.setattr(translint, "C_PROGS", str(c))
    return repo, c


def test_a_plain_name_resolves_as_before(lint_repo):
    repo, c = lint_repo
    assert translint.rust_source("t") == os.path.join(str(repo), "progs", "t.rs")
    assert translint.rust_object("t") == os.path.join(str(repo), "bld", "t.bpf.o")
    assert translint.c_source("t") == os.path.join(str(c), "t.c")
    assert translint.c_object("t") == os.path.join(str(c), "t.bpf.o")


def test_a_variant_resolves_to_its_own_rust_and_the_c_side_of_its_name(lint_repo):
    repo, c = lint_repo
    name = "idiomatic/t"
    assert translint.rust_source(name) == os.path.join(str(repo), "progs", "idiomatic/t.rs")
    assert translint.rust_object(name) == os.path.join(str(repo), "bld", "idiomatic/t.bpf.o")
    assert translint.c_source(name) == os.path.join(str(c), "t.c")
    assert translint.c_object(name) == os.path.join(str(c), "t.bpf.o")


def test_a_variant_without_its_first_translation_is_an_error(lint_repo):
    repo, _ = lint_repo
    (repo / "progs/idiomatic/t.rs").write_text("\n")
    assert [(lvl, cls) for lvl, cls, _ in translint.lint("idiomatic/t")] == [
        ("ERROR", "variant-pair")]
    (repo / "progs/t.rs").write_text("\n")
    assert translint.lint("idiomatic/t") == []
    assert translint.lint("t") == []


def test_variant_pair_honours_allow(lint_repo):
    repo, _ = lint_repo
    (repo / "progs/idiomatic/t.rs").write_text("// translint: allow(variant-pair) test\n")
    assert translint.lint("idiomatic/t") == []


def test_a_variant_is_linted_against_its_c_side_with_every_class_on(lint_repo):
    repo, c = lint_repo
    (repo / "progs/t.rs").write_text("\n")
    (repo / "progs/idiomatic/t.rs").write_text("\n")
    (c / "t.c").write_text("p = q + sizeof(*q);\n")
    write_object(str(repo / "bld/idiomatic/t.bpf.o"),
                 [(".maps", W | A, ["hash"]), (".maps", A, ["array"])])
    write_object(str(repo / "bld/t.bpf.o"), [(".maps", W | A, ["hash", "array"])])
    got = [(lvl, cls) for lvl, cls, _ in translint.lint("idiomatic/t")]
    # the variant's own object, and the C source of t
    assert got == [("ERROR", "maps-sections"), ("NOTE", "ptr-scaling")]
    assert [(lvl, cls) for lvl, cls, _ in translint.lint("t")] == [("NOTE", "ptr-scaling")]


def test_the_default_list_takes_the_variants_after_the_translations(lint_repo, monkeypatch, capsys):
    repo, _ = lint_repo
    (repo / "progs/t.rs").write_text("\n")
    (repo / "progs/idiomatic/t.rs").write_text("\n")
    (repo / "progs/idiomatic/u.rs").write_text("\n")
    assert translint.corpus_names() == ["t", "idiomatic/t", "idiomatic/u"]
    monkeypatch.setattr(sys, "argv", ["translint.py"])
    assert translint.main() == 1
    out = capsys.readouterr().out
    assert "== idiomatic/u\n  ERROR [variant-pair]" in out
    assert "across 3 translation(s)" in out
