"""scripts/accept.py's checks over parsed rows and path lists (no kernel,
no build tree, no git)."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import accept  # noqa: E402
import ci_nightly  # noqa: E402
import guard  # noqa: E402
import qemu_gate  # noqa: E402

GATE = """# name\trust_md5\tc_md5\tenv_md5\tverdict\tseconds\tsummary
a\tra\tca\te\tPASS\t2\tSummary: 1/0 PASSED
b\trb\tcb\te\tNO-ORACLE\t1\tno consuming prog_tests
"""
PROOF = """# name\tc_md5\trust_md5\ttool_md5\tverdict\tdetail
a\tca\tra\tt\tEQUIV\ta: 1/1 program(s) proved equivalent
b\tcb\trb\tt\tBAIL\tb: 0/1
"""


def rows(gate=GATE, proof=PROOF):
    return qemu_gate.parse_baseline(gate), ci_nightly.read_baseline(proof)


# ---- 1. protected files ----

def test_patterns_skip_comments_and_blanks():
    assert accept.read_patterns("# x\n\n  a/b \n#y\nc\n") == ["a/b", "c"]


def test_glob_star_stays_in_one_component():
    assert accept.is_protected("equiv/guard.py", ["equiv/*.py"])
    assert not accept.is_protected("equiv/tests/test_accept.py", ["equiv/*.py"])
    assert not accept.is_protected("equiv/guard.pyc", ["equiv/*.py"])
    assert accept.is_protected("patches/kernel/0001-x.patch", ["patches/**"])
    assert accept.is_protected(".claude/settings.json", [".claude/**"])
    assert not accept.is_protected("scripts/gate.py.orig", ["scripts/gate.py"])
    assert accept.is_protected("a/b/c/x.tsv", ["**/x.tsv"])
    assert accept.is_protected("x.tsv", ["**/x.tsv"])


def test_protected_changes():
    patterns = ["equiv/waivers.tsv", "patches/**", "equiv/*.py"]
    base = {"equiv/waivers.tsv": "1", "equiv/guard.py": "2", "progs/a.rs": "3",
            "patches/kernel/README.md": "4"}
    assert accept.protected_changes(base, dict(base), patterns) == []
    now = dict(base, **{"equiv/waivers.tsv": "9", "progs/a.rs": "9",
                        "patches/kernel/0001.patch": "5"})
    del now["equiv/guard.py"]
    assert accept.protected_changes(base, now, patterns) == [
        "equiv/guard.py", "equiv/waivers.tsv", "patches/kernel/0001.patch"]


def test_bootstrap_exempts_only_the_tool_itself():
    now = {"scripts/accept.py": "1", "scripts/protected-files": "2", "equiv/new.py": "3"}
    assert accept.protected_changes({}, now, ["equiv/*.py", *accept.SELF_FILES],
                                    exempt=accept.SELF_FILES) == ["equiv/new.py"]


def test_list_covers_the_judges_inputs():
    patterns = accept.read_patterns((ROOT / accept.PROTECTED).read_text())
    for name in qemu_gate.ENV_FILES + ["kernel-commit"]:
        assert accept.is_protected(name, patterns), name
    for name in guard.TOOL_FILES:
        assert accept.is_protected("equiv/" + name, patterns), name
    for name in accept.SELF_FILES:
        assert accept.is_protected(name, patterns), name


# ---- 2. baseline discipline ----

def test_untouched_and_named_changes_pass():
    gate, proof = rows()
    gate2, proof2 = rows(GATE.replace("a\tra", "a\trA"), PROOF.replace("\tra\t", "\trA\t"))
    assert accept.discipline("gate", gate, gate2, {"a"}) == []
    assert accept.discipline("prover", proof, proof2, {"a"}) == []


def test_new_named_row_passes():
    gate, _ = rows()
    gate2, _ = rows(GATE + "c\trc\tcc\te\tPASS\t1\tok\n")
    assert accept.discipline("gate", gate, gate2, {"c"}) == []


def test_reseed_of_another_row_fails():
    gate, _ = rows()
    gate2, _ = rows(GATE.replace("b\trb\tcb\te\tNO-ORACLE", "b\trb\tcb\te\tPASS"))
    (failure,) = accept.discipline("gate", gate, gate2, {"a"})
    assert "b (not named) changed (verdict)" in failure


def test_other_row_appearing_or_disappearing_fails():
    _, proof = rows()
    _, gone = rows(proof=PROOF.splitlines(keepends=True)[0] + PROOF.splitlines(keepends=True)[1])
    assert accept.discipline("prover", proof, gone, {"a"}) == [
        "prover: the row of b (not named) disappeared"]
    _, extra = rows(proof=PROOF + "c\tcc\trc\tt\tEQUIV\tx\n")
    assert accept.discipline("prover", proof, extra, {"a"}) == [
        "prover: a row for c (not named) appeared"]


def test_named_row_disappearing_fails():
    gate, _ = rows()
    gone = {k: v for k, v in gate.items() if k != "a"}
    assert accept.discipline("gate", gate, gone, {"a"}) == ["gate: the row of a disappeared"]


# ---- 4. freshness ----

def test_fresh_rows_pass():
    gate, proof = rows()
    assert accept.freshness(["a"], gate, proof, {"a": "ra"}) == []


def test_stale_missing_and_self_judged_rows_fail():
    gate, proof = rows()
    assert len(accept.freshness(["a"], gate, proof, {"a": "rX"})) == 2
    assert accept.freshness(["a"], gate, proof, {"a": None}) == [
        "freshness: bld/a.bpf.o does not exist"]
    assert accept.freshness(["a"], {}, proof, {"a": "ra"}) == ["freshness: a has no gate row"]
    gate2, proof2 = rows(GATE.replace("ca", "ra"), PROOF.replace("ca", "ra"))
    failures = accept.freshness(["a"], gate2, proof2, {"a": "ra"})
    assert len(failures) == 2 and all("against itself" in f for f in failures)


# ---- 5. verdicts ----

def v(verdict, **extra):
    return dict(verdict=verdict, summary="s", detail="d", **extra)


def test_gate_verdicts():
    ok = accept.gate_verdicts
    assert ok(["a"], {"a": v("PASS")}, {"a": v("PASS")}) == []
    assert ok(["a"], {"a": v("PASS")}, {"a": v("NO-ORACLE")}) == ["verdicts: a gate PASS -> NO-ORACLE"]
    assert ok(["a"], {"a": v("NO-ORACLE")}, {"a": v("NO-ORACLE")}) == []
    assert ok(["a"], {"a": v("NO-ORACLE")}, {"a": v("PASS")}) == []
    assert ok(["a"], {"a": v("FAIL")}, {"a": v("FAIL")}) == ["verdicts: a gate FAIL (s)"]
    assert ok(["a"], {"a": v("NO-ORACLE")}, {"a": v("FAIL")}) == ["verdicts: a gate FAIL (s)"]
    assert ok(["a"], {}, {"a": v("PASS")}) == []
    assert ok(["a"], {}, {"a": v("NO-ORACLE")}) != []
    assert ok(["a"], {}, {"a": v("NO-ORACLE")}, allow_no_oracle=True) == []
    assert ok(["a"], {}, {"a": v("FAIL")}, allow_no_oracle=True) != []
    assert ok(["a"], {"a": v("PASS")}, {}) == ["verdicts: a has no gate verdict"]


def test_proof_verdicts():
    ok = accept.proof_verdicts
    assert ok(["a"], {"a": v("EQUIV")}, {"a": v("EQUIV")}) == []
    assert ok(["a"], {"a": v("EQUIV")}, {"a": v("BAIL")}) == ["verdicts: a prover EQUIV -> BAIL (d)"]
    assert ok(["a"], {"a": v("EQUIV")}, {"a": v("INEQUIV")}) != []
    assert ok(["a"], {"a": v("BAIL")}, {"a": v("TIMEOUT")}) == []
    assert ok(["a"], {"a": v("BAIL")}, {"a": v("EQUIV")}) == []
    assert ok(["a"], {"a": v("BAIL")}, {"a": v("INEQUIV")}) == ["verdicts: a prover BAIL -> INEQUIV (d)"]
    assert ok(["a"], {"a": v("TIMEOUT")}, {"a": v("ERROR")}) != []
    assert ok(["a"], {"a": v("INEQUIV")}, {"a": v("INEQUIV")}) == []
    assert ok(["a"], {}, {"a": v("BAIL")}) == []
    assert ok(["a"], {}, {"a": v("ERROR")}) == ["verdicts: a prover new, ERROR (d)"]
    assert ok(["a"], {"a": v("EQUIV")}, {}) == ["verdicts: a has no prover verdict"]


# ---- re-judging rows that differ from BASE ----

def test_changed_rows_are_rejudged():
    gate, _ = rows()
    hand_written = dict(gate, a=dict(gate["a"], verdict="PASS", r="new"))
    assert accept.changed_rows(gate, gate, ["a", "b"]) == []
    assert accept.changed_rows(gate, hand_written, ["a", "b"]) == ["a"]
    assert accept.changed_rows({}, gate, ["a"]) == ["a"]


def test_drop_rows_keeps_header_and_others():
    assert accept.drop_rows(GATE, ["a"]) == GATE.replace(GATE.splitlines(keepends=True)[1], "")
    assert accept.drop_rows(GATE, []) == GATE


def test_report_marks_the_outcome():
    gate, proof = rows()
    text = accept.report(["a"], (gate, gate), (proof, proof), [], ["Base: x"])
    assert text.startswith("# accept: ACCEPT") and "| a | PASS | PASS | EQUIV | EQUIV |" in text
    text = accept.report(["a"], (gate, {}), (proof, proof), ["verdicts: no"], [])
    assert "# accept: REJECT" in text and "| a | PASS | - |" in text and "- verdicts: no" in text
