"""The nightly reporter files one issue only when results leave the baselines."""
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import nightly_report as nr  # noqa: E402

STAGES_OK = [dict(name=n, exit=0, seconds=1.0) for n in
             ["restore-before", "ci-fast", "rebuild", "translint", "codegen"]]


HIDDEN = {"label", "state", "listed"}


class Gh:
    """Stands in for gh: the issues (REST shape; an issue's "label" key,
    default `nightly`, decides which label query lists it and the labels a
    fetch by number shows, "state" defaults to open, and "listed": False
    keeps it out of the label-filtered list as the lagging list does). A
    created issue gets the next number from 7 and stays unlisted. Every call
    is recorded; a fetch of an unknown number fails like gh on a 404."""

    def __init__(self, issues=()):
        self.issues = list(issues)
        self.calls = []
        self.next_number = 7

    def __call__(self, args, input=None):
        body = None
        if "--body-file" in args:
            body = Path(args[args.index("--body-file") + 1]).read_text()
        self.calls.append((list(args), body))
        if args[0] == "api":
            one = re.fullmatch(r"repos/\{owner\}/\{repo\}/issues/(\d+)", args[1])
            if one:
                for i in self.issues:
                    if i["number"] == int(one.group(1)):
                        shown = {k: v for k, v in i.items() if k not in HIDDEN}
                        return json.dumps(dict(shown, state=i.get("state", "open"),
                                               labels=[{"name": i.get("label", nr.LABEL)}]))
                raise RuntimeError(f"gh {' '.join(args)}: exit 1: HTTP 404: Not Found")
            label = re.search(r"labels=([^&]+)", args[1]).group(1)
            return json.dumps([{k: v for k, v in i.items() if k not in HIDDEN}
                               for i in self.issues
                               if i.get("label", nr.LABEL) == label
                               and i.get("state", "open") == "open"
                               and i.get("listed", True)])
        if args[:2] == ["issue", "create"]:
            number, self.next_number = self.next_number, self.next_number + 1
            self.issues.append(dict(number=number, label=args[args.index("--label") + 1],
                                    body=body, listed=False))
            return f"https://github.com/o/r/issues/{number}\n"
        return ""

    def writes(self):
        return [(a, b) for a, b in self.calls if a[0] != "api"]

    def writes_to(self, number):
        return [(a, b) for a, b in self.writes() if str(number) in a[2:3]]


@pytest.fixture
def env(tmp_path, monkeypatch):
    def run(argv, issues=(), fake=None):
        fake = fake or Gh(issues)
        monkeypatch.setattr(nr, "gh", fake)
        assert nr.main([*argv, "--repo-dir", str(tmp_path)]) == 0
        return fake
    run.repo = tmp_path
    run.skips = tmp_path / "nightly" / "skips"
    run.state = tmp_path / "nightly" / "issues.json"
    return run


def summary(tmp_path, name="run", **over):
    data = dict(status="FAIL", commit="abc123", kernel_pin="pin", names=["a", "b"],
                stages=STAGES_OK + [dict(name="proof", exit=1, seconds=2.0),
                                    dict(name="qemu-verifier-runtime", exit=0, seconds=3.0)],
                proof={}, runtime={}, proof_changes=[], runtime_changes=[])
    data.update(over)
    run_dir = tmp_path / "nightly" / name
    run_dir.mkdir(parents=True)
    (run_dir / "summary.json").write_text(json.dumps(data))
    return run_dir


CHANGE = [dict(name="a", before="EQUIV", after="BAIL", regression=True)]


def issue(fp, number=5, extra="text"):
    return dict(number=number, body=f"{extra}\n<!-- nightly-fingerprint: {fp} -->\n")


def fp_of(**over):
    data = dict(status="FAIL", stages=STAGES_OK, proof_changes=[], runtime_changes=[])
    data.update(over)
    return nr.fingerprint(nr.finding_of(data))


def test_quiet_without_issue_writes_nothing(env, capsys):
    fake = env([str(summary(env.repo))])
    assert fake.writes() == []
    assert "quiet, nothing filed" in capsys.readouterr().out


def test_change_without_issue_creates_one_with_marker(env, capsys):
    fake = env([str(summary(env.repo, proof_changes=CHANGE))])
    [(args, body)] = fake.writes()
    assert args[:2] == ["issue", "create"] and "--label" in args and nr.LABEL in args
    assert f"<!-- nightly-fingerprint: {fp_of(proof_changes=CHANGE)} -->" in body
    assert "| a | EQUIV | BAIL | yes |" in body
    assert "created issue #7" in capsys.readouterr().out


def test_same_finding_writes_nothing(env, capsys):
    fake = env([str(summary(env.repo, proof_changes=CHANGE))],
               issues=[issue(fp_of(proof_changes=CHANGE))])
    assert fake.writes() == []
    assert "unchanged (#5)" in capsys.readouterr().out


def test_lookup_uses_rest_list_not_search(env):
    main = ["api", "repos/{owner}/{repo}/issues?labels=nightly&state=open&per_page=30"]
    unstable = ["api",
                "repos/{owner}/{repo}/issues?labels=nightly-unstable&state=open&per_page=30"]
    fake = env([str(summary(env.repo))])
    assert [a for a, _ in fake.calls] == [main, unstable]
    fake = env([str(summary(env.repo, name="flaky", proof_changes=FLAKY))])
    assert [a for a, _ in fake.calls if a[0] == "api"] == [main, unstable]


def test_pull_request_with_label_is_ignored(env, capsys):
    pr = dict(issue(fp_of(proof_changes=CHANGE), number=3), pull_request={"url": "u"})
    run_dir = str(summary(env.repo, proof_changes=CHANGE))
    fake = env([run_dir], issues=[pr, issue(fp_of(proof_changes=CHANGE), number=8)])
    assert fake.writes() == []
    assert "unchanged (#8)" in capsys.readouterr().out
    fake = env([run_dir], issues=[pr])
    [(args, _)] = fake.writes()
    assert args[:2] == ["issue", "create"]


def test_null_body_counts_as_empty(env):
    fake = env([str(summary(env.repo, proof_changes=CHANGE))],
               issues=[dict(number=4, body=None)])
    assert [a[:3] for a, _ in fake.writes()] == [["issue", "edit", "4"], ["issue", "comment", "4"]]


def test_different_finding_edits_and_comments(env):
    runtime = [dict(name="b", before="PASS", after="FAIL")]
    fake = env([str(summary(env.repo, runtime_changes=runtime))],
               issues=[issue("0123456789abcdef", number=9), issue("x", number=12)])
    writes = fake.writes()
    assert [a[:3] for a, _ in writes] == [["issue", "edit", "9"], ["issue", "comment", "9"]]
    assert f"nightly-fingerprint: {fp_of(runtime_changes=runtime)}" in writes[0][1]
    assert "| b | PASS | FAIL |" in writes[1][1]
    assert "nightly-fingerprint" not in writes[1][1]


def test_quiet_with_open_finding_comments_and_resets_marker(env, capsys):
    fake = env([str(summary(env.repo))], issues=[issue("0123456789abcdef", extra="old table")])
    writes = fake.writes()
    assert [a[:3] for a, _ in writes] == [["issue", "comment", "5"], ["issue", "edit", "5"]]
    assert "Back to the baselines at abc123 (run nightly/run)" in writes[0][1]
    edited = writes[1][1]
    assert "<!-- nightly-fingerprint: none -->" in edited and "0123456789abcdef" not in edited
    assert "old table" in edited and "Back to the baselines" in edited
    assert not any(a[1] == "close" for a, _ in writes)
    assert "back to baseline (#5)" in capsys.readouterr().out


def test_quiet_with_marker_none_writes_nothing(env):
    fake = env([str(summary(env.repo))], issues=[issue("none")])
    assert fake.writes() == []


def test_error_status_is_a_finding(env):
    fake = env([str(summary(env.repo, status="ERROR", error="guest panic"))])
    [(args, body)] = fake.writes()
    assert args[1] == "create" and "guest panic" in body


def test_failed_codegen_is_a_finding_failed_proof_is_not():
    stages = [dict(name="codegen", exit=1, seconds=1.0)]
    assert nr.finding_of(dict(status="FAIL", stages=stages)) == [["stage", "codegen", 1]]
    for name in ["proof", "qemu-verifier-runtime"]:
        assert nr.finding_of(dict(status="FAIL", stages=[dict(name=name, exit=1)])) == []
    assert nr.fingerprint([]) == "none"


def test_fingerprint_ignores_row_order():
    rows = [dict(name="b", before="PASS", after="FAIL"), dict(name="a", before=None, after="PASS")]
    one = nr.finding_of(dict(runtime_changes=rows))
    two = nr.finding_of(dict(runtime_changes=rows[::-1]))
    assert nr.fingerprint(one) == nr.fingerprint(two) != "none"


def test_tables_are_capped():
    rows = [dict(name=f"o{i:03}", before="PASS", after="FAIL") for i in range(130)]
    text = nr.describe(nr.finding_of(dict(runtime_changes=rows)), {}, "nightly/run")
    assert "| o099 |" in text and "| o100 |" not in text and "… and 30 more" in text


FLAKY = [dict(name="slow", before="BAIL", after="TIMEOUT", regression=False)]


def test_nonproof_move_alone_leaves_the_main_issue_quiet(env, capsys):
    fake = env([str(summary(env.repo, proof_changes=FLAKY))])
    [(args, _)] = fake.writes()
    assert args[:2] == ["issue", "create"] and nr.LABEL not in args
    assert "nightly-report: quiet, nothing filed; unstable: created issue #7" in \
        capsys.readouterr().out
    for before, after in [("TIMEOUT", "BAIL"), ("UNKNOWN", "NOPROGS")]:
        rows = [dict(name="x", before=before, after=after, regression=False)]
        assert nr.finding_of(dict(proof_changes=rows)) == []


def test_nonproof_move_is_counted_outside_the_fingerprint(env):
    fake = env([str(summary(env.repo, proof_changes=FLAKY + CHANGE))])
    (args, body), (unstable, _) = fake.writes()
    assert args[:2] == ["issue", "create"] and nr.LABEL in args
    assert nr.UNSTABLE_LABEL in unstable and nr.LABEL not in unstable
    assert f"<!-- nightly-fingerprint: {fp_of(proof_changes=CHANGE)} -->" in body
    assert fp_of(proof_changes=FLAKY + CHANGE) == fp_of(proof_changes=CHANGE)
    assert "| a | EQUIV | BAIL | yes |" in body and "| slow |" not in body
    assert ("1 proof row moved between non-proof verdicts (BAIL/TIMEOUT/UNKNOWN/NOPROGS) "
            "and is not listed here; see the open `nightly-unstable` issue.") in body
    fake = env([str(summary(env.repo, name="plain", proof_changes=CHANGE))])
    [(_, body)] = fake.writes()
    assert "non-proof" not in body


@pytest.mark.parametrize("before,after", [("BAIL", "EQUIV"), (None, "BAIL"),
                                          ("BAIL", "INEQUIV"), ("BAIL", None),
                                          ("TIMEOUT", "ERROR"), ("WAIVED-EQUIV", "BAIL")])
def test_move_touching_a_proof_side_is_a_finding(before, after):
    rows = [dict(name="a", before=before, after=after, regression=False)]
    assert nr.finding_of(dict(proof_changes=rows)) == [
        ["proof", "a", before, after, False, None, None]]


INEQUIV_DETAIL = [dict(name="dynptr_success", before="INEQUIV", after="INEQUIV",
                       regression=False, before_detail="INEQUIV  ?x:one",
                       after_detail="INEQUIV  ?x:one; INEQUIV  ?x:two")]


def test_a_changed_detail_inside_an_inequiv_is_a_finding(env, capsys):
    assert nr.finding_of(dict(proof_changes=INEQUIV_DETAIL)) == [
        ["proof", "dynptr_success", "INEQUIV", "INEQUIV", False,
         "INEQUIV  ?x:one", "INEQUIV  ?x:one; INEQUIV  ?x:two"]]
    other = [dict(INEQUIV_DETAIL[0], after_detail="INEQUIV  ?x:three")]
    assert fp_of(proof_changes=INEQUIV_DETAIL) != fp_of(proof_changes=other)
    fake = env([str(summary(env.repo, proof_changes=INEQUIV_DETAIL))])
    [(args, body)] = fake.writes()
    assert args[:2] == ["issue", "create"]
    assert ("| dynptr_success | INEQUIV | INEQUIV | no | INEQUIV  ?x:one "
            "| INEQUIV  ?x:one; INEQUIV  ?x:two |") in body


def test_a_pass_with_fewer_subtests_is_a_finding(env):
    rows = [dict(name="t", before="PASS", after="PASS",
                 before_summary="Summary: 2/7 PASSED, 0 SKIPPED, 0/0 FAILED",
                 after_summary="Summary: 2/5 PASSED, 0 SKIPPED, 0/0 FAILED")]
    assert nr.finding_of(dict(runtime_changes=rows)) == [
        ["runtime", "t", "PASS", "PASS", "Summary: 2/7 PASSED, 0 SKIPPED, 0/0 FAILED",
         "Summary: 2/5 PASSED, 0 SKIPPED, 0/0 FAILED"]]
    fake = env([str(summary(env.repo, runtime_changes=rows))])
    [(args, body)] = fake.writes()
    assert "| t | PASS | PASS | Summary: 2/7 PASSED" in body


def test_a_failed_seed_step_is_a_finding(env, capsys):
    run_dir = summary(env.repo)
    (run_dir / nr.STEPS).write_text("recheck\t0\nagent_seed\t4\n")
    fake = env([str(run_dir)])
    [(args, body)] = fake.writes()
    assert args[:2] == ["issue", "create"]
    assert "| agent_seed | 4 |" in body and "| recheck |" not in body
    assert "created issue #7" in capsys.readouterr().out


def test_a_failed_recheck_step_is_a_finding_through_summary_mode(env):
    run_dir = summary(env.repo)
    (run_dir / nr.STEPS).write_text("recheck\t2\nagent_seed\t0\n")
    [(args, body)] = env(["--summary", str(run_dir / "summary.json")]).writes()
    assert "| recheck | 2 |" in body


def test_steps_that_exited_zero_are_quiet(env, capsys):
    run_dir = summary(env.repo)
    (run_dir / nr.STEPS).write_text("recheck\t0\nagent_seed\t0\n")
    assert env([str(run_dir)]).writes() == []
    assert "quiet, nothing filed" in capsys.readouterr().out


def test_read_steps(tmp_path, capsys):
    path = tmp_path / nr.STEPS
    assert nr.read_steps(path) == []
    path.write_text("recheck\t0\n\nagent_seed\tx\n")
    assert nr.read_steps(path) == [("recheck", 0), ("agent_seed", -1)]
    assert "bad line" in capsys.readouterr().err


def test_three_skips_file_an_issue(env, capsys):
    for n in [1, 2]:
        assert env(["--skipped", f"reason {n}"]).writes() == []
        assert f"skip {n} recorded" in capsys.readouterr().out
    fake = env(["--skipped", "reason 3"])
    [(args, body)] = fake.writes()
    assert args[1] == "create" and "no nightly run for 3 scheduled nights" in " ".join(args)
    assert "reason 1" in body and "reason 3" in body and "nightly-fingerprint" in body
    assert len(env.skips.read_text().splitlines()) == 3
    assert all("\t" in line for line in env.skips.read_text().splitlines())
    assert env(["--skipped", "reason 4"]).writes() == []


def test_real_run_resets_skips(env):
    env(["--skipped", "one"])
    env(["--skipped", "two"])
    env([str(summary(env.repo))])
    assert env.skips.exists() and env.skips.read_text() == ""
    assert env(["--skipped", "three"]).writes() == []


def test_summary_mode_leaves_skips_alone(env):
    env(["--skipped", "one"])
    run_dir = summary(env.repo, proof_changes=CHANGE)
    env(["--summary", str(run_dir / "summary.json")])
    assert len(env.skips.read_text().splitlines()) == 1


def test_dry_run_writes_nothing(env, capsys):
    run_dir = summary(env.repo, proof_changes=CHANGE)
    assert env([str(run_dir), "--dry-run"]).writes() == []
    assert "would run: gh issue create" in capsys.readouterr().out
    assert env([str(run_dir), "--dry-run"], issues=[issue("other")]).writes() == []
    assert env([str(summary(env.repo, name="quiet")), "--dry-run"],
               issues=[issue("other")]).writes() == []
    for n in range(3):
        assert env(["--skipped", "r", "--dry-run"]).writes() == []
    assert not env.skips.exists()
    assert not env.state.exists()


def test_missing_summary_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(nr, "gh", Gh())
    assert nr.main([str(tmp_path / "nope"), "--repo-dir", str(tmp_path)]) == 2


# The `nightly-unstable` issue: non-proof moves and their solo recheck.
SOLO = [dict(verdict="BAIL", seconds=171.2), dict(verdict="BAIL", seconds=169.0),
        dict(verdict="BAIL", seconds=174.4)]
SLOW_ROW = "| slow | BAIL | TIMEOUT | BAIL 171s, BAIL 169s, BAIL 174s | load-dependent |"


def recheck(run_dir, conclusion="load-dependent", runs=SOLO, name="slow"):
    obj = dict(name=name, before="BAIL", after="TIMEOUT", runs=runs, conclusion=conclusion)
    (run_dir / "recheck.json").write_text(json.dumps(dict(objects=[obj], not_rechecked=[])))
    return run_dir


def unstable_fp(conclusion="load-dependent"):
    return nr.fingerprint([["slow", "BAIL", "TIMEOUT", conclusion]])


def unstable_issue(fp, number=20, extra="old unstable table"):
    return dict(number=number, label=nr.UNSTABLE_LABEL,
                body=f"{extra}\n<!-- nightly-unstable-fingerprint: {fp} -->\n")


def test_unstable_set_creates_its_own_issue(env, capsys):
    fake = env([str(recheck(summary(env.repo, proof_changes=FLAKY)))])
    [(args, body)] = fake.writes()
    assert args == ["issue", "create", "--label", "nightly-unstable", "--label", "auto-ok",
                    "--title", "Nightly: unstable proof verdicts", "--body-file", args[-1]]
    assert SLOW_ROW in body
    assert "| object | baseline | nightly | solo runs | conclusion |" in body
    assert "- commit: `abc123`" in body and "- kernel pin: `pin`" in body
    assert "- run directory: `nightly/run`" in body
    for word in ["load-dependent:", "changed:", "unstable-alone:", "other:"]:
        assert f"- {word}" in body
    done = body.split("## Done when\n\n", 1)[1]
    assert done.startswith(nr.DONE_WHEN) and "judge change" in done
    assert body.rstrip().endswith(f"<!-- nightly-unstable-fingerprint: {unstable_fp()} -->")
    assert "nightly-fingerprint" not in body
    assert "quiet, nothing filed; unstable: created issue #7" in capsys.readouterr().out


def test_same_unstable_set_writes_nothing(env, capsys):
    slower = [dict(verdict="BAIL", seconds=179.0)] * 3
    run_dir = recheck(summary(env.repo, proof_changes=FLAKY), runs=slower)
    fake = env([str(run_dir)], issues=[unstable_issue(unstable_fp())])
    assert fake.writes() == []
    assert "unstable: unchanged (#20)" in capsys.readouterr().out


def test_changed_conclusion_edits_and_comments(env, capsys):
    runs = [dict(verdict="BAIL", seconds=170.0), dict(verdict="TIMEOUT", seconds=180.1)]
    run_dir = recheck(summary(env.repo, proof_changes=FLAKY), "unstable-alone", runs)
    fake = env([str(run_dir)], issues=[issue("none"), unstable_issue(unstable_fp())])
    (edit, body), (comment, note) = fake.writes()
    assert edit[:3] == ["issue", "edit", "20"] and comment[:3] == ["issue", "comment", "20"]
    assert f"nightly-unstable-fingerprint: {unstable_fp('unstable-alone')}" in body
    assert "| slow | BAIL | TIMEOUT | BAIL 170s, TIMEOUT 180s | unstable-alone |" in note
    assert "fingerprint" not in note
    assert "unstable: updated #20" in capsys.readouterr().out


def test_empty_unstable_set_comments_once_and_resets_marker(env, capsys):
    fake = env([str(summary(env.repo))], issues=[unstable_issue(unstable_fp())])
    (comment, note), (edit, body) = fake.writes()
    assert comment[:3] == ["issue", "comment", "20"] and edit[:3] == ["issue", "edit", "20"]
    assert "No unstable proof verdicts at abc123 (run nightly/run)" in note
    assert "<!-- nightly-unstable-fingerprint: none -->" in body and unstable_fp() not in body
    assert "old unstable table" in body
    assert "quiet, nothing filed; unstable: none, marked #20" in capsys.readouterr().out
    fake = env([str(summary(env.repo, name="again"))], issues=[unstable_issue("none")])
    assert fake.writes() == []
    assert "unstable: none\n" in capsys.readouterr().out


def test_missing_recheck_is_not_rechecked(env):
    fake = env([str(summary(env.repo, proof_changes=FLAKY))])
    [(_, body)] = fake.writes()
    assert "| slow | BAIL | TIMEOUT | - | not rechecked |" in body
    assert nr.fingerprint([["slow", "BAIL", "TIMEOUT", "not rechecked"]]) in body


def test_recheck_of_another_move_is_not_used():
    rows = nr.unstable_of(dict(proof_changes=FLAKY),
                          dict(objects=[dict(name="slow", before="TIMEOUT", after="BAIL",
                                             runs=SOLO, conclusion="changed")]))
    assert rows == [["slow", "BAIL", "TIMEOUT", "not rechecked", []]]


def test_main_and_unstable_issues_are_independent(env, capsys):
    run_dir = recheck(summary(env.repo, proof_changes=FLAKY + CHANGE))
    fake = env([str(run_dir)], issues=[issue(fp_of(proof_changes=CHANGE), number=5),
                                       unstable_issue("0123456789abcdef")])
    assert fake.writes_to(5) == []
    assert [a[:3] for a, _ in fake.writes_to(20)] == [["issue", "edit", "20"],
                                                      ["issue", "comment", "20"]]
    assert "unchanged (#5); unstable: updated #20" in capsys.readouterr().out
    fake = env([str(run_dir)], issues=[issue("none", number=5)])
    (edit, body), (comment, _), (create, other) = fake.writes()
    assert [edit[:3], comment[:3]] == [["issue", "edit", "5"], ["issue", "comment", "5"]]
    assert f"nightly-fingerprint: {fp_of(proof_changes=CHANGE)}" in body
    assert "| slow |" not in body and nr.UNSTABLE_LABEL in create
    assert SLOW_ROW in other and "| a | EQUIV" not in other


def test_summary_mode_reads_recheck_next_to_it_or_named(env, tmp_path):
    run_dir = recheck(summary(env.repo, proof_changes=FLAKY))
    fake = env(["--summary", str(run_dir / "summary.json")])
    assert SLOW_ROW in fake.writes()[0][1]
    other = tmp_path / "elsewhere"
    other.mkdir()
    recheck(other, "changed")
    fake = env(["--summary", str(run_dir / "summary.json"),
                "--recheck", str(other / "recheck.json")])
    assert "| changed |" in fake.writes()[0][1]
    fake = env(["--summary", str(run_dir / "summary.json"),
                "--recheck", str(tmp_path / "absent.json")])
    assert "| not rechecked |" in fake.writes()[0][1]


def test_unreadable_recheck_counts_as_missing(env, capsys):
    run_dir = summary(env.repo, proof_changes=FLAKY)
    (run_dir / "recheck.json").write_text("{not json")
    fake = env([str(run_dir)])
    assert "| not rechecked |" in fake.writes()[0][1]
    assert "cannot read" in capsys.readouterr().err


def test_unstable_dry_run_writes_nothing(env, capsys):
    run_dir = recheck(summary(env.repo, proof_changes=FLAKY))
    assert env([str(run_dir), "--dry-run"]).writes() == []
    out = capsys.readouterr().out
    assert ("would run: gh issue create --label nightly-unstable --label auto-ok "
            "--title 'Nightly: unstable proof verdicts' --body-file '<body>'") in out
    assert "    " + SLOW_ROW in out and "unstable: would create an issue" in out
    assert env([str(summary(env.repo, name="quiet")), "--dry-run"],
               issues=[unstable_issue(unstable_fp())]).writes() == []
    assert "unstable: none, would mark #20" in capsys.readouterr().out


# nightly/issues.json: the numbers of the issues the reporter created.
def fetch(number):
    return ["api", f"repos/{{owner}}/{{repo}}/issues/{number}"]


def test_created_issue_is_found_while_the_list_lags(env, capsys):
    run_dir = str(summary(env.repo, proof_changes=CHANGE))
    fake = env([run_dir])
    assert "created issue #7" in capsys.readouterr().out
    assert json.loads(env.state.read_text()) == {"nightly": 7}
    env([run_dir], fake=fake)
    [(create, _)] = fake.writes()
    assert create[:2] == ["issue", "create"]
    assert fetch(7) in [a for a, _ in fake.calls]
    assert "unchanged (#7)" in capsys.readouterr().out


def test_both_labels_are_remembered_independently(env, capsys):
    run_dir = str(recheck(summary(env.repo, proof_changes=FLAKY + CHANGE)))
    fake = env([run_dir])
    assert "created issue #7; unstable: created issue #8" in capsys.readouterr().out
    assert json.loads(env.state.read_text()) == {"nightly": 7, "nightly-unstable": 8}
    env([run_dir], fake=fake)
    assert len(fake.writes()) == 2
    assert "unchanged (#7); unstable: unchanged (#8)" in capsys.readouterr().out
    lookups = [a for a, _ in fake.calls if a[0] == "api"][-2:]
    assert lookups == [fetch(7), fetch(8)]


@pytest.mark.parametrize("gone", [dict(state="closed"), dict(label="other")])
def test_closed_or_relabelled_issue_is_forgotten(env, capsys, gone):
    run_dir = str(summary(env.repo, proof_changes=CHANGE))
    env.state.parent.mkdir(parents=True, exist_ok=True)
    env.state.write_text(json.dumps({"nightly": 3}))
    old = dict(issue(fp_of(proof_changes=CHANGE), number=3), **gone)
    fake = env([run_dir], issues=[old, issue(fp_of(proof_changes=CHANGE), number=9)])
    assert fake.writes() == [] and "unchanged (#9)" in capsys.readouterr().out
    assert json.loads(env.state.read_text()) == {"nightly": 9}
    env.state.write_text(json.dumps({"nightly": 3}))
    fake = env([run_dir], issues=[old])
    [(create, _)] = fake.writes()
    assert create[:2] == ["issue", "create"]
    assert [a for a, _ in fake.calls if a[0] == "api"][0] == fetch(3)
    assert json.loads(env.state.read_text()) == {"nightly": 7}


def test_failed_fetch_falls_back_to_the_list(env, capsys):
    env.state.parent.mkdir(parents=True, exist_ok=True)
    env.state.write_text(json.dumps({"nightly": 404}))
    fake = env([str(summary(env.repo, proof_changes=CHANGE))],
               issues=[issue(fp_of(proof_changes=CHANGE), number=5)])
    assert fake.writes() == [] and "unchanged (#5)" in capsys.readouterr().out
    assert json.loads(env.state.read_text()) == {"nightly": 5}


def test_dry_run_neither_writes_nor_forgets_state(env, capsys):
    env.state.parent.mkdir(parents=True, exist_ok=True)
    env.state.write_text(json.dumps({"nightly": 3}))
    run_dir = str(summary(env.repo, proof_changes=CHANGE))
    closed = dict(issue("x", number=3), state="closed")
    assert env([run_dir, "--dry-run"], issues=[closed]).writes() == []
    assert "would create an issue" in capsys.readouterr().out
    assert json.loads(env.state.read_text()) == {"nightly": 3}


def test_summary_mode_uses_the_state_file(env, capsys):
    run_dir = summary(env.repo, proof_changes=FLAKY)
    fake = env(["--summary", str(run_dir / "summary.json")])
    assert json.loads(env.state.read_text()) == {"nightly-unstable": 7}
    env(["--summary", str(run_dir / "summary.json")], fake=fake)
    assert len(fake.writes()) == 1
    assert "unstable: unchanged (#7)" in capsys.readouterr().out
