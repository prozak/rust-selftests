"""agent_seed.py keeps one checklist issue per task class in step with the tools."""
import json
import os
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import agent_seed as sd  # noqa: E402
import nightly_report as nr  # noqa: E402

A, B, D, F, G = (sd.CLASSES[letter] for letter in "ABDFG")


class Gh:
    """Stands in for gh: `api --paginate` lists in pages of PAGE items, `api
    repos/{owner}/{repo}/issues/N` answers from ISSUES (absent: HTTP 404; an
    exception value is raised), and `issue create/edit ... --body-file F`
    (whose body is read at once); with REGISTER a created issue (#200) can
    then be fetched by number, while the listing still does not show it."""

    def __init__(self, parents=(), findings=(), pulls=(), files=None, comments=None,
                 page=2, fail=False, issues=None, register=False):
        self.parents, self.findings, self.pulls = list(parents), list(findings), list(pulls)
        self.files, self.comments = files or {}, comments or {}
        self.page, self.fail = page, fail
        self.issues, self.register = dict(issues or {}), register
        self.calls, self.writes = [], []

    def __call__(self, args, input=None):
        self.calls.append(list(args))
        if self.fail:
            raise RuntimeError(f"gh {' '.join(args)}: exit 1: HTTP 502")
        if args[0] == "issue":
            body = Path(args[args.index("--body-file") + 1]).read_text()
            self.writes.append((args[:args.index("--body-file")], body))
            if args[1] != "create":
                return ""
            if self.register:
                self.issues[200] = dict(number=200, state="open", body=body)
            return "https://github.com/o/r/issues/200\n"
        one = re.fullmatch(r"repos/\{owner\}/\{repo\}/issues/(\d+)", args[1])
        if len(args) == 2 and args[0] == "api" and one:
            issue = self.issues.get(int(one[1]))
            if issue is None:
                raise RuntimeError(f"gh {' '.join(args)}: exit 1: gh: Not Found (HTTP 404)")
            if isinstance(issue, Exception):
                raise issue
            return json.dumps(issue) + "\n"
        assert args[:2] == ["api", "--paginate"]
        path = args[2]
        files = re.fullmatch(r"repos/\{owner\}/\{repo\}/pulls/(\d+)/files\?per_page=100", path)
        comments = re.fullmatch(
            r"repos/\{owner\}/\{repo\}/issues/(\d+)/comments\?per_page=100", path)
        if files:
            items = [dict(filename=f) for f in self.files[int(files[1])]]
        elif comments:
            items = [dict(body=b) for b in self.comments.get(int(comments[1]), [])]
        elif path == sd.PARENTS:
            items = self.parents
        elif path == sd.REVIEW_FINDINGS:
            items = self.findings
        elif path == sd.CLOSED_PULLS:
            items = self.pulls
        else:
            raise AssertionError(f"unexpected gh call {args}")
        chunks = [items[i:i + self.page] for i in range(0, len(items), self.page)] or [[]]
        return "".join(json.dumps(c) for c in chunks) + "\n"


def parent(number, cls, body_rest="", **extra):
    return dict(number=number, title=cls.title, labels=[dict(name="task-class")],
                body=cls.marker() + "\n" + body_rest, **extra)


def body_of(cls, instances, old="", merged=None, marks=None, limit=60):
    return sd.reconcile(cls, old, instances, merged or {}, marks or {}, limit).body


def section(body, title):
    """The checklist lines under `## TITLE`."""
    part = body.split(f"## {title}\n", 1)[1].split("\n## ", 1)[0]
    return [line for line in part.splitlines() if line.startswith("- [")]


# --- markers and body -------------------------------------------------------

def test_marker_lines_are_exact():
    assert A.marker() == "<!-- agent-seed class=A review=low -->"
    assert B.marker() == "<!-- agent-seed class=B -->"
    assert D.marker() == "<!-- agent-seed class=D review=low -->"
    assert F.marker() == "<!-- agent-seed class=F -->"
    assert G.marker() == "<!-- agent-seed class=G -->"
    for cls in (A, B, D, F, G):
        assert sd.MARKER_RE.match(cls.marker()).group(1) == cls.letter


def test_body_layout():
    body = body_of(A, [("x", "1 allow attribute"), ("y", "2 copied definitions")])
    lines = body.splitlines()
    assert lines[0] == A.marker()
    assert lines[1:4] == [f"- {rule}" for rule in A.rules] and len(A.rules) == 3
    assert "Full rules: docs/agent-task-classes.md, class A." in lines
    assert section(body, "Instances") == ["- [ ] `x`: 1 allow attribute",
                                          "- [ ] `y`: 2 copied definitions"]
    assert "## Done" not in body and body.endswith("\n")


def test_no_instances_says_so():
    body = body_of(D, [])
    assert "None open." in body and section(body, "Instances") == []


# --- reconcile --------------------------------------------------------------

def test_ticked_line_stays_and_is_never_listed_again():
    old = body_of(A, [("x", "old why"), ("y", "why y")])
    old = old.replace("- [ ] `x`: old why", "- [x] `x`: old why (by hand)")
    result = sd.reconcile(A, old, [("x", "new why"), ("y", "why y")], {}, {})
    assert section(result.body, "Instances") == ["- [ ] `y`: why y"]
    assert section(result.body, "Done") == ["- [x] `x`: old why (by hand)"]
    assert (result.open, result.ticked, result.new, result.newly) == (1, 1, 0, 0)


def test_name_no_longer_computed_is_resolved():
    old = body_of(A, [("x", "why x"), ("y", "why y")])
    result = sd.reconcile(A, old, [("y", "why y")], {}, {})
    assert section(result.body, "Instances") == ["- [ ] `y`: why y"]
    assert section(result.body, "Done") == ["- [x] `x`: why x (resolved)"]
    assert result.newly == 1


def test_merged_parked_and_finding_tick():
    old = body_of(F, [("a", "BAIL: 1/2"), ("b", "BAIL: 0/1"), ("c", "TIMEOUT"),
                      ("d", "UNKNOWN")])
    computed = [("a", "BAIL: 1/2"), ("b", "BAIL: 0/1"), ("c", "TIMEOUT"), ("d", "UNKNOWN")]
    result = sd.reconcile(F, old, computed, {"a": 17}, {"b": "parked", "c": "finding posted"})
    assert section(result.body, "Instances") == ["- [ ] `d`: UNKNOWN"]
    assert section(result.body, "Done") == ["- [x] `a`: BAIL: 1/2 (merged #17)",
                                            "- [x] `b`: BAIL: 0/1 (parked)",
                                            "- [x] `c`: TIMEOUT (finding posted)"]
    assert result.newly == 3


def test_new_names_are_added_unticked_in_computed_order():
    old = body_of(A, [("m", "why m")])
    result = sd.reconcile(A, old, [("z", "why z"), ("m", "now"), ("b", "why b")], {}, {})
    assert section(result.body, "Instances") == ["- [ ] `z`: why z", "- [ ] `m`: now",
                                                 "- [ ] `b`: why b"]
    assert (result.open, result.new, result.newly) == (3, 2, 0)


def test_new_name_with_a_mark_is_ticked_at_once():
    result = sd.reconcile(F, "", [("x", "BAIL"), ("y", "BAIL")], {}, {"x": "parked"})
    assert section(result.body, "Instances") == ["- [ ] `y`: BAIL"]
    assert section(result.body, "Done") == ["- [x] `x`: BAIL (parked)"]


def test_limit_caps_the_unticked_list():
    computed = [(f"n{i:02}", "w") for i in range(10)]
    result = sd.reconcile(D, "", computed, {}, {}, limit=3)
    assert [line.split("`")[1] for line in section(result.body, "Instances")] == \
        ["n00", "n01", "n02"]
    assert "… and 7 more" in result.body
    assert (result.open, result.new) == (10, 3)
    # The unlisted ones are not new next time either: they were never shown.
    again = sd.reconcile(D, result.body, computed, {}, {}, limit=3)
    assert again.body == result.body and again.new == 0


def test_old_ticked_lines_move_to_the_earlier_line():
    old = body_of(A, [(f"t{i}", "w") for i in range(5)])
    first = sd.reconcile(A, old, [], {}, {}, keep_ticked=3)
    done = section(first.body, "Done")
    assert len(done) == 3
    earlier = [line for line in first.body.splitlines() if line.startswith("Earlier: ")]
    assert earlier == ["Earlier: `t3`, `t4`"]
    assert first.ticked == 5
    # Neither a kept line nor an Earlier name is listed again.
    again = sd.reconcile(A, first.body, [("t0", "w"), ("t4", "w"), ("new", "w")], {}, {},
                         keep_ticked=3)
    assert section(again.body, "Instances") == ["- [ ] `new`: w"]
    assert again.ticked == 5 and again.newly == 0
    assert "Earlier: `t3`, `t4`" in again.body


def test_newest_ticked_lines_are_kept():
    old = sd.reconcile(A, body_of(A, [("a", "w"), ("b", "w")]), [], {}, {}).body
    result = sd.reconcile(A, old + "- [ ] `c`: w\n", [], {}, {}, keep_ticked=1)
    assert section(result.body, "Done") == ["- [x] `c`: w (resolved)"]
    assert "Earlier: `a`, `b`" in result.body


def test_size_cap_shrinks_the_list():
    computed = [(f"name{i:03}", "x" * 200) for i in range(60)]
    result = sd.reconcile(A, "", computed, {}, {}, max_body=3000)
    assert len(result.body) < 3000 and 0 < len(section(result.body, "Instances")) < 60
    assert result.warnings and "instances listed" in result.warnings[0]
    assert sd.reconcile(A, "", computed, {}, {}).warnings == []


def test_size_cap_folds_the_done_lines_first_then_warns():
    old = body_of(A, [(f"t{i:03}", "y" * 200) for i in range(30)])
    result = sd.reconcile(A, old, [("live", "x")], {}, {}, max_body=1500)
    assert len(result.body) < 1500 and "\nEarlier: `t0" in result.body
    assert section(result.body, "Instances") == ["- [ ] `live`: x"]
    assert result.warnings == [] and result.ticked == 30
    tiny = sd.reconcile(A, old, [("live", "x")], {}, {}, max_body=200)
    assert "even with no instance listed" in tiny.warnings[-1]


def test_long_why_is_clipped_to_one_line():
    result = sd.reconcile(F, "", [("x", "a\nb " + "z" * 1000)], {}, {})
    line = section(result.body, "Instances")[0]
    assert line.startswith("- [ ] `x`: a b zzz") and len(line) < sd.MAX_WHY + 20


def test_reconcile_is_stable():
    computed = [("a", "w"), ("b", "w")]
    first = body_of(D, computed)
    assert body_of(D, computed, old=first) == first


# --- gh: create, edit, leave ------------------------------------------------

@pytest.fixture
def created(tmp_path, monkeypatch):
    """The state file of created parents, under tmp_path (not yet written)."""
    path = tmp_path / "state" / "seed-created.tsv"
    monkeypatch.setattr(sd, "CREATED", path)
    return path


@pytest.fixture
def run(monkeypatch, capsys, created):
    def go(argv=(), instances=None, gh=None, **fake):
        gh = gh or Gh(**fake)
        monkeypatch.setattr(nr, "gh", gh)
        for letter, value in (instances or {}).items():
            if isinstance(value, Exception):
                def boom(exc=value):
                    raise exc
                monkeypatch.setattr(sd.CLASSES[letter], "instances", boom)
            else:
                monkeypatch.setattr(sd.CLASSES[letter], "instances", lambda v=value: list(v))
        code = sd.main(list(argv))
        out = capsys.readouterr()
        return code, out.out, out.err, gh
    return go


SOME = {"B": [("b1", "option-result, small, behaviour")], "D": [("d1", "padding")],
        "F": [("#7", "a finding"), ("f1", "BAIL: x")],
        "G": [("g1", "12 lines, 1 program, 0 failure tests")]}


def test_missing_parents_are_created_with_their_labels(run):
    code, out, err, gh = run(instances=SOME)
    assert code == 0, err
    creates = [(args, body) for args, body in gh.writes if args[1] == "create"]
    assert len(creates) == 4 and len(gh.writes) == 4
    by_title = {args[args.index("--title") + 1]: (args, body) for args, body in creates}
    for cls, labels in [(B, ["auto-ok", "task-class", "checklist"]),
                        (D, ["auto-ok", "task-class", "checklist"]),
                        (F, ["auto-ok", "task-class", "checklist"]),
                        (G, ["auto-ok", "task-class", "checklist"])]:
        args, body = by_title[cls.title]
        assert [args[i + 1] for i, a in enumerate(args) if a == "--label"] == labels
        assert body.splitlines()[0] == cls.marker()
    # Only a class with several open pull requests gets the checklist label.
    assert not A.multi_pr and A.labels() == ["auto-ok", "task-class"]
    # Without a parent there are no comments or pulls to read.
    assert [c[2] for c in gh.calls if c[0] == "api"] == [sd.PARENTS]
    assert "class B: created https://github.com/o/r/issues/200" in out
    assert "class B: 1 open, 0 ticked, 1 new, 0 newly ticked" in out


def test_unchanged_body_writes_nothing(run):
    body = body_of(D, SOME["D"])
    code, out, err, gh = run(["--class", "D"], instances=SOME,
                             parents=[parent(130, D, body.split("\n", 1)[1])])
    assert code == 0, err
    assert gh.writes == [] and "class D: #130 unchanged" in out
    assert all(c[0] == "api" for c in gh.calls)


def test_changed_body_is_edited_body_only(run):
    old = body_of(D, [("d0", "big-hex")])
    code, out, err, gh = run(["--class", "D"], instances=SOME,
                             parents=[parent(130, D, old.split("\n", 1)[1])])
    assert code == 0, err
    (args, body), = gh.writes
    assert args == ["issue", "edit", "130"]
    assert "- [ ] `d1`: padding" in body and "- [x] `d0`: big-hex (resolved)" in body
    assert "class D: edited #130" in out


def test_parent_is_found_by_its_marker_line(run):
    d_body = body_of(D, SOME["D"]).split("\n", 1)[1]
    other = dict(number=5, labels=[], body="see <!-- agent-seed class=D review=low -->")
    code, out, err, gh = run(["--class", "D"], instances=SOME,
                             parents=[other, parent(140, D, d_body), parent(141, D, "x\n")])
    assert code == 0, err
    assert gh.writes == [] and "#140 unchanged" in out


def test_merged_pulls_and_comments_tick(run):
    old = body_of(D, [("a1", "w"), ("a2", "w"), ("a3", "w"), ("a4", "w")])
    pulls = [dict(number=50, merged_at="2026-12-01T00:00:00Z", head=dict(ref="auto/140-tidy")),
             dict(number=51, merged_at=None, head=dict(ref="auto/140-closed")),
             dict(number=52, merged_at="2026-12-02T00:00:00Z", head=dict(ref="auto/14-other")),
             dict(number=53, merged_at="2026-12-03T00:00:00Z", head=dict(ref="auto/140-hand"))]
    files = {50: ["progs/a1.rs", "Makefile"], 53: ["progs/hand/a2.rs"],
             51: ["progs/a3.rs"], 52: ["progs/a3.rs"]}
    comments = {140: ["Parked by an unattended run: `a4` (the md5 moved)", "chatter"]}
    computed = [("a1", "w"), ("a2", "w"), ("a3", "w"), ("a4", "w")]
    code, out, err, gh = run(["--class", "D"], instances={"D": computed},
                             parents=[parent(140, D, old.split("\n", 1)[1])],
                             pulls=pulls, files=files, comments=comments)
    assert code == 0, err
    (args, body), = gh.writes
    assert section(body, "Instances") == ["- [ ] `a3`: w"]
    assert section(body, "Done") == ["- [x] `a1`: w (merged #50)", "- [x] `a2`: w (merged #53)",
                                     "- [x] `a4`: w (parked)"]
    fetched = [c[2] for c in gh.calls if c[0] == "api"]
    assert "repos/{owner}/{repo}/pulls/51/files?per_page=100" not in fetched
    assert "repos/{owner}/{repo}/pulls/52/files?per_page=100" not in fetched
    assert "class D: 1 open, 3 ticked, 0 new, 3 newly ticked" in out


def test_class_f_reads_no_pulls(run):
    old = body_of(F, SOME["F"])
    code, out, err, gh = run(["--class", "F"], instances=SOME,
                             parents=[parent(150, F, old.split("\n", 1)[1])],
                             comments={150: ["Finding: `f1` at equiv/x.py:10"]})
    assert code == 0, err
    assert sd.CLOSED_PULLS not in [c[2] for c in gh.calls if c[0] == "api"]
    (args, body), = gh.writes
    assert "- [x] `f1`: BAIL: x (finding posted)" in body


def test_dry_run_writes_nothing(run):
    old = body_of(D, [("d0", "big-hex")])
    code, out, err, gh = run(["--dry-run", "--verbose"], instances=SOME,
                             parents=[parent(130, D, old.split("\n", 1)[1])])
    assert code == 0, err
    assert gh.writes == [] and all(c[0] == "api" for c in gh.calls)
    assert ('class B: would create an issue "' + B.title
            + '" (labels auto-ok, task-class, checklist)') in out
    assert "class D: would edit #130" in out
    assert "class F: would create an issue" in out and "checklist" in out
    assert "class D: 1 open, 1 ticked, 1 new, 1 newly ticked" in out
    assert "    - [ ] `d1`: padding" in out


def test_disabled_class_asked_explicitly_exits_1(run):
    code, out, err, gh = run(["--class", "C"])
    assert code == 1 and "class C is not approved yet" in err
    assert gh.writes == []
    assert [c.letter for c in sd.CLASSES.values() if c.enabled] == ["B", "D", "F", "G"]
    for letter in "ACE":
        with pytest.raises(NotImplementedError):
            sd.CLASSES[letter].instances()


def test_retired_class_a_is_never_written(run):
    # Its open issue lists something else than the tools would compute now.
    old = body_of(A, [("gone", "1 allow attribute")]).split("\n", 1)[1]
    parents = [parent(126, A, old)]
    code, out, err, gh = run(["--class", "A"], parents=parents)
    assert code == 1 and "agent-seed: class A is retired (decision 2026-12-25, #126)" in err
    assert gh.writes == [] and out == ""
    code, out, err, gh = run(instances=SOME, parents=parents)
    assert code == 0 and "class A" not in out + err
    assert [args[1] for args, _ in gh.writes] == ["create"] * 4
    assert not any("126" in arg for call in gh.calls for arg in call)
    assert A.title not in [args[args.index("--title") + 1] for args, _ in gh.writes]


def test_unknown_class_is_a_usage_error(run, capsys):
    with pytest.raises(SystemExit) as exc:
        sd.main(["--class", "A,Q"])
    assert exc.value.code == 2 and "unknown class Q" in capsys.readouterr().err


def test_one_failing_class_does_not_stop_the_others(run):
    code, out, err, gh = run(instances=dict(SOME, B=RuntimeError("translint: exit 2")))
    assert code == 1
    assert "agent-seed: class B skipped: translint: exit 2" in err
    titles = [args[args.index("--title") + 1] for args, _ in gh.writes]
    assert titles == [D.title, F.title, G.title]


def test_gh_failure_exits_1(run):
    code, out, err, gh = run(instances=SOME, fail=True)
    assert code == 1 and "HTTP 502" in err and gh.writes == []


# --- the created-parents state file -----------------------------------------

ISSUE_200 = "repos/{owner}/{repo}/issues/200"


def single_gets(gh):
    return [c[1] for c in gh.calls if c[0] == "api" and c[1] != "--paginate"]


def creates(gh):
    return [args for args, _ in gh.writes if args[1] == "create"]


def test_created_parent_is_found_while_the_listing_lags(run, created):
    gh = Gh(register=True)
    code, out, err, _ = run(["--class", "D"], instances=SOME, gh=gh)
    assert code == 0, err
    assert len(creates(gh)) == 1 and created.read_text() == "D\t200\n"
    assert single_gets(gh) == []
    # The label listing still shows nothing: the state file finds #200.
    gh.calls, gh.writes = [], []
    code, out, err, _ = run(["--class", "D"], instances=SOME, gh=gh)
    assert code == 0, err
    assert creates(gh) == [] and gh.writes == []
    assert "class D: #200 unchanged" in out
    assert single_gets(gh) == [ISSUE_200]
    assert created.read_text() == "D\t200\n"


@pytest.mark.parametrize("issue", [
    dict(number=200, state="closed", body=D.marker() + "\nx\n"),
    None,
    dict(number=200, state="open", body=A.marker() + "\nx\n"),
    dict(number=200, state="open", body="no marker\n"),
    dict(number=200, state="open", body=D.marker() + "\n", pull_request=dict(url="u")),
    RuntimeError(f"gh api {ISSUE_200}: exit 1: gh: This issue was deleted (HTTP 410)"),
], ids=["closed", "404", "other-class", "no-marker", "pull-request", "410-deleted"])
def test_stale_entry_is_dropped_and_the_class_created_again(run, created, issue):
    created.parent.mkdir()
    created.write_text("D\t200\n")
    code, out, err, gh = run(["--class", "D"], instances=SOME,
                             issues={200: issue} if issue else {})
    assert code == 0, err
    assert single_gets(gh) == [ISSUE_200]
    assert len(creates(gh)) == 1 and "class D: created" in out
    # The fake's create answers #200 again, so the file names the new one.
    assert created.read_text() == "D\t200\n"


def test_stale_entry_of_an_unseeded_class_is_dropped(run, created):
    created.parent.mkdir()
    created.write_text("A\t201\nD\t200\nbad line\nG\tx\n")
    body = body_of(D, SOME["D"])
    code, out, err, gh = run(["--class", "D"], instances=SOME,
                             issues={200: dict(number=200, state="open", body=body)})
    assert code == 0, err
    assert sorted(single_gets(gh)) == [ISSUE_200, "repos/{owner}/{repo}/issues/201"]
    assert gh.writes == [] and "class D: #200 unchanged" in out
    assert created.read_text() == "D\t200\n"


def test_listing_caught_up_drops_the_entry_without_a_get(run, created):
    created.parent.mkdir()
    created.write_text("D\t200\n")
    body = body_of(D, SOME["D"])
    code, out, err, gh = run(["--class", "D"], instances=SOME,
                             parents=[parent(200, D, body.split("\n", 1)[1])])
    assert code == 0, err
    assert single_gets(gh) == [] and gh.writes == []
    assert "class D: #200 unchanged" in out
    assert created.exists() and created.read_text() == ""


def test_dry_run_reads_the_state_file_and_leaves_it(run, created):
    created.parent.mkdir()
    created.write_text("D\t200\nG\t201\n")
    old = body_of(D, [("d0", "big-hex")])
    code, out, err, gh = run(["--dry-run", "--class", "G,D"], instances=SOME,
                             issues={200: dict(number=200, state="open", body=old)})
    assert code == 0, err
    assert gh.writes == [] and all(c[0] == "api" for c in gh.calls)
    assert "class D: would edit #200" in out and "class D: would create" not in out
    # G's entry is a 404 and would be dropped, but a dry run writes nothing.
    assert "class G: would create" in out
    assert created.read_text() == "D\t200\nG\t201\n"


@pytest.mark.parametrize("status", ["HTTP 502", "gh: Forbidden (HTTP 403)"])
def test_other_gh_failure_on_the_get_exits_1_before_any_create(run, created, status):
    created.parent.mkdir()
    created.write_text("D\t200\n")
    boom = RuntimeError(f"gh api {ISSUE_200}: exit 1: {status}")
    code, out, err, gh = run(["--class", "D"], instances=SOME, issues={200: boom})
    assert code == 1 and status in err and gh.writes == []
    assert created.read_text() == "D\t200\n"


def test_unreadable_state_file_is_taken_as_empty_and_left(run, created):
    # A directory where the file should be: reading and writing both fail.
    created.mkdir(parents=True)
    code, out, err, gh = run(["--class", "D"], instances=SOME)
    assert code == 0, err
    assert single_gets(gh) == [] and len(creates(gh)) == 1
    assert f"agent-seed: {created} not read, taken as empty:" in err
    assert "agent-seed: class D: #200 not recorded:" in err
    assert "Traceback" not in err and created.is_dir()


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0,
                    reason="file modes do not stop root")
def test_state_file_without_read_permission_is_taken_as_empty(created, capsys):
    created.parent.mkdir()
    created.write_text("D\t200\n")
    created.chmod(0)
    try:
        assert sd.read_created() == {}
    finally:
        created.chmod(0o644)
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and f"{created} not read" in err and "Permission denied" in err
    assert created.read_text() == "D\t200\n"


def test_corrupt_numbers_in_the_state_file_are_skipped(created, capsys):
    created.parent.mkdir()
    created.write_bytes("F\t\u00b2\nA\t2x\nG\t\u0663\nE\t-1\nD\t200\nC\t\xff\n".encode()
                       + b"B\t\xff\n")
    assert sd.read_created() == {"D": 200}
    assert capsys.readouterr().err == ""


def test_create_output_without_a_number_warns_only(run, created, monkeypatch):
    monkeypatch.setattr(nr, "post", lambda args, body, dry_run: "created somewhere\n")
    code, out, err, gh = run(["--class", "D"], instances=SOME)
    assert code == 0, err
    assert "agent-seed: class D: no issue number in 'created somewhere'" in err
    assert not created.exists()


def test_unwritable_state_file_warns_only(run, created, monkeypatch):
    def refuse(mapping):
        raise PermissionError(13, "Permission denied", str(sd.CREATED))
    monkeypatch.setattr(sd, "write_created", refuse)
    code, out, err, gh = run(["--class", "D"], instances=SOME)
    assert code == 0 and len(creates(gh)) == 1
    assert "agent-seed: class D: #200 not recorded:" in err and "Permission denied" in err
    # A dropped entry that cannot be written away is a warning too.
    created.parent.mkdir()
    created.write_text("D\t200\n")
    code, out, err, gh = run(["--class", "D"], instances=SOME)
    assert code == 0 and len(creates(gh)) == 1
    assert f"agent-seed: {created} not rewritten:" in err


# --- class A: the scorer ----------------------------------------------------

STRUCT = "#[repr(C)]\nstruct shared {\n    a: u32,\n    b: u64,\n}\n"
CONSTS = "const ETH_P_IP: u16 = 0x0800;\nconst TC_ACT_OK: i32 = 0;\ntype U = u32;\n"


def write(repo, rel, text):
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.fixture
def corpus(tmp_path, monkeypatch):
    monkeypatch.setattr(sd, "REPO", tmp_path)
    head = "// SPDX-License-Identifier: GPL-2.0\n#![no_std]\n#![no_main]\n"
    write(tmp_path, "progs/copy1.rs", head + STRUCT + CONSTS + "fn f() {}\n")
    write(tmp_path, "progs/copy2.rs", head + STRUCT + "\n" + CONSTS.replace(" = ", "  =  "))
    write(tmp_path, "progs/gen.rs", head + "#![allow(named_asm_labels)]\n\n// Translation, "
          "GENERATED\n// by scripts/naked_gen.py\n" + STRUCT + CONSTS
          + "include!(\"hand/gen.rs\");\n")
    write(tmp_path, "progs/hand/gen.rs", "// the C bodies\n#[allow(dead_code)]\nfn h() {}\n")
    write(tmp_path, "progs/plain_c_x.rs", head + "#![allow(unused)]\n" + "unsafe {}\n" * 3)
    write(tmp_path, "progs/many_unsafe.rs", head + "unsafe fn u() {}\n" * 25)
    write(tmp_path, "progs/few_unsafe.rs", head + "unsafe fn u() {}\n" * 19)
    write(tmp_path, "progs/idiomatic/copy1.rs", head + "#![allow(x)]\n" + STRUCT + CONSTS)
    write(tmp_path, "progs/late_gen.rs", head + "// a comment\n" + "x();\n// GENERATED later\n"
          + "#![allow(y)]\n")
    return tmp_path


def test_class_a_scores_and_ranks(corpus):
    # The struct and the three items of CONSTS occur in copy1, copy2 and the
    # generated gen.rs (generated files count as corpus, never as instances).
    # rank = 3*allow + 2*copies + unsafe/10: copy1 8, copy2 8, plain_c_x 3.3,
    # gen (its hand file) 3, late_gen 3, many_unsafe 2.5; ties by name;
    # few_unsafe (19 unsafe) is no instance, progs/idiomatic is never read.
    assert sd.class_a_instances() == [
        ("copy1", "4 copied definitions"),
        ("copy2", "4 copied definitions"),
        ("plain_c_x", "1 allow attribute, 3 unsafe"),
        ("gen", "1 allow attribute"),
        ("late_gen", "1 allow attribute"),
        ("many_unsafe", "25 unsafe"),
    ]


def test_generated_is_read_from_the_header_only():
    assert sd.is_generated("// x\n#![no_std]\n\n// Translation, GENERATED\nfn f() {}\n")
    assert not sd.is_generated("// x\nfn f() {}\n// GENERATED\n")
    assert not sd.is_generated("// generated by hand\n")


def test_item_splitter_skips_strings_comments_and_nested_items():
    src = ('const A: u32 = 1; // struct fake {\n'
           'pub struct S { x: [u8; 4] }\n'
           'struct T(u32);\n'
           'const fn f() -> u32 { 1 }\n'
           'pub(crate) enum E { A = 1, B }\n'
           'fn g() {\n    const INNER: u32 = 2;\n    asm!("if r0 > 1 goto {l}");\n}\n'
           '/* struct C { } */\n'
           'const S2: S = S { x: [0; 4] };\n'
           "static C: u8 = b'}';\n"
           'type P = *mut u8;\n')
    assert sd.top_level_items(src) == [
        "const A: u32 = 1;", "pub struct S { x: [u8; 4] }", "struct T(u32);",
        "pub(crate) enum E { A = 1, B }", "const S2: S = S { x: [0; 4] };",
        "type P = *mut u8;"]


# --- class B: idiomatic variants --------------------------------------------

SURVEY = """# Survey

| object | structure |
|---|---|
| `elsewhere` | `slice-iter` |

## The candidates

Sorted by object.

| object | structure | where | why it is natural there | difficulty | consumer checks | consumer | gate |
|---|---|---|---|---|---|---|---|
| `both` | `arena:HashMap` | f.rs:1 | x | small | behaviour | t.c | PASS |
| `both` | `maybeuninit` | f.rs:1 | x | large | behaviour | t.c | PASS |
| `done` | `slice-iter` | f.rs:1 | x | small | behaviour | t.c | PASS |
| `heap` | `arena:BTreeMap` | f.rs:1 | x | small | behaviour | t.c | PASS |
| `load` | `slice-iter` | f.rs:1 | x | small | load only (runs) | t.c | PASS |
| `mid` | `enum-data` | f.rs:1 | a \\| b | medium (bounds) | behaviour | t.c | PASS (1 SKIPPED) |
| `no_oracle` | `slice-iter` | f.rs:1 | x | small | behaviour | tool.c | NO-ORACLE (no consumer) |
| `two` | `enum-data` | f.rs:1 | x | medium | load only | t.c | PASS |
| `two` | `option-result` | f.rs:1 | x | small | behaviour (err == 0) | t.c | PASS |
| `untranslated` | `slice-iter` | f.rs:1 | x | small | behaviour | t.c | PASS |
| `zero` | `slice-iter` | f.rs:1 | x | small | behaviour | t.c | PASS |

## Later

| `later` | `slice-iter` | f.rs:1 | x | small | behaviour | t.c | PASS |
"""


def gate_baseline(repo, **verdicts):
    """A gate baseline with one row per NAME=VERDICT."""
    write(repo, "qemu/gate/baseline.tsv",
          "# name\trust_md5\tc_md5\tenv_md5\tverdict\tseconds\tsummary\n"
          + "".join(f"{name}\tr\tc\te\t{verdict}\t4\tSummary: x\n"
                    for name, verdict in verdicts.items()))


GATE = dict.fromkeys(("both", "done", "elsewhere", "heap", "later", "load", "mid", "two",
                      "untranslated", "zero"), "PASS") | {"no_oracle": "NO-ORACLE"}


@pytest.fixture
def survey(tmp_path):
    write(tmp_path, "docs/idiomatic-survey.md", SURVEY)
    gate_baseline(tmp_path, **GATE)
    for name in ("both", "done", "elsewhere", "heap", "later", "load", "mid", "no_oracle",
                 "two", "zero"):
        write(tmp_path, f"progs/{name}.rs", "// first version\n")
    write(tmp_path, "progs/idiomatic/done.rs", "// variant\n")
    return tmp_path


def test_class_b_instances_from_the_survey(survey, monkeypatch):
    # `no_oracle` is translated and has no variant, but its baseline row is not PASS.
    want = [
        ("two", "enum-data + option-result, small, behaviour"),
        ("zero", "slice-iter, small, behaviour"),
        ("load", "slice-iter, small, load only"),
        ("mid", "enum-data, medium, behaviour"),
        ("both", "maybeuninit, large, behaviour"),
    ]
    assert sd.class_b_instances(survey) == want
    monkeypatch.setattr(sd, "REPO", survey)
    assert sd.class_b_instances() == want


def class_b_names(repo):
    return [name for name, _ in sd.class_b_instances(repo)]


def test_class_b_takes_the_verdict_from_the_gate_baseline(survey):
    # The survey says PASS for `two`, `zero` and `load`, NO-ORACLE for `no_oracle`.
    gate = GATE | {"two": "FAIL", "zero": "NO-ORACLE", "no_oracle": "PASS"}
    del gate["load"]
    gate_baseline(survey, **gate)
    assert class_b_names(survey) == ["no_oracle", "mid", "both"]


def test_class_b_leaves_out_a_generated_first_version(survey):
    write(survey, "progs/zero.rs", "// Translation, GENERATED\n// by scripts/naked_gen.py\n"
          "include!(\"hand/zero.rs\");\n")
    assert class_b_names(survey) == ["two", "load", "mid", "both"]


@pytest.mark.parametrize("text", [None, "", "# name\trust_md5\n"],
                         ids=["missing", "empty", "header-only"])
def test_class_b_without_a_gate_baseline_skips_the_class(run, survey, monkeypatch, text):
    path = survey / "qemu/gate/baseline.tsv"
    if text is None:
        path.unlink()
    else:
        path.write_text(text)
    with pytest.raises(RuntimeError, match="gate baseline"):
        sd.class_b_instances(survey)
    monkeypatch.setattr(sd, "REPO", survey)
    old = body_of(B, [("zero", "w")]).split("\n", 1)[1]
    code, out, err, gh = run(["--class", "B"], parents=[parent(170, B, old)])
    assert code == 1 and "agent-seed: class B skipped:" in err and gh.writes == []


VARIANT_MARKS = ["Finding: `idiomatic/x` in rustc", "Parked by an unattended run: `idiomatic/y`",
                 "Finding: `z`"]


def test_class_b_marks_count_under_the_variants_name(run):
    computed = [("w", "s"), ("x", "s"), ("y", "s"), ("z", "s")]
    old = body_of(B, computed).split("\n", 1)[1]
    code, out, err, gh = run(["--class", "B"], instances={"B": computed},
                             parents=[parent(170, B, old)], comments={170: VARIANT_MARKS})
    assert code == 0, err
    (args, body), = gh.writes
    assert section(body, "Instances") == ["- [ ] `w`: s"]
    assert section(body, "Done") == ["- [x] `x`: s (finding posted)", "- [x] `y`: s (parked)",
                                     "- [x] `z`: s (finding posted)"]


def test_other_classes_keep_the_variants_name_in_marks(run):
    # Class D lists `x` and its variant as two instances.
    computed = [("x", "s"), ("idiomatic/x", "s"), ("y", "s")]
    old = body_of(D, computed).split("\n", 1)[1]
    code, out, err, gh = run(["--class", "D"], instances={"D": computed},
                             parents=[parent(130, D, old)], comments={130: VARIANT_MARKS})
    assert code == 0, err
    (args, body), = gh.writes
    assert section(body, "Instances") == ["- [ ] `x`: s", "- [ ] `y`: s"]
    assert section(body, "Done") == ["- [x] `idiomatic/x`: s (finding posted)"]
    assert [c.letter for c in sd.CLASSES.values() if c.mark_prefix] == ["B"]


@pytest.mark.parametrize("text, message", [
    ("# Survey\n", "no \"## The candidates\" section"),
    ("## The candidates\n\nNothing.\n\n## Later\n" + SURVEY.split("Sorted by object.")[1],
     "no candidate table"),
    (SURVEY.replace("| difficulty | consumer checks |", "| consumer checks | difficulty |"),
     "no candidate table"),
    (SURVEY.replace("| `zero` | `slice-iter` |", "| `zero` |"), "7 cells in the row of 'zero'"),
], ids=["no-heading", "no-table", "other-columns", "short-row"])
def test_class_b_unreadable_survey_raises(survey, text, message):
    write(survey, "docs/idiomatic-survey.md", text)
    with pytest.raises(RuntimeError, match=message):
        sd.class_b_instances(survey)


def test_class_b_without_a_survey_skips_the_class(run, monkeypatch, tmp_path):
    monkeypatch.setattr(sd, "REPO", tmp_path)
    old = body_of(B, SOME["B"]).split("\n", 1)[1]
    code, out, err, gh = run(["--class", "B,D"], instances={"D": SOME["D"]},
                             parents=[parent(170, B, old)])
    assert code == 1 and "agent-seed: class B skipped:" in err and "idiomatic-survey.md" in err
    assert [args[args.index("--title") + 1] for args, _ in gh.writes] == [D.title]


def test_class_b_merged_variant_is_ticked(run, survey, monkeypatch):
    # The merged pull request added progs/idiomatic/done.rs; the one that
    # changed only the first version of `zero` ticks nothing.
    monkeypatch.setattr(sd, "REPO", survey)
    assert B.files("done") == ["progs/idiomatic/done.rs"]
    old = body_of(B, [("done", "slice-iter, small, behaviour")]).split("\n", 1)[1]
    pulls = [dict(number=70, merged_at="2026-12-26T00:00:00Z", head=dict(ref="auto/170-done")),
             dict(number=71, merged_at="2026-12-27T00:00:00Z", head=dict(ref="auto/170-zero"))]
    files = {70: ["progs/idiomatic/done.rs", "qemu/gate/baseline.tsv"], 71: ["progs/zero.rs"]}
    code, out, err, gh = run(["--class", "B"], parents=[parent(170, B, old)],
                             pulls=pulls, files=files)
    assert code == 0, err
    (args, body), = gh.writes
    assert args == ["issue", "edit", "170"]
    assert "Full rules: docs/agent-task-classes.md, class B." in body.splitlines()
    assert section(body, "Done") == ["- [x] `done`: slice-iter, small, behaviour (merged #70)"]
    assert "- [ ] `zero`: slice-iter, small, behaviour" in section(body, "Instances")


# --- class D: translint -----------------------------------------------------

TRANSLINT = """== alpha
  NOTE  [decl-tags] something informative
  WARN  [padding] struct A: 3 implicit padding byte(s) at offset 17 (before <tail>) — add `_pad`
  WARN  [big-hex] 0xffffffff in C is unsigned
  WARN  [padding] struct B: 4 implicit padding byte(s) at offset 4 (before y)
== beta
  NOTE  [decl-tags] only a note
== gamma
  WARN  [decl-tags] C object declares tag x
== idiomatic/test_rdonly_maps
  WARN  [padding] struct RdonlyValues: 3 implicit padding byte(s)
  ERROR [test-tags] an error is not a warning

1 error(s), 5 warning(s) across 1034 translation(s)
"""


def test_class_d_from_translint_output(monkeypatch):
    calls = []
    monkeypatch.setattr(sd, "run_translint", lambda repo=None: calls.append(repo) or TRANSLINT)
    assert sd.class_d_instances() == [
        ("gamma", "decl-tags"),
        ("idiomatic/test_rdonly_maps", "padding"),
        ("alpha", "padding x2, big-hex"),
    ]
    assert calls == [None]
    assert sd.object_files("alpha") == ["progs/alpha.rs", "progs/hand/alpha.rs"]
    assert sd.object_files("idiomatic/x") == ["progs/idiomatic/x.rs"]


def test_translint_failure_is_raised(monkeypatch, tmp_path):
    write(tmp_path, "scripts/translint.py", "import sys; print('boom'); sys.exit(2)\n")
    with pytest.raises(RuntimeError, match="translint: exit 2"):
        sd.run_translint(tmp_path)
    write(tmp_path, "scripts/translint.py",
          "import sys; print('== a\\n  ERROR [x] y\\n\\n1 error(s), 0 warning(s) across 1 "
          "translation(s)'); sys.exit(1)\n")
    assert "1 error(s)" in sd.run_translint(tmp_path)


# --- class F: findings ------------------------------------------------------

BASELINE = """# name\tc_md5\trust_md5\ttool_md5\tverdict\tdetail
zeta\tc\tr\tt\tTIMEOUT\tzeta: timed out after 180 s
alpha\tc\tr\tt\tEQUIV\talpha: 3/3 program(s) proved equivalent
beta\tc\tr\tt\tBAIL\tbeta: 1/2 program(s) proved equivalent
eta\tc\tr\tt\tERROR\tsomething else: broke
delta\tc\tr\tt\tUNKNOWN\tdelta: 0/4 program(s) proved equivalent
aaa\tc\tr\tt\tBAIL\taaa: 0/1 program(s) proved equivalent
nop\tc\tr\tt\tNOPROGS\tnop: none
ineq\tc\tr\tt\tINEQUIV\tineq: x
bare\tc\tr\tt\tBAIL
"""


def test_class_f_from_baseline_and_issues(monkeypatch, tmp_path):
    write(tmp_path, "equiv/results/baseline.tsv", BASELINE)
    monkeypatch.setattr(sd, "REPO", tmp_path)
    gh = Gh(findings=[dict(number=114, title="Review findings outside pull request #106"),
                      dict(number=113, title="Review findings outside pull request #109"),
                      dict(number=120, title="a pull", pull_request=dict(url="u"))])
    monkeypatch.setattr(nr, "gh", gh)
    assert sd.class_f_instances() == [
        ("#113", "Review findings outside pull request #109"),
        ("#114", "Review findings outside pull request #106"),
        ("aaa", "BAIL: 0/1 program(s) proved equivalent"),
        ("bare", "BAIL"),
        ("beta", "BAIL: 1/2 program(s) proved equivalent"),
        ("eta", "ERROR: something else: broke"),
        ("delta", "UNKNOWN: 0/4 program(s) proved equivalent"),
        ("zeta", "TIMEOUT: timed out after 180 s"),
    ]
    assert gh.calls == [["api", "--paginate", sd.REVIEW_FINDINGS]]
    assert "labels=review-finding&state=open" in sd.REVIEW_FINDINGS
    assert F.files is None and A.files is sd.object_files and D.files is sd.object_files
    assert G.files is sd.object_files and G.review is None and G.multi_pr


def test_class_f_missing_baseline_skips_the_class(run, monkeypatch, tmp_path):
    monkeypatch.setattr(sd, "REPO", tmp_path)
    code, out, err, gh = run(["--class", "F,D"], instances={"D": SOME["D"]})
    assert code == 1 and "class F skipped" in err and "baseline.tsv" in err
    assert [args[args.index("--title") + 1] for args, _ in gh.writes] == [D.title]


# --- class G: new translations ----------------------------------------------

C_DIR = ".build/bpf-next/tools/testing/selftests/bpf/progs"


def c_source(repo, name, lines, programs=0, failures=0):
    """A C program of exactly LINES lines with PROGRAMS `SEC(` lines and
    FAILURES lines that name __failure."""
    body = ["SEC(\"tc\")"] * programs + ["__failure __msg(\"x\")"] * failures
    body += ["// filler"] * (lines - len(body))
    write(repo, f"{C_DIR}/{name}.c", "".join(line + "\n" for line in body))


@pytest.fixture
def pool(tmp_path):
    c_source(tmp_path, "translated", 5, 1)
    write(tmp_path, "progs/translated.rs", "// done\n")
    c_source(tmp_path, "kasan", 4, 1)
    write(tmp_path, "scripts/non-targets.tsv",
          "# name\treason\nkasan\tRequires a KASAN kernel configuration\n")
    c_source(tmp_path, "blocked", 6, 2)
    c_source(tmp_path, "mixed", 40, 3, 2)
    c_source(tmp_path, "one", 2, 1, 1)
    c_source(tmp_path, "tiny", 1)
    c_source(tmp_path, "zeta", 7, 2)
    c_source(tmp_path, "alpha", 7, 0)
    c_source(tmp_path, "btf__core_reloc_x", 3)
    c_source(tmp_path, "btf__with_prog", 9, 1)
    # A sub-directory of progs/idiomatic does not make the object translated.
    write(tmp_path, "progs/idiomatic/zeta.rs", "// variant\n")
    return tmp_path


def test_class_g_pool_order_and_reasons(pool):
    write(pool, "scripts/translate-blocked.tsv",
          "# name\tissue\treason\n\nblocked\t#140\tneeds a build pass\n")
    assert sd.class_g_instances(pool) == [
        ("tiny", "1 line, 0 programs, 0 failure tests"),
        ("one", "2 lines, 1 program, 1 failure test"),
        ("btf__core_reloc_x", "3 lines, type fixture (batch)"),
        ("alpha", "7 lines, 0 programs, 0 failure tests"),
        ("zeta", "7 lines, 2 programs, 0 failure tests"),
        ("btf__with_prog", "9 lines, 1 program, 0 failure tests"),
        ("mixed", "40 lines, 3 programs, 2 failure tests"),
    ]


@pytest.mark.parametrize("blocked", [None, "", "# name\tissue\treason\n\n"])
def test_class_g_missing_or_empty_blocked_file_blocks_nothing(pool, blocked):
    if blocked is not None:
        write(pool, "scripts/translate-blocked.tsv", blocked)
    names = [name for name, _ in sd.class_g_instances(pool)]
    assert "blocked" in names and "translated" not in names and "kasan" not in names


def test_class_g_default_repo_and_missing_c_sources(pool, monkeypatch, tmp_path):
    monkeypatch.setattr(sd, "REPO", pool)
    assert [name for name, _ in sd.class_g_instances()][:3] == ["tiny", "one", "btf__core_reloc_x"]
    with pytest.raises(RuntimeError, match="no C sources at .*a worktree has no .build"):
        sd.class_g_instances(tmp_path / "worktree")


def test_class_g_without_c_sources_skips_the_class(run, monkeypatch, tmp_path):
    monkeypatch.setattr(sd, "REPO", tmp_path)
    code, out, err, gh = run(["--class", "G,D"], instances={"D": SOME["D"]})
    assert code == 1 and "agent-seed: class G skipped: no C sources at" in err
    assert [args[args.index("--title") + 1] for args, _ in gh.writes] == [D.title]


def test_class_g_merged_translation_is_ticked(run):
    # The merged pull request added progs/g1.rs, so g1 has left the pool too.
    old = body_of(G, [("g1", "12 lines, 1 program, 0 failure tests"), ("g2", "w")])
    pulls = [dict(number=60, merged_at="2026-12-20T00:00:00Z", head=dict(ref="auto/160-g1"))]
    files = {60: ["progs/g1.rs", "qemu/gate/baseline.tsv"]}
    code, out, err, gh = run(["--class", "G"], instances={"G": [("g2", "w")]},
                             parents=[parent(160, G, old.split("\n", 1)[1])],
                             pulls=pulls, files=files)
    assert code == 0, err
    (args, body), = gh.writes
    assert section(body, "Instances") == ["- [ ] `g2`: w"]
    assert section(body, "Done") == ["- [x] `g1`: 12 lines, 1 program, 0 failure tests "
                                     "(merged #60)"]
