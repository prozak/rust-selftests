"""The agent queue offers open auto-ok issues without an open auto/<n>-* pull request."""
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import agent_queue as aq  # noqa: E402
import nightly_report as nr  # noqa: E402


class Gh:
    """Stands in for gh api --paginate: ISSUES and PULLS are returned as
    pages of PAGE items printed one after the other, as gh 2.45 does."""

    def __init__(self, issues=(), pulls=(), files=None, comments=None, objects=None, page=2,
                 fail=False):
        self.issues, self.pulls, self.page, self.fail = list(issues), list(pulls), page, fail
        self.files = files or {}
        self.comments = comments or {}
        self.objects = objects or {}
        self.calls = []

    def __call__(self, args, input=None):
        self.calls.append(list(args))
        if self.fail:
            raise RuntimeError(f"gh {' '.join(args)}: exit 1: HTTP 502")
        if len(args) == 2 and args[0] == "api":
            # A single GET: OBJECTS maps the path to the JSON object.
            return json.dumps(self.objects[args[1]]) + "\n"
        assert args[:2] == ["api", "--paginate"]
        files = re.fullmatch(r"repos/\{owner\}/\{repo\}/pulls/(\d+)/files\?per_page=100",
                             args[2])
        comments = re.fullmatch(r"repos/\{owner\}/\{repo\}/pulls/(\d+)/comments\?per_page=100",
                                args[2])
        if files:
            # A file is its name, or the whole entry (with a `patch`).
            items = [f if isinstance(f, dict) else dict(filename=f, status="modified")
                     for f in self.files[int(files[1])]]
        elif comments:
            items = [dict(id=i, body="Nit (optional)")
                     for i in range(self.comments[int(comments[1])])]
        else:
            items = self.issues if "/issues?" in args[2] else self.pulls
        chunks = [items[i:i + self.page] for i in range(0, len(items), self.page)] or [[]]
        return "".join(json.dumps(c) for c in chunks) + "\n"


def issue(n, **extra):
    return dict(number=n, title=f"issue {n}", **extra)


def pull(n, ref, title=None):
    return dict(number=n, head=dict(ref=ref), title=title or f"pull {n}")


def labelled(n, *labels, **extra):
    return issue(n, labels=[dict(name=name) for name in labels], **extra)


@pytest.fixture
def run(monkeypatch, capsys):
    def go(argv=(), **fake):
        gh = Gh(**fake)
        monkeypatch.setattr(nr, "gh", gh)
        code = aq.main(list(argv))
        out = capsys.readouterr()
        return code, out.out, out.err, gh
    return go


def test_queue_is_ascending_on_one_line(run):
    code, out, err, gh = run(issues=[issue(89), issue(20), issue(101), issue(37)])
    assert code == 0 and out == "20 37 89 101\n" and err == ""
    assert gh.calls == [["api", "--paginate", aq.ISSUES], ["api", "--paginate", aq.PULLS]]
    assert "labels=auto-ok&state=open&per_page=100" in aq.ISSUES
    assert "pulls?state=open&per_page=100" in aq.PULLS


def test_issue_with_open_auto_pull_request_is_passed_over(run):
    pulls = [pull(94, "auto/89-kprobe-multi"), pull(95, "auto/2-other"),
             pull(96, "feature/20-x"), pull(97, "auto/37"), pull(98, "auto/210-x")]
    code, out, err, _ = run(["--verbose"], issues=[issue(20), issue(21), issue(37), issue(89)],
                            pulls=pulls)
    assert code == 0 and out == "20 21 37\n"
    assert err == "#89: open pull request #94 (auto/89-kprobe-multi)\n"


def test_verbose_is_quiet_without_it(run):
    code, out, err, _ = run(issues=[issue(89)], pulls=[pull(94, "auto/89-x")])
    assert code == 0 and out == "\n" and err == ""


def test_pull_request_in_the_issue_list_is_dropped(run):
    code, out, _, _ = run(issues=[issue(20), issue(94, pull_request=dict(url="u")),
                                  issue(21)])
    assert out == "20 21\n"


def test_empty_queue_prints_an_empty_line(run):
    code, out, err, _ = run()
    assert code == 0 and out == "\n" and err == ""


def test_many_pages_are_joined(run):
    code, out, _, _ = run(issues=[issue(n) for n in range(250, 0, -1)], page=100)
    assert out.split() == [str(n) for n in range(1, 251)]


def test_gh_failure_exits_1(run):
    code, out, err, _ = run(fail=True)
    assert code == 1 and out == ""
    assert err.startswith("agent-queue: gh api --paginate") and "HTTP 502" in err


def test_unparsable_output_exits_1(run, monkeypatch, capsys):
    monkeypatch.setattr(nr, "gh", lambda args, input=None: "{not json")
    assert aq.main([]) == 1
    assert capsys.readouterr().err.startswith("agent-queue: ")
    monkeypatch.setattr(nr, "gh", lambda args, input=None: '{"message": "x"}')
    assert aq.main([]) == 1
    assert "expected a JSON array" in capsys.readouterr().err


def test_excluded_issues_are_passed_over(run):
    code, out, err, _ = run(["--verbose", "--exclude", "37 #20,89"],
                            issues=[issue(20), issue(21), issue(37), issue(89)],
                            pulls=[pull(94, "auto/89-x")])
    assert code == 0 and out == "21\n"
    assert err == ("#20: already tried in this window\n#37: already tried in this window\n"
                   "#89: open pull request #94 (auto/89-x)\n")
    code, out, _, _ = run(["--exclude", ""], issues=[issue(20)])
    assert out == "20\n"


def test_exclude_must_be_numbers(run, capsys):
    with pytest.raises(SystemExit) as exc:
        aq.main(["--exclude", "20 abc"])
    assert exc.value.code == 2 and "not a list of issue numbers" in capsys.readouterr().err


def test_open_pr_files_lists_files_of_auto_pull_requests(run):
    pulls = [pull(94, "auto/89-lint"), pull(95, "feature/x"), pull(96, "auto/21-other")]
    files = {94: ["scripts/translint.py", "progs/a.rs"],
             96: ["scripts/translint.py", "equiv/tests/test_x.py"],
             95: ["Makefile"]}
    code, out, err, gh = run(["--open-pr-files"], issues=[issue(1)], pulls=pulls, files=files)
    assert code == 0 and err == ""
    assert out == ("equiv/tests/test_x.py\t#96\nprogs/a.rs\t#94\n"
                   "scripts/translint.py\t#94\nscripts/translint.py\t#96\n")
    assert [c[2] for c in gh.calls] == [
        aq.PULLS, "repos/{owner}/{repo}/pulls/94/files?per_page=100",
        "repos/{owner}/{repo}/pulls/96/files?per_page=100"]


def test_open_pr_files_without_auto_pull_requests_prints_nothing(run):
    code, out, err, gh = run(["--open-pr-files"], pulls=[pull(95, "feature/x")],
                             files={95: ["Makefile"]})
    assert code == 0 and out == "" and err == "" and len(gh.calls) == 1
    code, out, _, _ = run(["--open-pr-files"])
    assert code == 0 and out == ""


def test_open_pr_files_gh_failure_exits_1(run):
    code, out, err, _ = run(["--open-pr-files"], fail=True)
    assert code == 1 and out == "" and "HTTP 502" in err


def test_pr_comments_counts_inline_comments_over_pages(run):
    code, out, err, gh = run(["--pr-comments", "120"], comments={120: 5}, page=2)
    assert code == 0 and out == "5\n" and err == ""
    assert gh.calls == [["api", "--paginate",
                         "repos/{owner}/{repo}/pulls/120/comments?per_page=100"]]
    code, out, _, _ = run(["--pr-comments", "121"], comments={121: 0})
    assert code == 0 and out == "0\n"


def test_pr_comments_gh_failure_exits_1(run):
    code, out, err, _ = run(["--pr-comments", "120"], fail=True)
    assert code == 1 and out == "" and "HTTP 502" in err


# ------------------------------------------------------- checklist issues

def test_checklist_issue_is_offered_beside_its_open_pull_request(run):
    issues = [labelled(12, "auto-ok", "checklist"), labelled(89, "auto-ok"), issue(20)]
    pulls = [pull(94, "auto/12-first-item"), pull(95, "auto/12-second-item"),
             pull(96, "auto/89-x")]
    code, out, err, _ = run(["--verbose"], issues=issues, pulls=pulls)
    assert code == 0 and out == "12 20\n"
    assert err == "#89: open pull request #96 (auto/89-x)\n"
    # --exclude still excludes a checklist issue.
    code, out, err, _ = run(["--verbose", "--exclude", "12"], issues=issues, pulls=pulls)
    assert out == "20\n"
    assert err == "#12: already tried in this window\n#89: open pull request #96 (auto/89-x)\n"


def test_only_offers_one_checklist_issue(run):
    issues = [labelled(12, "auto-ok", "checklist"), labelled(20, "auto-ok"),
              labelled(30, "auto-ok", "checklist")]
    pulls = [pull(94, "auto/12-first-item"), pull(96, "auto/20-x")]
    code, out, err, _ = run(["--verbose", "--only", "12"], issues=issues, pulls=pulls)
    assert code == 0 and out == "12\n" and err == ""
    code, out, err, _ = run(["--verbose", "--only", "20"], issues=issues, pulls=pulls)
    assert code == 0 and out == "\n" and err == "#20: open pull request #96 (auto/20-x)\n"
    code, out, err, _ = run(["--verbose", "--only", "20"], issues=issues)
    assert code == 0 and out == "\n" and err == "#20: not labelled checklist\n"
    # Closed, or no longer auto-ok: not in the REST list.
    code, out, err, _ = run(["--verbose", "--only", "40"], issues=issues)
    assert code == 0 and out == "\n" and err == "#40: not an open auto-ok issue\n"


def test_only_and_exclude_do_not_go_together(run, capsys):
    with pytest.raises(SystemExit) as exc:
        aq.main(["--only", "12", "--exclude", "12"])
    assert exc.value.code == 2 and "not allowed with" in capsys.readouterr().err


# ------------------------------------------------------- baseline row keys

GATE = "qemu/gate/baseline.tsv"
PROOF = "equiv/results/baseline.tsv"


def test_open_pr_files_names_the_changed_baseline_rows(run):
    gate_patch = ("@@ -1,4 +1,4 @@\n"
                  " # name\trust_md5\tc_md5\n"
                  "-# name\told header\n"
                  "+# name\tnew header\n"
                  " access_map_in_map\taf79\t5c3c\n"
                  "-idiomatic/test_rdonly_maps\t11\t22\tPASS\n"
                  "+idiomatic/test_rdonly_maps\t33\t22\tPASS\n"
                  "+new_object\t44\t55\tPASS\n"
                  "\\ No newline at end of file\n")
    proof_patch = ("--- a/equiv/results/baseline.tsv\n+++ b/equiv/results/baseline.tsv\n"
                   "@@ -9 +9 @@\n-kfree_skb\tx\tEQUIV\n+kfree_skb\ty\tEQUIV\n")
    files = {94: [dict(filename=GATE, patch=gate_patch), dict(filename=PROOF, patch=proof_patch),
                  dict(filename="progs/new_object.rs", patch="+fn main() {}\n")],
             # Large diff: GitHub leaves the patch out, the line is the whole file.
             96: [dict(filename=GATE), "scripts/translint.py"]}
    code, out, err, _ = run(["--open-pr-files"],
                            pulls=[pull(94, "auto/12-a"), pull(96, "auto/21-b")], files=files)
    assert code == 0 and err == ""
    assert out == (f"{PROOF}[kfree_skb]\t#94\n"
                   "progs/new_object.rs\t#94\n"
                   f"{GATE}\t#96\n"
                   f"{GATE}[idiomatic/test_rdonly_maps]\t#94\n"
                   f"{GATE}[new_object]\t#94\n"
                   "scripts/translint.py\t#96\n")


def test_changed_rows_skips_headers_context_and_comments():
    assert aq.changed_rows("--- a/x\n+++ b/x\n@@ -1 +1 @@\n ctx\tA\n-#c\n+# c\n-a/b\tX\n+a/b\tY\n"
                           "+\n") == {"a/b"}


def test_baseline_patch_without_rows_stands_for_the_whole_file(run):
    files = {94: [dict(filename=GATE, patch="@@ -1 +1 @@\n-# name\ta\n+# name\tb\n")]}
    code, out, _, _ = run(["--open-pr-files"], pulls=[pull(94, "auto/12-a")], files=files)
    assert code == 0 and out == f"{GATE}\t#94\n"


# ------------------------------------------------------------- --open-prs

def detail(n, mergeable, state):
    return {f"repos/{{owner}}/{{repo}}/pulls/{n}": dict(number=n, mergeable=mergeable,
                                                      mergeable_state=state)}


def test_open_prs_lists_auto_pull_requests_with_their_merge_state(run):
    pulls = [pull(97, "auto/30-c", "Unknown\tone"), pull(94, "auto/12-a", "Conflicting"),
             pull(95, "feature/x"), pull(96, "auto/21-b", "Clean"), pull(98, "auto/31-d", "Dirty")]
    objects = {**detail(94, False, "dirty"), **detail(96, True, "clean"),
               **detail(97, None, "unknown"), **detail(98, None, "dirty")}
    code, out, err, gh = run(["--open-prs"], pulls=pulls, objects=objects)
    assert code == 0 and err == ""
    assert out == ("#94\tauto/12-a\tconflict\tConflicting\n"
                   "#96\tauto/21-b\tok\tClean\n"
                   "#97\tauto/30-c\tunknown\tUnknown one\n"
                   "#98\tauto/31-d\tconflict\tDirty\n")
    assert gh.calls[0] == ["api", "--paginate", aq.PULLS]
    assert sorted(c[1] for c in gh.calls[1:]) == sorted(objects)
    assert all(len(c) == 2 for c in gh.calls[1:])


def test_open_prs_gh_failure_exits_1(run):
    code, out, err, _ = run(["--open-prs"], fail=True)
    assert code == 1 and out == "" and "HTTP 502" in err


# --------------------------------------------------------- --review-level

ISSUE_12 = "repos/{owner}/{repo}/issues/12"


@pytest.mark.parametrize("body, level", [
    ("Class issue.\n<!-- agent-seed class=A review=low -->\n- [ ] one\n", "low"),
    ("<!--agent-seed class=B\n  review=high\n-->", "high"),
    ("<!-- agent-seed class=A review=medium -->", "medium"),
    ("<!-- agent-seed class=A -->\nreview=low", ""),
    ("<!-- other review=low -->", ""),
    ("<!-- agent-seed class=A review=max -->", ""),
    ("no marker", ""),
    (None, ""),
])
def test_review_level_from_the_seed_marker(run, body, level):
    code, out, err, gh = run(["--review-level", "12"],
                             objects={ISSUE_12: dict(number=12, body=body)})
    assert code == 0 and out == f"{level}\n" and err == ""
    assert gh.calls == [["api", ISSUE_12]]


def test_review_level_gh_failure_exits_1(run):
    code, out, err, _ = run(["--review-level", "12"], fail=True)
    assert code == 1 and out == "" and "HTTP 502" in err


PULL_130 = "repos/{owner}/{repo}/pulls/130"


def test_review_level_pull_reads_the_issue_of_the_branch(run):
    body = "Class issue.\n<!-- agent-seed class=A review=low -->\n"
    code, out, err, gh = run(["--review-level-pull", "130"],
                             objects={PULL_130: pull(130, "auto/12-foo"),
                                      ISSUE_12: dict(number=12, body=body)})
    assert code == 0 and out == "low\n" and err == ""
    assert gh.calls == [["api", PULL_130], ["api", ISSUE_12]]


@pytest.mark.parametrize("ref", ["fix/12-foo", "auto/foo", "auto/12", None])
def test_review_level_pull_of_another_branch_is_empty(run, ref):
    code, out, err, gh = run(["--review-level-pull", "130"],
                             objects={PULL_130: dict(number=130, head=dict(ref=ref))})
    assert code == 0 and out == "\n" and err == ""
    assert gh.calls == [["api", PULL_130]]


def test_review_level_pull_gh_failure_exits_1(run):
    code, out, err, _ = run(["--review-level-pull", "130"], fail=True)
    assert code == 1 and out == "" and "HTTP 502" in err


# ----------------------------------------------------------- --fingerprint

def fingerprint_of(run, monkeypatch, main="c0ffee", args=(), **fake):
    monkeypatch.setattr(aq, "main_commit", lambda: main)
    code, out, err, _ = run(["--fingerprint", *args], **fake)
    assert code == 0 and err == "" and re.fullmatch(r"[0-9a-f]{64}\n", out)
    return out


def test_fingerprint_follows_queue_files_and_main(run, monkeypatch):
    def state(updated="2026-12-16T05:00:00Z", files=("progs/a.rs",), main="c0ffee",
              pulls=None):
        return dict(main=main, issues=[issue(12, updated_at=updated),
                                       issue(20, updated_at="2026-12-01T00:00:00Z")],
                    pulls=pulls or [pull(94, "auto/89-x")], files={94: list(files)})
    base = fingerprint_of(run, monkeypatch, **state())
    assert fingerprint_of(run, monkeypatch, **state()) == base
    assert fingerprint_of(run, monkeypatch, **dict(state(), page=1)) == base
    assert fingerprint_of(run, monkeypatch, **state(updated="2026-12-16T06:00:00Z")) != base
    assert fingerprint_of(run, monkeypatch, **state(files=("progs/b.rs",))) != base
    assert fingerprint_of(run, monkeypatch, **state(main="deadbeef")) != base
    # An open pull request for issue 12 takes it out of the queue.
    assert fingerprint_of(run, monkeypatch, **state(pulls=[pull(94, "auto/12-x")])) != base


def fingerprint_state(**fake):
    return dict(main="c0ffee", issues=[labelled(12, "auto-ok", "checklist",
                                                updated_at="2026-12-16T05:00:00Z"),
                                       issue(20, updated_at="2026-12-01T00:00:00Z"),
                                       issue(34, updated_at="2026-12-02T00:00:00Z")],
                pulls=[pull(94, "auto/89-x")], files={94: ["progs/a.rs"]}, **fake)


def test_fingerprint_without_exclude_is_the_whole_queues(run, monkeypatch):
    # The value windows before --exclude stored: the hash of exactly this state.
    state = fingerprint_state()
    expected = aq.hashlib.sha256(json.dumps(
        {"queue": [[12, "2026-12-16T05:00:00Z"], [20, "2026-12-01T00:00:00Z"],
                   [34, "2026-12-02T00:00:00Z"]],
         "files": ["progs/a.rs\t#94"], "main": "c0ffee"}, sort_keys=True).encode()).hexdigest()
    assert fingerprint_of(run, monkeypatch, **state) == expected + "\n"
    assert fingerprint_of(run, monkeypatch, args=["--exclude", ""], **state) == expected + "\n"


def test_fingerprint_of_the_candidates_left_after_exclude(run, monkeypatch):
    base = fingerprint_of(run, monkeypatch, **fingerprint_state())
    left = fingerprint_of(run, monkeypatch, args=["--exclude", "12"], **fingerprint_state())
    assert left != base
    # Only what is offered counts: the excluded issue's updated_at does not.
    later = fingerprint_state()
    later["issues"][0]["updated_at"] = "2026-12-25T05:00:00Z"
    assert fingerprint_of(run, monkeypatch, args=["--exclude", "12"], **later) == left
    assert fingerprint_of(run, monkeypatch, **later) != base
    assert fingerprint_of(run, monkeypatch, args=["--exclude", "12 34"],
                          **fingerprint_state()) != left


def test_fingerprint_of_one_class_issue(run, monkeypatch):
    only = fingerprint_of(run, monkeypatch, args=["--only", "12"], **fingerprint_state())
    # Not the queue holding issue 12 alone: --only is part of the hash.
    alone = fingerprint_state()
    alone["issues"] = alone["issues"][:1]
    assert only != fingerprint_of(run, monkeypatch, **alone)
    later = fingerprint_state()
    later["issues"][0]["updated_at"] = "2026-12-25T05:00:00Z"
    assert fingerprint_of(run, monkeypatch, args=["--only", "12"], **later) != only
    # Another issue's change does not move it.
    other = fingerprint_state()
    other["issues"][1]["updated_at"] = "2026-12-25T05:00:00Z"
    assert fingerprint_of(run, monkeypatch, args=["--only", "12"], **other) == only


def test_fingerprint_failure_exits_1(run, monkeypatch):
    def broken():
        raise RuntimeError("git rev-parse origin/main: exit 128: unknown revision")
    monkeypatch.setattr(aq, "main_commit", broken)
    code, out, err, _ = run(["--fingerprint"])
    assert code == 1 and out == "" and "unknown revision" in err


def test_main_commit_reads_origin_main_of_the_checkout(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen.update(cmd=cmd, cwd=kw.get("cwd"))
        return aq.subprocess.CompletedProcess(cmd, 0, stdout="abc123\n", stderr="")
    monkeypatch.setattr(aq.subprocess, "run", fake_run)
    assert aq.main_commit() == "abc123"
    assert seen == dict(cmd=["git", "rev-parse", "origin/main"], cwd=nr.REPO)
    monkeypatch.setattr(aq.subprocess, "run", lambda cmd, **kw: aq.subprocess.CompletedProcess(
        cmd, 128, stdout="", stderr="fatal: bad revision"))
    with pytest.raises(RuntimeError, match="bad revision"):
        aq.main_commit()
