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

    def __init__(self, issues=(), pulls=(), files=None, comments=None, page=2, fail=False):
        self.issues, self.pulls, self.page, self.fail = list(issues), list(pulls), page, fail
        self.files = files or {}
        self.comments = comments or {}
        self.calls = []

    def __call__(self, args, input=None):
        self.calls.append(list(args))
        if self.fail:
            raise RuntimeError(f"gh {' '.join(args)}: exit 1: HTTP 502")
        assert args[:2] == ["api", "--paginate"]
        files = re.fullmatch(r"repos/\{owner\}/\{repo\}/pulls/(\d+)/files\?per_page=100",
                             args[2])
        comments = re.fullmatch(r"repos/\{owner\}/\{repo\}/pulls/(\d+)/comments\?per_page=100",
                                args[2])
        if files:
            items = [dict(filename=f, status="modified") for f in self.files[int(files[1])]]
        elif comments:
            items = [dict(id=i, body="Nit (optional)")
                     for i in range(self.comments[int(comments[1])])]
        else:
            items = self.issues if "/issues?" in args[2] else self.pulls
        chunks = [items[i:i + self.page] for i in range(0, len(items), self.page)] or [[]]
        return "".join(json.dumps(c) for c in chunks) + "\n"


def issue(n, **extra):
    return dict(number=n, title=f"issue {n}", **extra)


def pull(n, ref):
    return dict(number=n, head=dict(ref=ref))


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
