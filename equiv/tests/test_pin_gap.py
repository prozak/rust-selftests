"""Pin gap rows come from the repository's pin files and canned upstream answers."""
import json
from pathlib import Path
import re
import shutil
import sys

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
import pin_gap as pg

PIN_FILES = ("kernel-commit", "rustbpf-commit", "pahole-commit", "rust-toolchain.toml",
             "scripts/build-llvm.sh", "README.md", "requirements.txt")
HEX40 = re.compile(r"[0-9a-f]{40}")
OTHER = "f" * 40


def real_pins():
    return {
        "kernel": pg.commit_file(REPO, "kernel-commit"),
        "rustbpf": pg.commit_file(REPO, "rustbpf-commit"),
        "pahole": pg.commit_file(REPO, "pahole-commit"),
        "llvm": pg.llvm_commit(REPO),
        "rustc": pg.rust_channel(REPO),
        "vng": pg.readme_vng(REPO),
        "z3": pg.requirement(REPO, "z3-solver"),
        "pytest": pg.requirement(REPO, "pytest"),
    }


class Upstream:
    """Canned network answers; `moved` names the rows whose upstream differs."""

    def __init__(self, moved=(), down=()):
        self.pins = real_pins()
        self.moved = set(moved)
        self.down = set(down)
        self.urls = []

    def pick(self, key, pin, other):
        if key in self.down:
            raise RuntimeError("%s unreachable" % key)
        return other if key in self.moved else pin

    def ls_remote(self, url, ref_pattern):
        self.urls.append(url)
        if url == pg.PAHOLE and ref_pattern == "refs/tags/v*":
            sha = self.pick("pahole-tag", self.pins["pahole"], OTHER)
            return {"refs/tags/v1.9": "1" * 40, "refs/tags/v1.10": "2" * 40,
                    "refs/tags/v1.10^{}": sha, "refs/tags/vfoo": "3" * 40}
        key = {pg.BPF_NEXT: "kernel", pg.RUST_BPF: "rustbpf", pg.LLVM: "llvm",
               pg.PAHOLE: "pahole"}[url]
        return {ref_pattern: self.pick(key, self.pins[key], OTHER)}

    def http_json(self, url):
        self.urls.append(url)
        if "/compare/" in url:
            if "github-api" in self.down:
                raise RuntimeError("rate limited")
            base, tip = url.split("/compare/")[1].split("?")[0].split("...")
            return {"ahead_by": 0 if base == tip else 7, "behind_by": 0}
        name = url.split("/")[-2]
        key = {"virtme-ng": "vng", "z3-solver": "z3", "pytest": "pytest"}[name]
        return {"info": {"version": self.pick(key, self.pins[key], "99.0")}}

    def http_text(self, url):
        self.urls.append(url)
        version = self.pick("rustc", self.pins["rustc"], "9.9.9")
        return '[pkg.rust]\nversion = "%s (abcdef012 2026-12-01)"\n' % version

    def install(self, monkeypatch):
        monkeypatch.setattr(pg, "ls_remote", self.ls_remote)
        monkeypatch.setattr(pg, "http_json", self.http_json)
        monkeypatch.setattr(pg, "http_text", self.http_text)
        return self


def rows(report):
    return {entry["name"]: entry for entry in report["rows"]}


def test_real_pins_parse():
    pins = real_pins()
    for key in ("kernel", "rustbpf", "pahole", "llvm"):
        assert HEX40.fullmatch(pins[key]), key
    for key in ("rustc", "vng", "z3", "pytest"):
        assert re.fullmatch(r"\d+(\.\d+)+", pins[key]), (key, pins[key])


def test_nothing_moved(monkeypatch, capsys):
    Upstream().install(monkeypatch)
    assert pg.main(["--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    by_name = rows(report)
    for name, entry in by_name.items():
        if name == "QEMU":
            assert entry["moved"] is None and "not pinned" in entry["pin"]
        else:
            assert entry["moved"] is False, name
            assert "error" not in entry, name
    assert by_name["pahole release"]["upstream"] == "v1.10"
    assert len(report["slow_fingerprint"]) == 16


def test_moved_rows(monkeypatch):
    Upstream(moved={"kernel", "rustbpf", "llvm", "rustc", "z3", "pahole-tag"}).install(
        monkeypatch)
    by_name = rows(pg.collect(REPO))
    assert by_name["bpf-next kernel"]["moved"] is True
    assert by_name["bpf-next kernel"]["distance"] == ""
    assert by_name["rust-bpf"]["distance"] == "7 commits ahead"
    assert by_name["LLVM"]["moved"] is True
    assert by_name["rustc"]["distance"] == real_pins()["rustc"] + " -> 9.9.9"
    assert by_name["z3-solver"]["moved"] is True
    assert by_name["pytest"]["moved"] is False
    assert by_name["pahole release"]["moved"] is True
    assert by_name["pahole release"]["upstream_commit"] == OTHER
    assert {entry["name"] for entry in by_name.values() if entry["slow"]} == {
        "rust-bpf", "rustc", "pahole release", "virtme-ng", "z3-solver", "pytest"}


def test_unreachable_upstream_is_a_row(monkeypatch, capsys):
    Upstream(moved={"llvm"}, down={"kernel", "vng", "github-api"}).install(monkeypatch)
    assert pg.main(["--format", "markdown"]) == 0
    out = capsys.readouterr().out
    assert "bpf-next kernel: kernel unreachable" in out
    assert "virtme-ng: vng unreachable" in out
    by_name = rows(pg.collect(REPO))
    assert by_name["bpf-next kernel"]["moved"] is None
    assert by_name["LLVM"]["moved"] is True
    assert by_name["LLVM"]["distance"].startswith("unknown (compare failed")


def test_missing_readme_pattern_exits_1(monkeypatch, tmp_path, capsys):
    for name in PIN_FILES:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / name, tmp_path / name)
    (tmp_path / "README.md").write_text("virtme-ng 1.42 without the link\n")
    Upstream().install(monkeypatch)
    assert pg.main(["--format", "markdown", "--repo-dir", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "virtme-ng: pin not found in README.md" in out
    assert "| pytest |" in out


def test_from_json_renders_without_network(monkeypatch, tmp_path, capsys):
    Upstream(moved={"z3"}).install(monkeypatch)
    saved = tmp_path / "pins.json"
    saved.write_text(json.dumps(pg.collect(REPO)))
    for name in ("ls_remote", "http_json", "http_text"):
        monkeypatch.setattr(pg, name, None)
    assert pg.main(["--from-json", str(saved), "--format", "markdown"]) == 0
    assert "| z3-solver |" in capsys.readouterr().out


def test_issue_body_round_trip(monkeypatch):
    Upstream().install(monkeypatch)
    report = pg.collect(REPO)
    body = pg.issue_body(report, "# kernel\n\nno drift\n", "https://run/1")
    assert body.startswith("# " + pg.ISSUE_TITLE)
    assert "https://run/1" in body and "no drift" in body and "<details>" not in body
    assert body.rstrip().endswith("-->")
    assert pg.previous_fingerprint(body) == report["slow_fingerprint"]
    assert pg.previous_fingerprint("no marker here") is None
    assert "No kernel drift report" in pg.issue_body(report, "", "https://run/1")


def issue(tmp_path, report, previous):
    pins = tmp_path / "pins.json"
    pins.write_text(json.dumps(report))
    prev = tmp_path / "prev.md"
    prev.write_text(previous)
    comment = tmp_path / "comment.md"
    status = pg.main(["--issue-body", "--pin-report", str(pins), "--kernel-markdown",
                      str(tmp_path / "absent.md"), "--run-url", "https://run/2",
                      "--previous-body", str(prev), "--comment-out", str(comment)])
    assert status == 0
    return comment


def test_comment_only_when_slow_rows_change(monkeypatch, tmp_path, capsys):
    Upstream().install(monkeypatch)
    old_body = pg.issue_body(pg.collect(REPO), "", "https://run/1")

    Upstream(moved={"kernel", "llvm", "pahole"}).install(monkeypatch)
    fast_only = pg.collect(REPO)
    assert not issue(tmp_path, fast_only, old_body).exists()

    Upstream(moved={"kernel", "rustc", "pytest"}).install(monkeypatch)
    slow = pg.collect(REPO)
    comment = issue(tmp_path, slow, old_body)
    text = comment.read_text()
    assert "- rustc: %s -> 9.9.9" % real_pins()["rustc"] in text
    assert "- pytest:" in text and "bpf-next" not in text
    body = capsys.readouterr().out
    assert pg.previous_fingerprint(body) == slow["slow_fingerprint"]

    comment.unlink()
    assert not issue(tmp_path, slow, "an old body without a marker").exists()


def test_huge_kernel_report_is_truncated(monkeypatch):
    Upstream().install(monkeypatch)
    report = pg.collect(REPO)
    kernel = "".join("| object_%05d | modified | x |\n" % i for i in range(20000))
    body = pg.issue_body(report, kernel, "https://run/3")
    assert len(body) < 65536
    assert "<details>" in body and "</details>" in body
    assert "**Truncated.**" in body and "https://run/3" in body
    assert pg.previous_fingerprint(body) == report["slow_fingerprint"]
    medium = "line\n" * 300
    body = pg.issue_body(report, medium, "https://run/3")
    assert "<details>" in body and "Truncated" not in body
