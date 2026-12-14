"""Gap reports use upstream snapshots and check the complete ordered patch stack."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import kernel_gap as gap


def run(repo, *args):
    return gap.git(repo, *args).stdout.decode().strip()


def write(root, path, text):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


def save(repo):
    run(repo, "add", ".")
    run(repo, "-c", "user.name=Test", "-c", "user.email=test@example.com",
        "commit", "-qm", "fixture")
    return run(repo, "rev-parse", "HEAD")


@pytest.fixture
def kernel(tmp_path):
    repo = tmp_path / "kernel with spaces"
    repo.mkdir()
    run(repo, "init", "-q")
    write(repo, gap.BPF + "/progs/a.c", "__success\nint a;\n")
    write(repo, gap.BPF + "/progs/old.c", "int old;\n")
    write(repo, gap.BPF + "/progs/bpf_misc.h",
          '#define __test_tag(t) attribute(t)\n#define __success __test_tag("success")\n')
    write(repo, gap.BPF + "/test_loader.c", "int loader;\n")
    write(repo, "tools/lib/bpf/lib.c", "int library;\n")
    base = save(repo)
    return repo, base


def test_object_overlap_headers_loader_consumers_and_new_tags(kernel, tmp_path):
    repo, base = kernel
    old_tree = tmp_path / "old"
    old_tree.mkdir()
    gap.snapshot(repo, base, old_tree)
    write(repo, gap.BPF + "/progs/a.c", '__skip("reason")\nint a = 1;\n')
    write(repo, gap.BPF + "/progs/bpf_misc.h",
          '#define __test_tag(t) attribute(t)\n#define __skip(t) __test_tag(t)\n')
    (repo / gap.BPF / "progs/old.c").rename(repo / gap.BPF / "progs/new.c")
    write(repo, gap.BPF + "/progs/fixture.c", "")
    write(repo, gap.BPF + "/progs/nested/not-an-object.c", "int nested;\n")
    write(repo, gap.BPF + "/test_loader.c", "int new_loader;\n")
    write(repo, gap.BPF + "/prog_tests/consumer.c", "int consumer;\n")
    report = gap.compare(gap.files(old_tree), gap.files(repo), {"a", "old", "absent"},
                         {"fixture": "fixture only"})
    assert report["coverage"]["base_objects"] == 2
    assert report["coverage"]["candidate_objects"] == 3
    assert report["coverage"]["candidate_translated"] == 1
    assert report["coverage"]["translations_absent_at_candidate"] == ["absent", "old"]
    assert report["coverage"]["candidate_non_targets"] == {"fixture": "fixture only"}
    assert [r["name"] for r in report["objects"]["added"]] == ["fixture", "new"]
    assert report["objects"]["removed"][0]["translated"]
    change, = report["objects"]["modified"]
    assert change["tag_lines_removed"] == ["__success"]
    assert change["tag_lines_added"] == ['__skip("reason")']
    assert len(report["headers"]) == len(report["test_loader"]) == len(report["consumers"]) == 1
    assert "+int new_loader;" in report["test_loader"][0]["diff"]


def test_header_drift_follows_quoted_includes_transitively():
    progs = gap.BPF + "/progs/"
    tree = {
        progs + "direct.c": b'#include "shared.h"\n',
        progs + "shared.h": b"int shared;\n",
        progs + "chain.c": b'#include "outer.h"\n',
        progs + "outer.h": b'# include "inner.h"\n',
        progs + "inner.h": b"int inner;\n",
        progs + "top.c": b'#ifdef X\n#include "top.h"\n#endif\n',
        gap.BPF + "/top.h": b"int top;\n",
        progs + "both.c": b'#include "shared.h"\nint both;\n',
        progs + "calm.c": b'#include "vmlinux.h"\n#include <bpf/bpf_helpers.h>\n#include "still.h"\n',
        progs + "still.h": b"int still;\n",
        progs + "untranslated.c": b'#include "shared.h"\n',
        progs + "loop.c": b'#include "ping.h"\n',
        progs + "ping.h": b'#include "pong.h"\n',
        progs + "pong.h": b'#include "ping.h"\n',
    }
    after = dict(tree)
    after[progs + "shared.h"] = b"int shared = 1;\n"
    after[progs + "inner.h"] = b"int inner = 1;\n"
    after[gap.BPF + "/top.h"] = b"int top = 1;\n"
    after[progs + "both.c"] = b'#include "shared.h"\nint both = 1;\n'
    assert gap.includes(tree, progs + "loop.c") == {progs + "ping.h", progs + "pong.h"}
    assert gap.includes(tree, progs + "calm.c") == {progs + "still.h"}
    assert gap.includes({progs + "up.c": b'#include "../top.h"\n', gap.BPF + "/top.h": b""},
                        progs + "up.c") == {gap.BPF + "/top.h"}
    translations = {"direct", "chain", "top", "both", "calm", "loop"}
    report = gap.compare(tree, after, translations, {})
    assert report["header_drift"] == [
        {"name": "both", "source_changed": True, "headers": [progs + "shared.h"]},
        {"name": "chain", "source_changed": False, "headers": [progs + "inner.h"]},
        {"name": "direct", "source_changed": False, "headers": [progs + "shared.h"]},
        {"name": "top", "source_changed": False, "headers": [gap.BPF + "/top.h"]},
    ]
    report.update(base_commit="b", candidate_commit="c", patches=[])
    text = gap.markdown(report)
    assert "## Translations including a changed header (4)" in text
    assert "| direct | unchanged | `progs/shared.h` |" in text


def test_header_drift_counts_an_included_object_source():
    progs = gap.BPF + "/progs/"
    tree = {
        progs + "test_cls_redirect.c": b'#include "test_cls_redirect.h"\nint r;\n',
        progs + "test_cls_redirect.h": b"int h;\n",
        progs + "test_cls_redirect_subprogs.c": b'#define SUBPROGS\n#include "test_cls_redirect.c"\n',
        progs + "self.c": b'#include "self.c"\n',
    }
    after = dict(tree)
    after[progs + "test_cls_redirect.c"] = b'#include "test_cls_redirect.h"\nint r = 1;\n'
    after[progs + "self.c"] = b'#include "self.c"\nint s;\n'
    report = gap.compare(tree, after, {"test_cls_redirect", "test_cls_redirect_subprogs", "self"}, {})
    # The changed .c itself is source_changed, not drift; a self-include
    # does not make it its own included file.
    assert report["header_drift"] == [
        {"name": "test_cls_redirect_subprogs", "source_changed": False,
         "headers": [progs + "test_cls_redirect.c"]},
    ]
    report.update(base_commit="b", candidate_commit="c", patches=[])
    assert ("| test_cls_redirect_subprogs | unchanged | `progs/test_cls_redirect.c` |"
            in gap.markdown(report))


def test_header_drift_follows_angle_bracket_includes_in_the_tree_only():
    progs = gap.BPF + "/progs/"
    tree = {
        progs + "sendmsg4_prog.c": b"#include <linux/bpf.h>\n#include <bpf_sockopt_helpers.h>\n",
        gap.BPF + "/bpf_sockopt_helpers.h": b"int helpers;\n",
        progs + "nested.c": b'#include "sub/outer.h"\n',
        progs + "sub/outer.h": b"#include <beside.h>\n",
        progs + "sub/beside.h": b"int beside;\n",
    }
    after = dict(tree)
    after[gap.BPF + "/bpf_sockopt_helpers.h"] = b"int helpers = 1;\n"
    after[progs + "sub/beside.h"] = b"int beside = 1;\n"
    # <linux/bpf.h> is not in the tree; <beside.h> is only beside its
    # includer, which is not an -I directory.
    assert gap.includes(tree, progs + "sendmsg4_prog.c") == {gap.BPF + "/bpf_sockopt_helpers.h"}
    assert gap.includes(tree, progs + "nested.c") == {progs + "sub/outer.h"}
    report = gap.compare(tree, after, {"sendmsg4_prog", "nested"}, {})
    assert report["header_drift"] == [
        {"name": "sendmsg4_prog", "source_changed": False,
         "headers": [gap.BPF + "/bpf_sockopt_helpers.h"]},
    ]


def test_markdown_renders_a_report_without_header_drift():
    report = gap.compare({}, {}, set(), {})
    del report["header_drift"]
    report.update(base_commit="b", candidate_commit="c", patches=[])
    assert "## Translations including a changed header (0)" in gap.markdown(report)


def patches(repo, directory, count=2):
    directory.mkdir()
    names = []
    for i in range(count):
        write(repo, "tools/lib/bpf/lib.c", f"int library = {i};\n")
        name = f"{i}.patch"
        (directory / name).write_bytes(gap.git(repo, "diff", "--binary").stdout)
        names.append(name)
        save(repo)
    return names


def test_patch_stack_dependencies_and_read_only_snapshots(kernel, tmp_path):
    repo, base = kernel
    patch_dir = tmp_path / "patches"
    names = patches(repo, patch_dir)
    original_index = (repo / ".git/index").read_bytes()
    original_head = run(repo, "rev-parse", "HEAD")
    write(repo, "tools/lib/bpf/lib.c", "dirty local edit\n")
    tree = tmp_path / "snapshot"
    tree.mkdir()
    gap.snapshot(repo, base, tree)
    # The second patch cannot apply on its own; it requires the first one.
    assert gap.git(tree, "apply", "--check", str(patch_dir / names[1]), check=False).returncode
    assert [r["status"] for r in gap.check_patches(tree, patch_dir, names)] == ["applies", "applies"]
    assert (tree / "tools/lib/bpf/lib.c").read_text() == "int library = 1;\n"
    assert (repo / "tools/lib/bpf/lib.c").read_text() == "dirty local edit\n"
    assert (repo / ".git/index").read_bytes() == original_index
    assert run(repo, "rev-parse", "HEAD") == original_head


def test_failed_patch_blocks_remaining_stack_and_missing_patch_is_error(kernel, tmp_path):
    repo, base = kernel
    patch_dir = tmp_path / "patches"
    names = patches(repo, patch_dir)
    tree = tmp_path / "snapshot"
    tree.mkdir()
    gap.snapshot(repo, base, tree)
    write(tree, "tools/lib/bpf/lib.c", "conflicting upstream change\n")
    rows = gap.check_patches(tree, patch_dir, names)
    assert [r["status"] for r in rows] == ["fails", "blocked"]
    assert "patch does not apply" in rows[0]["detail"]
    with pytest.raises(ValueError, match="missing required x86 patch"):
        gap.check_patches(tree, patch_dir, ["missing.patch"])


def test_cli_snapshot_selection_output_and_exit_status(kernel, tmp_path, monkeypatch, capsys):
    repo, base = kernel
    patch_dir = tmp_path / "patches"
    patches(repo, patch_dir, 3)
    project = tmp_path / "project"
    write(project, "kernel-commit", base + "\n")
    write(project, "progs/a.rs", "")
    write(project, "scripts/non-targets.tsv", "# none\n")
    monkeypatch.setattr(gap, "REPO", project)
    # A separate clone at the base avoids altering the source checkout.
    candidate = tmp_path / "candidate"
    subprocess.run(["git", "clone", "-q", str(repo), str(candidate)], check=True)
    run(candidate, "checkout", "-q", base)
    write(candidate, gap.BPF + "/progs/a.c", "ignored dirty source\n")
    argv = [str(candidate), "--base-repo", str(repo), "--patch-dir", str(patch_dir), "--format", "json"]
    assert gap.main(argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["base_commit"] == report["candidate_commit"] == base
    assert all(not rows for rows in report["objects"].values())
    assert all(p["status"] == "applies" for p in report["patches"])
    assert "# Kernel gap report" in gap.markdown(report)
    write(candidate, "tools/lib/bpf/lib.c", "committed conflict\n")
    save(candidate)
    assert gap.main(argv) == 1
    assert json.loads(capsys.readouterr().out)["patches"][0]["status"] == "fails"
    assert gap.main(argv + ["--base-ref", "missing-revision"]) == 2
    assert "kernel-gap:" in capsys.readouterr().err


def test_already_applied_patch_is_reported(kernel, tmp_path):
    repo, _ = kernel
    patch_dir = tmp_path / "patches"
    names = patches(repo, patch_dir, 1)
    tree = tmp_path / "snapshot"
    tree.mkdir()
    gap.snapshot(repo, run(repo, "rev-parse", "HEAD"), tree)
    assert gap.check_patches(tree, patch_dir, names)[0]["status"] == "already_applied"
