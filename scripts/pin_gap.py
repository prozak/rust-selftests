#!/usr/bin/env python3
"""Compare every pinned dependency with its upstream (issue #82, step 1).

Read-only: resolves each upstream head or newest release over the network,
compares it with the pin recorded in this repository and prints one row per
dependency. It writes no pin and no file in the repository. A second mode
(--issue-body) renders the body of the weekly tracking issue from a saved
JSON report and the kernel drift report.

Exit status: 0 when every pin was read (unreachable upstreams are rows with
an error), 1 when a pin could not be read (after printing everything), 2 for
usage or input errors.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib
import urllib.request

REPO = Path(__file__).resolve().parents[1]
TIMEOUT = 30
USER_AGENT = "rust-selftests-pin-gap"

BPF_NEXT = "https://git.kernel.org/pub/scm/linux/kernel/git/bpf/bpf-next.git"
RUST_BPF = "https://github.com/4ast/rust-bpf.git"
LLVM = "https://github.com/llvm/llvm-project.git"
# The URL scripts/build-qemu-pahole.sh clones.
PAHOLE = "https://github.com/acmel/dwarves.git"
RUST_STABLE = "https://static.rust-lang.org/dist/channel-rust-stable.toml"
PYPI = "https://pypi.org/pypi/{}/json"

ISSUE_TITLE = "Upstream gap: pins versus upstream"
BODY_LIMIT = 60000
DETAILS_LINES = 200
FINGERPRINT = re.compile(r"<!-- slow-fingerprint: ([0-9a-f]+) -->")


class PinError(Exception):
    """A pin could not be read from the repository."""


# --- network: one function each, replaced by the tests ---------------------

def ls_remote(url, ref_pattern):
    """Return {ref: sha} for the refs of `url` matching `ref_pattern`."""
    result = subprocess.run(
        ["git", "ls-remote", url, ref_pattern], capture_output=True,
        timeout=TIMEOUT, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if result.returncode:
        raise RuntimeError("git ls-remote %s: %s" % (
            url, result.stderr.decode(errors="replace").strip()))
    refs = {}
    for line in result.stdout.decode().splitlines():
        sha, _, ref = line.partition("\t")
        if ref:
            refs[ref] = sha
    return refs


def _request(url):
    headers = {"User-Agent": USER_AGENT}
    token = os.environ.get("GITHUB_TOKEN")
    # The token goes to the GitHub API only, never to PyPI or rust-lang.
    if url.startswith("https://api.github.com/"):
        headers["Accept"] = "application/vnd.github+json"
        if token:
            headers["Authorization"] = "Bearer " + token
    return urllib.request.Request(url, headers=headers)


def http_text(url):
    with urllib.request.urlopen(_request(url), timeout=TIMEOUT) as response:
        return response.read().decode()


def http_json(url):
    with urllib.request.urlopen(_request(url), timeout=TIMEOUT) as response:
        return json.loads(response.read().decode())


# --- pins -------------------------------------------------------------------

def read_text(repo, name):
    path = Path(repo) / name
    try:
        return path.read_text()
    except OSError as error:
        raise PinError("cannot read %s: %s" % (name, error.strerror))


def commit_file(repo, name):
    value = read_text(repo, name).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise PinError("%s is not a 40-hex commit" % name)
    return value


def rust_channel(repo):
    try:
        data = tomllib.loads(read_text(repo, "rust-toolchain.toml"))
        return data["toolchain"]["channel"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError):
        raise PinError("no toolchain.channel in rust-toolchain.toml")


def llvm_commit(repo):
    match = re.search(r'^LLVM_COMMIT="\$\{LLVM_COMMIT:-([0-9a-f]{40})\}"',
                      read_text(repo, "scripts/build-llvm.sh"), re.M)
    if not match:
        raise PinError("LLVM_COMMIT default not found in scripts/build-llvm.sh")
    return match.group(1)


def readme_vng(repo):
    match = re.search(
        r"\[virtme-ng\]\(https://github\.com/arighi/virtme-ng\)\s+v?(\d+(?:\.\d+)*)",
        read_text(repo, "README.md"))
    if not match:
        raise PinError("pin not found in README.md")
    return match.group(1)


def requirement(repo, name):
    for line in read_text(repo, "requirements.txt").splitlines():
        match = re.fullmatch(r"\s*([A-Za-z0-9_.-]+)\s*==\s*([^\s#;]+).*", line)
        if match and match.group(1).lower() == name.lower():
            return match.group(2)
    raise PinError("%s==<version> not found in requirements.txt" % name)


# --- upstreams --------------------------------------------------------------

def head(url, ref):
    refs = ls_remote(url, ref)
    if ref not in refs:
        raise RuntimeError("%s not advertised by %s" % (ref, url))
    return refs[ref]


def newest_tag(url):
    """Return (tag, commit) of the highest v<digits>[.<digits>...] tag."""
    refs = ls_remote(url, "refs/tags/v*")
    best = None
    for ref, sha in refs.items():
        match = re.fullmatch(r"refs/tags/(v(\d+(?:\.\d+)*))(\^\{\})?", ref)
        if not match:
            continue
        key = tuple(int(part) for part in match.group(2).split("."))
        if best is None or key > best[0]:
            best = (key, match.group(1))
    if best is None:
        raise RuntimeError("no v* tags at %s" % url)
    tag = best[1]
    # An annotated tag's peeled entry names the commit.
    return tag, refs.get("refs/tags/%s^{}" % tag, refs.get("refs/tags/" + tag))


def github_repo(url):
    match = re.fullmatch(r"https://github\.com/([^/]+)/([^/]+?)(?:\.git)?", url)
    return match.group(1), match.group(2)


def compare(url, base, tip):
    owner, name = github_repo(url)
    return http_json("https://api.github.com/repos/%s/%s/compare/%s...%s?per_page=1"
                     % (owner, name, base, tip))


def ahead_text(data):
    count = data["ahead_by"]
    text = "%d commit%s ahead" % (count, "" if count == 1 else "s")
    if data.get("behind_by"):
        text += ", pin has %d not upstream" % data["behind_by"]
    return text


def stable_rustc():
    data = tomllib.loads(http_text(RUST_STABLE))
    # "1.100.1 (0123abcd 2026-11-20)"
    return data["pkg"]["rust"]["version"].split()[0]


def pypi_version(name):
    return http_json(PYPI.format(name))["info"]["version"]


# --- rows -------------------------------------------------------------------

def row(name, kind, slow):
    return {"name": name, "kind": kind, "pin": None, "upstream": None,
            "moved": None, "distance": "", "slow": slow}


def commit_row(name, slow, pin_reader, url, ref, distance):
    entry = row(name, "commit", slow)
    try:
        entry["pin"] = pin_reader()
    except PinError as error:
        entry["error"] = str(error)
        entry["pin_error"] = True
        return entry
    try:
        entry["upstream"] = head(url, ref)
    except Exception as error:  # noqa: BLE001 - every failure is a row
        entry["error"] = str(error)
        return entry
    entry["moved"] = entry["upstream"] != entry["pin"]
    if distance and entry["moved"]:
        try:
            entry["distance"] = ahead_text(compare(url, entry["pin"], entry["upstream"]))
        except Exception as error:  # noqa: BLE001
            entry["distance"] = "unknown (compare failed: %s)" % error
    return entry


def tag_row(name, pin_reader, url):
    entry = row(name, "commit", True)
    try:
        entry["pin"] = pin_reader()
    except PinError as error:
        entry["error"] = str(error)
        entry["pin_error"] = True
        return entry
    try:
        entry["upstream"], entry["upstream_commit"] = newest_tag(url)
    except Exception as error:  # noqa: BLE001
        entry["error"] = str(error)
        return entry
    # Moved when the newest tag has commits the pin lacks.
    try:
        data = compare(url, entry["pin"], entry["upstream_commit"])
        entry["moved"] = data["ahead_by"] > 0
        entry["distance"] = ahead_text(data) if entry["moved"] else ""
    except Exception as error:  # noqa: BLE001
        entry["error"] = "compare failed: %s" % error
    return entry


def version_row(name, slow, pin_reader, resolve):
    entry = row(name, "version", slow)
    try:
        entry["pin"] = pin_reader()
    except PinError as error:
        entry["error"] = str(error)
        entry["pin_error"] = True
        return entry
    try:
        entry["upstream"] = resolve()
    except Exception as error:  # noqa: BLE001
        entry["error"] = str(error)
        return entry
    entry["moved"] = entry["upstream"] != entry["pin"]
    if entry["moved"]:
        entry["distance"] = "%s -> %s" % (entry["pin"], entry["upstream"])
    return entry


def collect(repo=REPO):
    repo = Path(repo)
    rows = [
        commit_row("bpf-next kernel", False, lambda: commit_file(repo, "kernel-commit"),
                   BPF_NEXT, "refs/heads/master", False),
        commit_row("rust-bpf", True, lambda: commit_file(repo, "rustbpf-commit"),
                   RUST_BPF, "refs/heads/master", True),
        version_row("rustc", True, lambda: rust_channel(repo), stable_rustc),
        commit_row("LLVM", False, lambda: llvm_commit(repo),
                   LLVM, "refs/heads/main", True),
        commit_row("pahole master", False, lambda: commit_file(repo, "pahole-commit"),
                   PAHOLE, "refs/heads/master", True),
        tag_row("pahole release", lambda: commit_file(repo, "pahole-commit"), PAHOLE),
        version_row("virtme-ng", True, lambda: readme_vng(repo),
                    lambda: pypi_version("virtme-ng")),
    ]
    for name in ("z3-solver", "pytest"):
        rows.append(version_row(name, True, lambda name=name: requirement(repo, name),
                                lambda name=name: pypi_version(name)))
    qemu = row("QEMU", "version", False)
    qemu["pin"] = "distro package, not pinned"
    rows.append(qemu)
    return {"rows": rows, "slow_fingerprint": fingerprint(rows)}


def fingerprint(rows):
    pairs = sorted((entry["name"], entry["upstream"]) for entry in rows
                   if entry["slow"] and entry.get("upstream"))
    return hashlib.sha256(json.dumps(pairs).encode()).hexdigest()[:16]


# --- rendering --------------------------------------------------------------

def short(entry, value):
    if value and entry["kind"] == "commit" and re.fullmatch(r"[0-9a-f]{40}", value):
        return value[:12]
    return value or ""


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def markdown(report):
    lines = ["| dependency | pin | upstream | moved | how far |",
             "|---|---|---|---|---|"]
    errors = []
    for entry in report["rows"]:
        upstream = short(entry, entry.get("upstream"))
        if entry.get("upstream_commit"):
            upstream += " (%s)" % entry["upstream_commit"][:12]
        if entry["name"] == "QEMU":
            upstream = "not tracked"
        moved = {True: "yes", False: "no", None: "?"}[entry["moved"]]
        if entry["name"] == "QEMU":
            moved = "-"
        lines.append("| %s | %s | %s | %s | %s |" % tuple(cell(text) for text in (
            entry["name"], short(entry, entry.get("pin")), upstream, moved,
            entry.get("distance", ""))))
        if entry.get("error"):
            errors.append("%s: %s" % (entry["name"], entry["error"]))
    lines.append("")
    lines.append("Errors: " + ("; ".join(errors) if errors else "none") + ".")
    return "\n".join(lines) + "\n"


def issue_body(pin_report, kernel_markdown, run_url):
    head_text = "\n".join([
        "# " + ISSUE_TITLE,
        "",
        "Updated by %s. This body is rewritten on every run of "
        "`.github/workflows/kernel-gap.yml`; no pin is changed (#82 step 1)." % run_url,
        "",
        "## Pins",
        "",
        markdown(pin_report),
        "## bpf-next drift",
        "",
        "",
    ])
    tail = "\n<!-- slow-fingerprint: %s -->\n" % pin_report["slow_fingerprint"]
    kernel = (kernel_markdown or "").rstrip("\n")
    if not kernel:
        kernel = "No kernel drift report in this run; see the run log at %s." % run_url
        return head_text + kernel + "\n" + tail
    note = ("\n\n**Truncated.** The full report is `report.md` in the "
            "`kernel-gap-report` artifact of %s." % run_url)
    lines = kernel.count("\n") + 1
    details = lines > DETAILS_LINES
    opening = ("<details><summary>Kernel drift report (%d lines)</summary>\n\n"
               % lines) if details else ""
    closing = "\n\n</details>" if details else ""
    room = BODY_LIMIT - len(head_text) - len(tail) - len(opening) - len(closing) - 1
    if len(kernel) > room:
        kernel = kernel[:max(room - len(note), 0)]
        kernel = kernel[:kernel.rfind("\n")] if "\n" in kernel else kernel
        kernel += note
    return head_text + opening + kernel + closing + "\n" + tail


def previous_fingerprint(body):
    matches = FINGERPRINT.findall(body or "")
    return matches[-1] if matches else None


def comment_text(pin_report, run_url):
    moved = [entry for entry in pin_report["rows"] if entry["slow"] and entry["moved"]]
    lines = ["A slow-moving upstream changed (%s)." % run_url, ""]
    if moved:
        for entry in moved:
            upstream = entry["upstream"]
            if entry.get("upstream_commit"):
                upstream += " (%s)" % entry["upstream_commit"][:12]
            lines.append("- %s: %s -> %s" % (entry["name"], short(entry, entry["pin"]),
                                             short(entry, upstream)))
    else:
        lines.append("Every slow-moving row now matches its pin.")
    return "\n".join(lines) + "\n"


# --- CLI --------------------------------------------------------------------

def issue_mode(args):
    try:
        report = json.loads(Path(args.pin_report).read_text())
    except (OSError, ValueError) as error:
        print("pin_gap: cannot read %s: %s" % (args.pin_report, error), file=sys.stderr)
        return 2
    kernel = ""
    if args.kernel_markdown and Path(args.kernel_markdown).is_file():
        kernel = Path(args.kernel_markdown).read_text()
    sys.stdout.write(issue_body(report, kernel, args.run_url))
    if args.previous_body:
        old = previous_fingerprint(Path(args.previous_body).read_text())
        if old is not None and old != report["slow_fingerprint"]:
            if not args.comment_out:
                print("pin_gap: comment due but no --comment-out", file=sys.stderr)
                return 2
            Path(args.comment_out).write_text(comment_text(report, args.run_url))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--format", choices=("json", "markdown"), default="markdown")
    parser.add_argument("--repo-dir", default=str(REPO))
    parser.add_argument("--from-json", metavar="FILE",
                        help="render a saved JSON report instead of resolving")
    parser.add_argument("--issue-body", action="store_true",
                        help="print the tracking-issue body")
    parser.add_argument("--pin-report", metavar="FILE")
    parser.add_argument("--kernel-markdown", metavar="FILE")
    parser.add_argument("--run-url", default="")
    parser.add_argument("--previous-body", metavar="FILE")
    parser.add_argument("--comment-out", metavar="FILE")
    args = parser.parse_args(argv)

    if args.issue_body:
        if not args.pin_report:
            parser.error("--issue-body needs --pin-report")
        return issue_mode(args)

    if args.from_json:
        try:
            report = json.loads(Path(args.from_json).read_text())
        except (OSError, ValueError) as error:
            print("pin_gap: cannot read %s: %s" % (args.from_json, error),
                  file=sys.stderr)
            return 2
        status = 0
    else:
        report = collect(args.repo_dir)
        status = 1 if any(entry.get("pin_error") for entry in report["rows"]) else 0
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(markdown(report))
    return status


if __name__ == "__main__":
    sys.exit(main())
