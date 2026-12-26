#!/usr/bin/env python3
"""Keep one parent issue per approved task class up to date: a checklist of
the class's open instances, computed from what the tools already report.

    agent_seed.py [--dry-run] [--verbose] [--class B,D,F,G] [--limit N]

A task class (docs/agent-task-classes.md) is a kind of work the unattended
runner may take without a hand-written issue per item. For each class this
script computes the open instances, finds the class's parent issue (label
`task-class`, first body line `<!-- agent-seed class=X[ review=R] -->`) or
creates it (labels `auto-ok`, `task-class`, and `checklist` when the class
allows several open pull requests at once), and reconciles its checklist:

- a ticked line stays ticked and its name is never listed unticked again;
- an unticked name no longer computed is ticked `(resolved)`;
- a name whose file a merged pull request from `auto/<parent>-...` changed is
  ticked `(merged #<pull>)`;
- a name a run reported in a comment on the parent issue is ticked:
  ``Parked by an unattended run: `name` `` -> `(parked)`,
  ``Finding: `name` `` -> `(finding posted)`;
- new names are listed unticked, in the class's order, at most --limit
  (default 60) of them; the ticked lines follow under `## Done`, the newest
  200 in full and the older names on one compact `Earlier:` line.

The body stays under 60000 characters (GitHub takes 65536). The issue is
edited only when its body changes (the runner fingerprints it), never
relabelled and never closed. Default classes: every enabled one. A class
whose instances cannot be computed (or, asked for with --class, that is
retired or not approved yet) is named on stderr and skipped; the others still
run; the exit status is then 1, as it is when gh fails. The open issue of a
class that is not enabled is left as it is. --dry-run reads but writes nothing
and prints what it would do; --verbose also prints the would-be body.

GitHub's listing by label can lag a minute behind a create, so each parent
this script creates is also recorded in agent/seed-created.tsv (class letter,
tab, issue number); a class the listing does not show yet is looked up there
by number. The file is only a cache: deleting it is safe.

Every gh call goes through nightly_report.gh(), which the tests replace;
class D's translint run goes through run_translint(). Class B reads the
candidate table of docs/idiomatic-survey.md and leaves out generated first
versions and objects that are not PASS in qemu/gate/baseline.tsv. Class G reads
the C sources under .build/ (a worktree has none: the class is skipped there)
and leaves out the names in scripts/non-targets.tsv and
scripts/translate-blocked.tsv (name, issue, reason; may be missing).
"""
import argparse
from collections import Counter
import csv
import re
import subprocess
import sys

import agent_queue as aq
import nightly_report as nr

REPO = nr.REPO
CLASS_LABEL = "task-class"
CHECKLIST_LABEL = "checklist"
BASE_LABELS = ["auto-ok", CLASS_LABEL]
CREATED = REPO / "agent" / "seed-created.tsv"
PARENTS = f"repos/{{owner}}/{{repo}}/issues?labels={CLASS_LABEL}&state=open&per_page=100"
REVIEW_FINDINGS = "repos/{owner}/{repo}/issues?labels=review-finding&state=open&per_page=100"
CLOSED_PULLS = "repos/{owner}/{repo}/pulls?state=closed&per_page=100"
MARKER_RE = re.compile(r"^<!-- agent-seed class=([A-Z])(?: review=(\S+))? -->$")
LINE_RE = re.compile(r"^- \[([ xX])\] `([^`]+)`(?::\s?(.*))?$")
EARLIER_RE = re.compile(r"^Earlier: (.*)$")
NAME_RE = re.compile(r"`([^`]+)`")
PARKED_RE = re.compile(r"Parked by an unattended run: `([^`]+)`")
FINDING_RE = re.compile(r"Finding: `([^`]+)`")
ISSUE_URL_RE = re.compile(r"/issues/(\d+)\s*$")
MAX_BODY = 60000
KEEP_TICKED = 200
DEFAULT_LIMIT = 60
MAX_WHY = 300


class Class:
    """MARK_PREFIX: what a name in a comment mark may carry in front of the
    instance's name (comment_marks() drops it)."""

    def __init__(self, letter, title, rules, instances, files=None,
                 enabled=False, multi_pr=False, review=None, mark_prefix=""):
        self.letter, self.title, self.rules = letter, title, rules
        self.instances, self.files = instances, files
        self.enabled, self.multi_pr, self.review = enabled, multi_pr, review
        self.mark_prefix = mark_prefix

    def marker(self):
        review = f" review={self.review}" if self.review else ""
        return f"<!-- agent-seed class={self.letter}{review} -->"

    def labels(self):
        return BASE_LABELS + ([CHECKLIST_LABEL] if self.multi_pr else [])


# --- instance sources -------------------------------------------------------

def object_files(name):
    """The sources of object NAME a pull request may change: its translation
    and, for a generated one, the hand-written C bodies it include!s."""
    if "/" in name:
        return [f"progs/{name}.rs"]
    return [f"progs/{name}.rs", f"progs/hand/{name}.rs"]


def is_generated(text):
    """GENERATED in the header comment: the leading comments, blank lines and
    inner attributes (scripts/naked_gen.py writes it there)."""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("//"):
            if re.search(r"\bGENERATED\b", line):
                return True
        elif line and not line.startswith("#!"):
            return False
    return False


ITEM_RE = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?(struct|union|const|type|enum)\b(?!\s+(?:fn|unsafe|extern)\b)")
CHAR_RE = re.compile(r"'(?:\\.|[^\\'])'")
RAW_RE = re.compile(r'b?r(#*)"')


def strip_noise(text):
    """TEXT with comments removed and string and char literals emptied, so
    that braces in asm strings do not count."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        elif c == '"' or (c in "rb" and RAW_RE.match(text, i)
                          and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))):
            raw = RAW_RE.match(text, i) if c != '"' else None
            if raw:
                end = text.find('"' + raw.group(1), raw.end())
                i = n if end < 0 else end + 1 + len(raw.group(1))
            else:
                j = i + 1
                while j < n and text[j] != '"':
                    j += 2 if text[j] == "\\" else 1
                i = j + 1
            out.append('""')
        elif c == "'":
            m = CHAR_RE.match(text, i)
            out.append("' '" if m else c)
            i = m.end() if m else i + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def top_level_items(text):
    """The whitespace-normalised text of each top-level struct, union, const,
    type and enum item of Rust source TEXT (a cheap splitter: it only ranks)."""
    src = strip_noise(text)
    items, depth, i, n = [], 0, 0, len(src)
    line_start = True
    while i < n:
        c = src[i]
        if depth == 0 and line_start and not c.isspace():
            m = ITEM_RE.match(src, i)
            if m:
                end = item_end(src, m.end(), m.group(1) in ("struct", "union", "enum"))
                items.append(" ".join(src[i:end].split()))
                i, line_start = end, False
                continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth = max(0, depth - 1)
        line_start = c == "\n" or (line_start and c.isspace())
        i += 1
    return items


def item_end(src, i, braced):
    depth, n = 0, len(src)
    while i < n:
        c = src[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0 and c == "}" and braced:
                return i + 1
        elif c == ";" and depth == 0:
            return i + 1
        i += 1
    return n


def plural(count, word):
    return f"{count} {word}" + ("" if count == 1 else "s")


def score(text, copied):
    """(allow, unsafe, copies) of one source: COPIED is the set of item texts
    found in at least 3 corpus files."""
    allow = len(re.findall(r"^\s*#!?\[allow\(", text, re.M))
    unsafe = len(re.findall(r"\bunsafe\b", text))
    copies = sum(1 for item in set(top_level_items(text)) if item in copied)
    return allow, unsafe, copies


def cleanup_sources(repo=None):
    """{object name: [(path relative to REPO, text)]} of progs/*.rs and
    progs/hand/*.rs, generated ones included (they count as corpus files)."""
    repo = repo or REPO
    sources = {}
    for sub in ("progs", "progs/hand"):
        for path in sorted((repo / sub).glob("*.rs")):
            rel = f"{sub}/{path.name}"
            sources.setdefault(path.stem, []).append((rel, path.read_text(errors="replace")))
    return sources


def class_a_instances(repo=None):
    """Clean-up candidates: hand-written translations with allow attributes,
    copied definitions or much unsafe, best first."""
    sources = cleanup_sources(repo)
    seen = Counter()
    for files in sources.values():
        for _, text in files:
            seen.update(set(top_level_items(text)))
    copied = {item for item, count in seen.items() if count >= 3}
    ranked = []
    for name, files in sources.items():
        allow = unsafe = copies = 0
        for _, text in files:
            if is_generated(text):
                continue
            a, u, c = score(text, copied)
            allow, unsafe, copies = allow + a, unsafe + u, copies + c
        if not (allow > 0 or copies >= 3 or unsafe >= 20):
            continue
        why = [plural(copies, "copied definition") if copies else "",
               plural(allow, "allow attribute") if allow else "",
               f"{unsafe} unsafe" if unsafe else ""]
        rank = 3 * allow + 2 * copies + unsafe / 10
        ranked.append((-rank, name, ", ".join(w for w in why if w)))
    return [(name, why) for _, name, why in sorted(ranked)]


SURVEY = "docs/idiomatic-survey.md"
SURVEY_HEADING = "## The candidates"
SURVEY_COLUMNS = ["object", "structure", "where", "why it is natural there", "difficulty",
                  "consumer checks", "consumer", "gate"]
DIFFICULTY = ["small", "medium", "large"]


def survey_rows(repo=None):
    """[(object, structure, difficulty, consumer kind)] of the survey's
    candidate table. A remark after the difficulty or the kind is dropped. The
    gate column is not returned: it is a snapshot (see gate_verdicts())."""
    path = (repo or REPO) / SURVEY
    lines = path.read_text().splitlines()
    if SURVEY_HEADING not in lines:
        raise RuntimeError(f"no \"{SURVEY_HEADING}\" section in {path}")
    table = []
    for line in lines[lines.index(SURVEY_HEADING) + 1:]:
        if line.startswith("## "):
            break
        if line.startswith("|"):
            cells = re.split(r"(?<!\\)\|", line.strip().strip("|"))
            table.append([cell.strip().strip("`") for cell in cells])
    if len(table) < 3 or table[0] != SURVEY_COLUMNS:
        raise RuntimeError(f"no candidate table under \"{SURVEY_HEADING}\" in {path}")
    rows = []
    for cells in table[2:]:
        if len(cells) != len(SURVEY_COLUMNS):
            raise RuntimeError(f"{path}: {len(cells)} cells in the row of {cells[0]!r}, "
                               f"not {len(SURVEY_COLUMNS)}")
        kind = "behaviour" if cells[5].startswith("behaviour") else "load only"
        rows.append((cells[0], cells[1], cells[4].split(" ")[0], kind))
    return rows


GATE_BASELINE = "qemu/gate/baseline.tsv"


def gate_verdicts(repo=None):
    """{object: verdict} of the gate baseline. A file that cannot be read or
    has no row is an error: taken as empty, it would tick every instance."""
    path = (repo or REPO) / GATE_BASELINE
    try:
        text = path.read_text(errors="replace")
    except OSError as exc:
        raise RuntimeError(f"no gate baseline: {exc}") from exc
    verdicts = {}
    for line in text.splitlines():
        cells = line.split("\t")
        if not line.startswith("#") and len(cells) >= 5:
            verdicts[cells[0]] = cells[4]
    if not verdicts:
        raise RuntimeError(f"no rows in the gate baseline {path}")
    return verdicts


def class_b_instances(repo=None):
    """The survey's objects with no idiomatic variant yet; an object's best
    row decides its place: easiest first, a consumer that checks behaviour
    before one that only loads, then by name. Rows for an arena collection
    are left out: they need an allocator (prozak/libarena-rs#3). So are objects
    whose row in the gate baseline is missing or not PASS: with no passing
    oracle for the first version, the variant cannot meet the class's done
    check. So are generated first versions (scripts/naked_gen.py), which
    include! their bodies: a variant of those has no defined layout."""
    repo = repo or REPO
    rows, verdicts = survey_rows(repo), gate_verdicts(repo)
    found = {}
    for name, structure, difficulty, kind in rows:
        if structure.startswith("arena:") or verdicts.get(name) != "PASS":
            continue
        if (repo / "progs" / "idiomatic" / f"{name}.rs").exists():
            continue
        first = repo / "progs" / f"{name}.rs"
        if not first.exists() or is_generated(first.read_text(errors="replace")):
            continue
        rank = DIFFICULTY.index(difficulty) if difficulty in DIFFICULTY else len(DIFFICULTY)
        found.setdefault(name, []).append((rank, kind != "behaviour", structure,
                                           f"{difficulty}, {kind}"))
    ranked = []
    for name, rows in found.items():
        rank, load_only, _, how = min(rows)
        structures = " + ".join(dict.fromkeys(row[2] for row in rows))
        ranked.append((rank, load_only, name, f"{structures}, {how}"))
    return [(name, why) for _, _, name, why in sorted(ranked)]


def variant_files(name):
    """The source of object NAME's idiomatic variant."""
    return [f"progs/idiomatic/{name}.rs"]


def run_translint(repo=None):
    """translint's stdout over the whole corpus (exit 1 = ERRORs, still a report)."""
    proc = subprocess.run(["python3", "scripts/translint.py"], cwd=repo or REPO,
                          capture_output=True, text=True)
    if proc.returncode not in (0, 1) or "translation(s)" not in proc.stdout:
        raise RuntimeError(f"translint: exit {proc.returncode}: "
                           f"{(proc.stderr or proc.stdout).strip()[-500:]}")
    return proc.stdout


TRANSLINT_LINE = re.compile(r"^  (\w+)\s+\[([^\]]+)\]")


def warnings_of(out):
    """{object: [warning class, ...]} from translint's report."""
    found, name = {}, None
    for line in out.splitlines():
        if line.startswith("== "):
            name = line[3:].strip()
            continue
        m = TRANSLINT_LINE.match(line)
        if m and name and m.group(1) == "WARN":
            found.setdefault(name, []).append(m.group(2))
    return found


def class_d_instances(repo=None):
    rows = []
    for name, classes in warnings_of(run_translint(repo)).items():
        counts = Counter(classes)
        why = ", ".join(cls if counts[cls] == 1 else f"{cls} x{counts[cls]}"
                        for cls in dict.fromkeys(classes))
        rows.append((len(classes), name, why))
    return [(name, why) for _, name, why in sorted(rows)]


F_ORDER = ["BAIL", "ERROR", "UNKNOWN", "TIMEOUT"]


def proof_rows(repo=None):
    """[(verdict, name, detail)] of the prover baseline rows without a proof."""
    rows, repo = [], repo or REPO
    with open(repo / "equiv" / "results" / "baseline.tsv", newline="") as f:
        for row in csv.reader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
            if not row or row[0].startswith("#") or len(row) < 5:
                continue
            name, verdict = row[0], row[4]
            if verdict not in F_ORDER:
                continue
            detail = row[5] if len(row) > 5 else ""
            if detail.startswith(f"{name}: "):
                detail = detail[len(name) + 2:]
            rows.append((verdict, name, detail))
    return rows


def class_f_instances(repo=None):
    issues = sorted((i["number"], i.get("title") or "") for i in aq.listed(REVIEW_FINDINGS)
                    if isinstance(i, dict) and "pull_request" not in i)
    out = [(f"#{n}", title) for n, title in issues]
    rows = sorted(proof_rows(repo), key=lambda r: (F_ORDER.index(r[0]), r[1]))
    out += [(name, f"{verdict}: {detail}" if detail else verdict)
            for verdict, name, detail in rows]
    return out


C_PROGS = ".build/bpf-next/tools/testing/selftests/bpf/progs"
NON_TARGETS = "scripts/non-targets.tsv"
BLOCKED = "scripts/translate-blocked.tsv"
SEC_RE = re.compile(r"^SEC\(", re.M)


def first_column(path):
    """The names in column 1 of a tab-separated file (`#` comments and blank
    lines skipped); an empty set when the file does not exist."""
    try:
        text = path.read_text(errors="replace")
    except FileNotFoundError:
        return set()
    names = set()
    for line in text.splitlines():
        name = line.split("\t", 1)[0].strip()
        if name and not name.startswith("#"):
            names.add(name)
    return names


def class_g_instances(repo=None):
    """The untranslated pool as scripts/survey.sh sees it: C programs with no
    progs/<name>.rs, not in scripts/non-targets.tsv nor in
    scripts/translate-blocked.tsv; smallest first, then by name."""
    repo = repo or REPO
    c_dir = repo / C_PROGS
    if not c_dir.is_dir():
        raise RuntimeError(f"no C sources at {c_dir} (a worktree has no .build/)")
    skip = first_column(repo / NON_TARGETS) | first_column(repo / BLOCKED)
    rows = []
    for path in sorted(c_dir.glob("*.c")):
        name = path.stem
        if name in skip or (repo / "progs" / f"{name}.rs").exists():
            continue
        text = path.read_text(errors="replace")
        lines = text.count("\n")
        programs = len(SEC_RE.findall(text))
        failures = sum(1 for line in text.splitlines() if "__failure" in line)
        if programs == 0 and name.startswith("btf__"):
            why = f"{plural(lines, 'line')}, type fixture (batch)"
        else:
            why = (f"{plural(lines, 'line')}, {plural(programs, 'program')}, "
                   f"{plural(failures, 'failure test')}")
        rows.append((lines, name, why))
    return [(name, why) for _, name, why in sorted(rows)]


def not_approved(letter):
    def instances(repo=None):
        raise NotImplementedError(f"class {letter} is not approved yet")
    return instances


def retired(letter, why):
    def instances(repo=None):
        raise NotImplementedError(f"class {letter} is retired ({why})")
    return instances


CLASSES = {c.letter: c for c in [
    # Retired for now: the ranking, class_a_instances(), is kept but not wired.
    Class("A", "Task class A: clean-up that leaves the built object unchanged (#83)",
          ["One pull request per window, with up to 10 of the files listed below; "
           "never a behaviour change.",
           "Done: `scripts/accept.sh <names>` exits 0 AND each `bld/<name>.bpf.o` has the "
           "md5 of its `rust_md5` in `qemu/gate/baseline.tsv`, before and after.",
           "No baseline row changes: an object whose md5 moves is not a clean-up; "
           "undo it or park it."],
          retired("A", "decision 2026-12-25, #126"), object_files, enabled=False,
          multi_pr=False, review="low"),
    Class("B", "Task class B: idiomatic variants (#110)",
          ["One variant per pull request: `progs/idiomatic/<name>.rs`; `progs/<name>.rs` is not "
           "edited; same programs, sections, maps, globals and test tags.",
           "Done: `scripts/accept.sh idiomatic/<name>` exits 0; a prover verdict other than "
           "EQUIV is described, not hidden.",
           "A variant that will not build, load or pass after two attempts is a finding: post "
           "``Finding: `name` `` here (the bare object name; `idiomatic/<name>` is accepted "
           "too) with the smallest reproducer; do not bend it until it passes."],
          class_b_instances, variant_files, enabled=True, multi_pr=True,
          mark_prefix="idiomatic/"),
    Class("C", "Task class C: Verus copies",
          ["(not approved yet)", "(not approved yet)", "(not approved yet)"],
          not_approved("C")),
    Class("D", "Task class D: translint warnings",
          ["One object per pull request.",
           "Done: the listed warnings no longer print for it and `scripts/accept.sh <name>` "
           "exits 0.",
           "A warning that is right as it stands gets a `// translint: allow(class)` line "
           "with the reason; that also counts."],
          class_d_instances, object_files, enabled=True, multi_pr=True, review="low"),
    Class("E", "Task class E: translation repairs",
          ["(not approved yet; the instances live in #89, #69 and #86 for now)",
           "(not approved yet)", "(not approved yet)"],
          not_approved("E")),
    Class("F", "Task class F: findings (diagnose, change nothing)",
          ["No branch, no pull request: investigate one instance and change nothing.",
           "Post the finding with file and line as a comment here that contains "
           "``Finding: `name` ``.",
           "For an instance that is an issue, also post it there and replace that issue's "
           "`review-finding` label by `needs-user`."],
          class_f_instances, None, enabled=True, multi_pr=True),
    Class("G", "Task class G: new translations",
          ["One untranslated object per pull request; `btf__*` type fixtures (marked batch) "
           "go up to 10 to a pull request.",
           "Done: `scripts/accept.sh <names>` exits 0, each new gate row is PASS and no "
           "prover row is INEQUIV; the baselines gain the object's rows and change nowhere "
           "else.",
           "Park instead of adding a build pass, marker, Makefile, generator, non-target, "
           "known-bad or waiver change; name the blocker."],
          class_g_instances, object_files, enabled=True, multi_pr=True),
]}


# --- the checklist ----------------------------------------------------------

def clip(why):
    why = " ".join(str(why).split())
    return why if len(why) <= MAX_WHY else why[:MAX_WHY - 1] + "…"


def parse_body(body):
    """(unticked [(name, why)], ticked [(name, line)], earlier [names]) of a
    parent issue body."""
    unticked, ticked, earlier = [], [], []
    for line in (body or "").replace("\r\n", "\n").splitlines():
        line = line.rstrip()
        m = LINE_RE.match(line)
        if m:
            if m.group(1) == " ":
                unticked.append((m.group(2), m.group(3) or ""))
            else:
                ticked.append((m.group(2), line))
            continue
        m = EARLIER_RE.match(line)
        if m:
            earlier += NAME_RE.findall(m.group(1))
    return unticked, ticked, earlier


class Result:
    def __init__(self, body, open_, ticked, new, newly, warnings):
        self.body, self.open, self.ticked = body, open_, ticked
        self.new, self.newly, self.warnings = new, newly, warnings

    def summary(self, letter):
        return (f"class {letter}: {self.open} open, {self.ticked} ticked, "
                f"{self.new} new, {self.newly} newly ticked")


def reconcile(cls, old_body, computed, merged, marks, limit=DEFAULT_LIMIT,
              max_body=MAX_BODY, keep_ticked=KEEP_TICKED):
    """The new body of CLS's parent issue. OLD_BODY: the current one ("" when
    there is none); COMPUTED: the open instances [(name, why)] in order;
    MERGED: {name: pull number}; MARKS: {name: "parked" | "finding posted"}."""
    old_unticked, old_ticked, earlier = parse_body(old_body)
    ticked_names = {name for name, _ in old_ticked} | set(earlier)
    old_why = dict(old_unticked)
    known = set(old_why) | ticked_names
    computed = [(name, clip(why)) for name, why in dict(computed).items()]
    current = dict(computed)

    def ending(name):
        if name in merged:
            return f"merged #{merged[name]}"
        if name in marks:
            return marks[name]
        if name not in current:
            return "resolved"
        return None

    newly, newly_names = [], set()
    for name in list(old_why) + [n for n, _ in computed]:
        if name in ticked_names or name in newly_names:
            continue
        how = ending(name)
        if how:
            why = old_why.get(name) or current.get(name, "")
            text = f"{why} ({how})" if why else f"({how})"
            newly.append((name, f"- [x] `{name}`: {text}"))
            newly_names.add(name)
    done = newly + [t for t in old_ticked]
    open_ = [(name, why) for name, why in computed
             if name not in ticked_names and name not in newly_names]
    warnings = []

    def render(listed, kept):
        lines = [cls.marker()]
        lines += [f"- {rule}" for rule in cls.rules]
        lines += ["", f"Full rules: docs/agent-task-classes.md, class {cls.letter}.",
                  "", "## Instances", ""]
        lines += [f"- [ ] `{name}`: {why}" if why else f"- [ ] `{name}`"
                  for name, why in open_[:listed]]
        if not open_:
            lines.append("None open.")
        elif len(open_) > listed:
            lines.append(f"… and {len(open_) - listed} more, listed as these are done.")
        if done:
            lines += ["", "## Done", ""]
            lines += [line for _, line in done[:kept]]
            older = sorted(set(earlier) | {name for name, _ in done[kept:]})
            if older:
                lines += ["", "Earlier: " + ", ".join(f"`{n}`" for n in older)]
        return "\n".join(lines) + "\n"

    listed, kept = min(limit, len(open_)), min(keep_ticked, len(done))
    body = render(listed, kept)
    # History goes first: the ticked lines fold into the Earlier line, then
    # the open list gets shorter.
    while len(body) >= max_body and kept > 0:
        kept -= 1
        body = render(listed, kept)
    wanted = listed
    while len(body) >= max_body and listed > 0:
        listed -= 1
        body = render(listed, kept)
    if listed < wanted:
        warnings.append(f"class {cls.letter}: only {listed} of {wanted} instances listed "
                        f"to keep the body under {max_body} characters")
    if len(body) >= max_body:
        warnings.append(f"class {cls.letter}: the body is {len(body)} characters even "
                        f"with no instance listed and every ticked name on the Earlier "
                        f"line (limit {max_body})")
    new = sum(1 for name, _ in open_[:listed] if name not in known)
    total_ticked = len(done) + len(set(earlier) - {name for name, _ in done})
    return Result(body, len(open_), total_ticked, new, len(newly), warnings)


# --- GitHub -----------------------------------------------------------------

def read_created():
    """{class letter: issue number} from the CREATED file (missing: empty;
    unreadable: empty, named on stderr and left as it is; malformed lines
    are ignored)."""
    try:
        text = CREATED.read_text(errors="replace")
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError) as exc:
        print(f"agent-seed: {CREATED} not read, taken as empty: {exc}", file=sys.stderr)
        return {}
    created = {}
    for line in text.splitlines():
        parts = line.strip().split("\t")
        if (len(parts) == 2 and re.fullmatch(r"[A-Z]", parts[0])
                and re.fullmatch(r"[0-9]+", parts[1])):
            created[parts[0]] = int(parts[1])
    return created


def write_created(created):
    """Write {class letter: issue number} as the whole CREATED file (an empty
    file when there is nothing to keep)."""
    CREATED.parent.mkdir(parents=True, exist_ok=True)
    CREATED.write_text("".join(f"{letter}\t{number}\n"
                               for letter, number in sorted(created.items())))


def marker_of(body):
    """(class letter or None, CRLF-normalised BODY) of an issue body."""
    body = (body or "").replace("\r\n", "\n")
    m = MARKER_RE.match(body.split("\n", 1)[0].strip())
    return (m.group(1) if m else None), body


def parent_issues(write=True):
    """{class letter: (number, body)} of the open parent issues (the lowest
    number when two carry one class's marker). A class the listing does not
    show is looked up by the number in CREATED; entries the listing already
    shows, or whose issue is gone, closed or another class's, are dropped
    from the file (only when WRITE)."""
    found = {}
    for issue in sorted((i for i in aq.listed(PARENTS)
                         if isinstance(i, dict) and "pull_request" not in i),
                        key=lambda i: i["number"]):
        letter, body = marker_of(issue.get("body"))
        if letter and letter not in found:
            found[letter] = (issue["number"], body)
    created = read_created()
    keep = {}
    for letter, number in created.items():
        if letter in found:
            continue
        try:
            issue = aq.got(f"repos/{{owner}}/{{repo}}/issues/{number}")
        except RuntimeError as exc:
            # gh ends its stderr with "(HTTP 404)" for a missing issue and
            # "(HTTP 410)" for a deleted one; nr.gh() puts that in the error.
            if "HTTP 404" in str(exc) or "HTTP 410" in str(exc):
                continue
            raise
        mark, body = marker_of(issue.get("body"))
        if issue.get("state") == "open" and "pull_request" not in issue and mark == letter:
            found[letter] = (number, body)
            keep[letter] = number
    if write and keep != created:
        try:
            write_created(keep)
        except OSError as exc:
            print(f"agent-seed: {CREATED} not rewritten: {exc}", file=sys.stderr)
    return found


def merged_pulls(cls, number, names):
    """{name: pull} of NAMES whose files a merged pull request from a branch
    `auto/<NUMBER>-...` changed (the newest such pull wins)."""
    if cls.files is None or number is None or not names:
        return {}
    branch = re.compile(rf"^auto/{number}-")
    by_file = {}
    for name in names:
        for path in cls.files(name):
            by_file.setdefault(path, []).append(name)
    merged = {}
    pulls = [p for p in aq.listed(CLOSED_PULLS) if isinstance(p, dict) and p.get("merged_at")
             and branch.match((p.get("head") or {}).get("ref") or "")]
    for pull in sorted(pulls, key=lambda p: p["number"]):
        path = f"repos/{{owner}}/{{repo}}/pulls/{pull['number']}/files?per_page=100"
        for f in aq.listed(path):
            for name in by_file.get(f.get("filename"), []):
                merged[name] = pull["number"]
    return merged


def comment_marks(number, prefix=""):
    """{name: "parked" | "finding posted"} from the comments on issue NUMBER
    (a later comment overrides an earlier one); a leading PREFIX is dropped
    from each name."""
    if number is None:
        return {}
    marks = {}
    for comment in aq.listed(f"repos/{{owner}}/{{repo}}/issues/{number}/comments?per_page=100"):
        body = (comment.get("body") or "") if isinstance(comment, dict) else ""
        for name in PARKED_RE.findall(body):
            marks[name.removeprefix(prefix)] = "parked"
        for name in FINDING_RE.findall(body):
            marks[name.removeprefix(prefix)] = "finding posted"
    return marks


def same(a, b):
    norm = lambda s: (s or "").replace("\r\n", "\n").rstrip()  # noqa: E731
    return norm(a) == norm(b)


def record_created(letter, out, parents, body):
    """Note in CREATED (and PARENTS) the issue gh's output OUT names as the
    new parent of class LETTER; a failure is a warning only."""
    m = ISSUE_URL_RE.search(out or "")
    if not m:
        print(f"agent-seed: class {letter}: no issue number in {out.strip()!r}; "
              f"not recorded in {CREATED}", file=sys.stderr)
        return
    number = int(m.group(1))
    parents[letter] = (number, body)
    try:
        created = read_created()
        created[letter] = number
        write_created(created)
    except OSError as exc:
        print(f"agent-seed: class {letter}: #{number} not recorded: {exc}", file=sys.stderr)


def seed(cls, parents, args):
    """Reconcile and write CLS's parent issue; returns 0 or 1."""
    computed = cls.instances()
    number, old = parents.get(cls.letter, (None, ""))
    names = [n for n, _ in parse_body(old)[0]] + [n for n, _ in computed]
    merged = merged_pulls(cls, number, list(dict.fromkeys(names)))
    marks = comment_marks(number, cls.mark_prefix)
    result = reconcile(cls, old, computed, merged, marks, args.limit)
    for warning in result.warnings:
        print(f"agent-seed: {warning}", file=sys.stderr)
    tag = f"class {cls.letter}: "
    if number is None:
        labels = ", ".join(cls.labels())
        if args.dry_run:
            print(f"{tag}would create an issue \"{cls.title}\" (labels {labels})")
        else:
            flags = [arg for label in cls.labels() for arg in ("--label", label)]
            out = nr.post(["issue", "create", *flags, "--title", cls.title], result.body, False)
            print(f"{tag}created {out.strip()} (labels {labels})")
            record_created(cls.letter, out, parents, result.body)
    elif same(old, result.body):
        print(f"{tag}#{number} unchanged")
    elif args.dry_run:
        print(f"{tag}would edit #{number}")
    else:
        nr.post(["issue", "edit", str(number)], result.body, False)
        print(f"{tag}edited #{number}")
    print(result.summary(cls.letter))
    if args.verbose:
        print("".join("    " + line + "\n" for line in result.body.splitlines()), end="")
    return 0


def letters(text):
    out = [w.strip().upper() for w in text.split(",") if w.strip()]
    unknown = [w for w in out if w not in CLASSES]
    if unknown or not out:
        raise argparse.ArgumentTypeError(
            f"unknown class {', '.join(unknown) or '(none)'}; known: {', '.join(CLASSES)}")
    return list(dict.fromkeys(out))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dry-run", action="store_true",
                    help="read, but write nothing: print what would be created or edited")
    ap.add_argument("--verbose", action="store_true", help="also print each new body")
    ap.add_argument("--class", dest="classes", type=letters, metavar="B,D,F,G",
                    help="the classes to seed (default: every enabled one)")
    ap.add_argument("--limit", type=int, default=DEFAULT_LIMIT, metavar="N",
                    help=f"unticked instances listed per class (default {DEFAULT_LIMIT})")
    args = ap.parse_args(argv)
    if args.limit < 0:
        ap.error("--limit must not be negative")
    chosen = args.classes or [c.letter for c in CLASSES.values() if c.enabled]
    try:
        parents = parent_issues(write=not args.dry_run)
    except (RuntimeError, ValueError, KeyError, TypeError) as exc:
        print(f"agent-seed: {exc}", file=sys.stderr)
        return 1
    status = 0
    for letter in chosen:
        try:
            status |= seed(CLASSES[letter], parents, args)
        except NotImplementedError as exc:
            print(f"agent-seed: {exc}", file=sys.stderr)
            status = 1
        except (RuntimeError, ValueError, KeyError, TypeError, OSError,
                subprocess.SubprocessError) as exc:
            print(f"agent-seed: class {letter} skipped: {exc}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
