#!/usr/bin/env python3
"""The two checks `make verus-<n>` runs around the Verus proof of the copy
verus/<n>.rs (docs/verus-feasibility.md).

  verus_same_code.py [--objdump LLVM_OBJDUMP] COPY.bpf.o GATED.bpf.o
      The copy's BPF build must have the same code as the gated translation:
      per section `llvm-objdump -d --no-show-raw-insn` prints, the
      instruction text (labels included) must be identical. Prints the first
      difference and exits 1 otherwise.

  verus_same_code.py --lint FILE...
      The trust surface: `assume(`, `admit(` and `external_body` (as in
      #[verifier::external_body] or its cfg_attr form) are allowed only in
      verus/specs.rs and inside a function that has a
      `// VERUS_TRUSTED: <reason>` line directly above it (above its
      attributes). Prints the count of trusted wrappers per file; exits 1 on
      any finding.
"""
import argparse
from pathlib import Path
import re
import subprocess
import sys

SPECS = 'specs.rs'
UNTRUSTED = [(re.compile(r'\bassume\s*\('), 'assume('),
             (re.compile(r'\badmit\s*\('), 'admit('),
             (re.compile(r'\bexternal_body\b'), 'external_body')]
MARKER = re.compile(r'^\s*//\s*VERUS_TRUSTED:(.*)$')
FN = re.compile(r'^\s*(pub(\([^)]*\))?\s+)?'
                r'((const|async|unsafe|default|extern(\s+"[^"]*")?)\s+)*fn\s+\w+')
INSN = re.compile(r'^\s*\d+:')
RAW_STR = re.compile(r'(b?r)(#*)"')
CHAR_LIT = re.compile(r"'(\\.[^']*|[^'\\])'")


# ------------------------------------------------------------ same code

def sections(disassembly):
    """{section: [line, ...]} of `llvm-objdump -d --no-show-raw-insn` output,
    in order; the header naming the file and blank lines are left out."""
    out, current = {}, None
    for line in disassembly.splitlines():
        m = re.match(r'^Disassembly of section (.*):$', line)
        if m:
            current = out.setdefault(m[1], [])
            continue
        if current is None or not line.strip():
            continue
        current.append(line.rstrip())
    return out


def first_difference(copy, gated):
    """None when the two disassemblies have the same code, else a message
    naming the first difference."""
    a, b = sections(copy), sections(gated)
    if not a and not b:
        return 'no code section in either object'
    if list(a) != list(b):
        return f'sections differ: copy {list(a)}, gated {list(b)}'
    for name in a:
        la, lb = a[name], b[name]
        for i in range(max(len(la), len(lb))):
            x = la[i] if i < len(la) else '<end of section>'
            y = lb[i] if i < len(lb) else '<end of section>'
            if x != y:
                return (f'section {name}, line {i + 1}:\n'
                        f'  copy:  {x.strip()}\n  gated: {y.strip()}')
    return None


def disassemble(objdump, path):
    return subprocess.run([objdump, '-d', '--no-show-raw-insn', path], check=True,
                          capture_output=True, text=True).stdout


def same_code(objdump, copy, gated):
    diff = first_difference(disassemble(objdump, copy), disassemble(objdump, gated))
    if diff:
        print(f'[verus] {copy} and {gated} differ: {diff}', file=sys.stderr)
        return 1
    secs = sections(disassemble(objdump, gated))
    n = sum(1 for lines in secs.values() for line in lines if INSN.match(line))
    print(f'[verus] same code: {len(secs)} section(s), {n} instruction(s) as in {gated}')
    return 0


# ------------------------------------------------------------ trust lint

def code_lines(text):
    """The source's lines with comments removed and string/char literal
    contents blanked (quotes kept), line for line."""
    out, i, n = [], 0, len(text)
    buf, state, depth, hashes = [], 'code', 0, 0
    while i < n:
        c = text[i]
        if c == '\n':
            out.append(''.join(buf))
            buf = []
            if state == 'line':
                state = 'code'
            i += 1
            continue
        if state == 'line':
            i += 1
        elif state == 'block':
            if text.startswith('*/', i):
                depth -= 1
                state = 'code' if depth == 0 else 'block'
                i += 2
            elif text.startswith('/*', i):
                depth += 1
                i += 2
            else:
                i += 1
        elif state == 'str':
            if c == '\\' and not hashes and text[i + 1:i + 2] not in ('', '\n'):
                buf.append('  ')
                i += 2
            elif c == '"' and text.startswith('#' * hashes, i + 1):
                buf.append('"' + '#' * hashes)
                state = 'code'
                i += 1 + hashes
            else:
                buf.append(' ')
                i += 1
        elif text.startswith('//', i):
            state = 'line'
            i += 2
        elif text.startswith('/*', i):
            state, depth = 'block', 1
            i += 2
        else:
            m = RAW_STR.match(text, i)
            if c == '"' or (m and (i == 0 or not re.match(r'\w', text[i - 1]))):
                hashes = len(m[2]) if c != '"' else 0
                opener = m[0] if c != '"' else '"'
                buf.append(opener)
                state = 'str'
                i += len(opener)
                continue
            lit = CHAR_LIT.match(text, i)
            if c == "'" and lit:
                buf.append("'" + ' ' * (len(lit[0]) - 2) + "'")
                i += len(lit[0])
                continue
            buf.append(c)
            i += 1
    out.append(''.join(buf))
    return out


def attribute_starts(code):
    """{line: first line of its attribute} for every line inside an outer
    attribute `#[...]`, which may span lines."""
    starts, i = {}, 0
    while i < len(code):
        if code[i].lstrip().startswith('#['):
            depth, j = 0, i
            while j < len(code):
                depth += code[j].count('[') - code[j].count(']')
                starts[j] = i
                if depth <= 0:
                    break
                j += 1
            i = j + 1
        else:
            i += 1
    return starts


def function_end(code, line):
    """The last line of the function whose signature starts at `line`."""
    depth, opened = 0, False
    for j in range(line, len(code)):
        for c in code[j]:
            if c == '{':
                depth, opened = depth + 1, True
            elif c == '}':
                depth -= 1
            elif c == ';' and not opened:
                return j
            if opened and depth == 0:
                return j
    return len(code) - 1


def lint(path, text):
    """(findings, trusted wrapper count) of one Verus copy."""
    raw = text.splitlines()
    code = code_lines(text)
    attrs = attribute_starts(code)
    findings, trusted, marked = [], [], set()
    for i, line in enumerate(code):
        if not FN.match(line) or i in attrs:
            continue
        start = i
        while start - 1 in attrs:
            start = attrs[start - 1]
        m = MARKER.match(raw[start - 1]) if start > 0 else None
        if m:
            marked.add(start - 1)
            if not m[1].strip():
                findings.append(f'{path}:{start}: VERUS_TRUSTED needs a reason')
            trusted.append((start, function_end(code, i)))
    for i, line in enumerate(raw):
        if MARKER.match(line) and i not in marked:
            findings.append(f'{path}:{i + 1}: VERUS_TRUSTED is not directly above a function')
    for i, line in enumerate(code):
        if any(a <= i <= b for a, b in trusted):
            continue
        for pattern, what in UNTRUSTED:
            if pattern.search(line):
                findings.append(f'{path}:{i + 1}: {what} outside a VERUS_TRUSTED function '
                                f'(and outside verus/{SPECS})')
    return findings, len(trusted)


def lint_files(paths):
    status = 0
    for path in paths:
        if Path(path).name == SPECS:
            print(f'[verus] {path}: the shared trusted specifications, not linted')
            continue
        findings, n = lint(path, Path(path).read_text())
        for f in findings:
            print(f, file=sys.stderr)
        status |= bool(findings)
        print(f'[verus] {path}: {n} trusted wrapper(s)')
    return status


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--lint', action='store_true', help='lint the given Verus copies')
    ap.add_argument('--objdump', default='llvm-objdump')
    ap.add_argument('files', nargs='+')
    args = ap.parse_args(argv)
    if args.lint:
        return lint_files(args.files)
    if len(args.files) != 2:
        ap.error('expected COPY.bpf.o GATED.bpf.o')
    return same_code(args.objdump, *args.files)


if __name__ == '__main__':
    sys.exit(main())
