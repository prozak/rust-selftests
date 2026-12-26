#!/usr/bin/env python3
"""Translation linter: mechanical checks for the divergence classes the Z3
equivalence prover has caught in real translations (equiv/README.md's
"true findings"). Advisory WARN/NOTE lines plus hard ERRORs; exit 1 iff
any ERROR.

Classes checked (suppress per file with `// translint: allow(<class>)`, or
one program's findings with `// translint: allow(<class>:<program>)`):

  program-set    [ERROR] the compiled objects must define the same set of
                 programs (GLOBAL FUNC symbols outside .text, i.e. every
                 SEC()'d entry point). A program the C object has and the
                 translation lacks is missing from the skeleton, so the
                 prog_test does not even compile; an extra one changes what
                 the loader loads. Global subprograms in .text are not
                 compared (the translation may inline them).
  global-set     [WARN]  the compiled objects must define the same global
                 data symbols (GLOBAL or WEAK OBJECT, defined, not hidden:
                 a C `__hidden` global is a private static in Rust). A C
                 global the translation lacks is to become an ERROR (issue
                 #70; WARN until the corpus hits listed there are fixed,
                 GLOBAL_SET_MISSING_LEVEL): the internalize pass keeps only
                 the C object's global names, so a license spelled
                 `_license` where the C says `LICENSE` is dropped and the
                 object loads as non-GPL. An extra Rust global is a WARN
                 (the skeleton gets a member the C object has not). A
                 shared name is compared for section only when the C has
                 it in `license` (same level as a missing one: a license
                 in .data loads as non-GPL); where any other shared name
                 sits is left to private-layout and maps-sections.
  test-tags      [ERROR] the C object's test_loader decl tags (__failure /
                 __msg / ...) must be mirrored by a test_tags! declaration,
                 which scripts/btf_test_tags.py appends to the built object.
                 A message may relax ONLY register/stack-slot/insn-index
                 tokens, via the matcher's own {{regex}} brackets, and name
                 the translation's source file where the C names its own
                 ("<func> @ verifier_cfg.rs"); anything else diverging from
                 the C tag is an error.
  decl-tags      [ERROR] the C object's other BTF decl tags must be on the
                 same declaration in the Rust object: `contains:` (the
                 node type of a bpf_rb_root / bpf_list_head) and
                 `exception_callback:` change what the kernel accepts, so a
                 missing one is an ERROR; `arg:*` and free-form tags are a
                 WARN. Rust emits them with rust-bpf's #[btf_tag].
  naked-verbatim [ERROR] a `// BPF_NAKED:` function (raw asm carried over
                 from a `__naked` C program, scripts/naked_abi.py) must
                 compile to the C object's instruction stream in the C
                 object's section: the same bytes, with relocations
                 against the same symbols (scripts/naked_verbatim.py).
  private-layout [ERROR] a C `private(X)` section (`.data.X` / `.bss.X`,
                 __hidden statics) must hold the same variables at the same
                 offsets in the Rust object. The verifier names a lock by
                 its offset ("bpf_spin_lock at off=32 must be held") and
                 the proof compares the offsets the programs use.
                 scripts/private_sections.py copies the C object's layout
                 (clang's first-use order, not the declaration order), so
                 a difference means a static is missing, has another size
                 or alignment, or the C object changed.
  kconfig        [ERROR] the C object's `.kconfig` externs (`extern int
                 CONFIG_X __kconfig;`, filled by libbpf from the running
                 kernel's config) must be declared by the translation too,
                 with the same type and weakness: `// BTF_KCONFIG: NAME`
                 on a Rust extern static (scripts/ksym_vars.py). A
                 translation that declares none while the C object does
                 is a WARN: it stands in with a hardcoded value, which is
                 right for at most one kernel config.
  maps-sections  [ERROR] the built object must have one ELF section per map
                 section name (`.maps`, `.maps.*`). rustc puts an immutable
                 `static` map with #[link_section = ".maps"] into a second,
                 read-only `.maps` (flags A) beside the writable one (WA);
                 libbpf's linker (bpftool gen object) takes the first section
                 of that name, fails with "failed to find symbol for variable
                 '<map>'", and the skeleton, and so the test consumer, is
                 quietly lost. Make the map `static mut`, use `addr_of!(map)`.
  printk-count   [ERROR] C and Rust must have the same number of trace-log
                 call sites (bpf_printk / log_err / bpf_trace_printk):
                 dropped logging was 62 real INEQUIV sites.
  bool-global    [ERROR] `static mut x: bool` — clang compiles `if (_Bool)`
                 as `jne 0` at some sites and `jne 1` at others, even
                 within one file. Store u8 and mirror each site's compare
                 (disassemble the C object to pick it).
  bool-kfunc     [ERROR] `extern "C" { fn kfunc(..) -> bool; }`: rustc
                 trusts the whole register (`if w0 == 0`), clang tests the
                 low bit (`w0 &= 1`) wherever it branches on a `bool`
                 kfunc result. Declare it `-> u8` and mirror each site:
                 `& 1` where the C object masks, `!= 0` where it does not.
  big-hex        [WARN]  hex literal that doesn't fit in i32: in C it types
                 as UNSIGNED int and arithmetic wraps at 32 bits before
                 widening (0xabcd1234 + cnt class). Mirror with u32
                 wrapping ops.
  padding        [WARN]  #[repr(C)] struct with implicit padding: C's `= {}`
                 zeroes padding, a Rust literal doesn't — make padding an
                 explicit `_pad: [u8; N]` field if the struct reaches a map
                 or trace observable.
  packed         [WARN]  #[repr(packed)] / packed(N) struct/union whose
                 layout differs from the same-named type in the C object's
                 BTF: `packed` where the C struct has padding changes its
                 size and member offsets, so a map value or kernel struct is
                 read at the wrong place. A NOTE when a bare `packed` changes
                 no size or offset (neither layout needs packing: it only
                 lowers the alignment to 1), or when the type is not in the
                 Rust object's BTF. `#[btf]` types are not compared. Each
                 message opens with the type name: allow(packed:<type>).
  zero-init      [WARN]  the C object zeroes bytes of a stack buffer before a
                 helper writes into it (`char buf[16] = {};`) and no call of
                 the Rust object's function does. A helper that fails, or
                 fills less than the buffer, may leave the rest as it was, so
                 the two programs can then read different bytes. The other
                 way round is a NOTE: dead stores the C has not (issue #2),
                 use MaybeUninit. Read from the instructions in one linear
                 pass, byte by byte, per function of both objects (matched by
                 demangled name). Call sites are not paired by order. A
                 helper is not compared in a function where the two sides
                 call it a different number of times, or where one site is
                 unknown: no constant size at a known stack offset, or a
                 value the pass does not know stored in the buffer. Each
                 message opens with the function name:
                 allow(zero-init:<program>).
  core-field     [WARN]  the C object finds a field of a kernel struct by name
                 (a CO-RE field byte-offset relocation) and no field
                 relocation of the Rust object, in any section and at any
                 place of its path, names that member of that struct: the
                 Rust may read it at a fixed offset, which is wrong on a
                 kernel with another layout (issue #213). The same name in
                 another struct does not count (the message lists them),
                 unless the member before it on the path is the same too (a
                 stand-in for C's anonymous struct, `icsk_ack.pending`). In
                 a path that enters a UAPI struct the member to name is the
                 last one a non-UAPI struct owns. Not reported
                 (CORE_FIELD_ALLOWANCES): fields whose root is a UAPI struct,
                 context structs (a program's first parameter if it is a
                 `bpf_iter__*` or UAPI struct, and the two of
                 CORE_FIELD_CONTEXT), bitfields, an access at byte 0 of its
                 root both in the C object and in the pinned kernel's BTF
                 (VMLINUX_BTF; without that file the C object's offset alone
                 decides, and a NOTE at the end says so), bpf_iter_meta, and
                 the structs of CORE_FIELD_OWNED. One finding per C section,
                 each opening with its name: allow(core-field:<section>).
  ptr-scaling    [NOTE]  C source does pointer arithmetic with sizeof or
                 `ptr += n`: remember C scales by the ELEMENT size
                 (`tuple + sizeof *tuple` = +1296 bytes, `sk += 1` = +80).
  narrow-cast    [NOTE]  helper-returned pointer cast to a width — check it
                 matches the C pointee type (a u32 store through C's
                 __u64* left residue in a map value).
  variant-pair   [ERROR] an idiomatic variant progs/idiomatic/<n>.rs
                 (TRANSLATING.md) needs the first translation progs/<n>.rs.

A name `idiomatic/<n>` lints the variant progs/idiomatic/<n>.rs and its
object bld/idiomatic/<n>.bpf.o against the C source and object of <n>, with
every class on. Without names: every translation, then every variant.
"""
import functools
import os
import re
import struct
import sys
from collections import namedtuple

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "equiv"))
import paths  # noqa: E402

# The C side is the QEMU flavor: the kernel worktree pinned by kernel-commit
# and the objects built from it.
C_PROGS = os.path.join(paths.SELFTESTS_SRC, "progs")
C_OBJ_DIR = paths.SELFTESTS_OUTPUT

sys.path.insert(0, os.path.join(REPO, "scripts"))
from bpfelf import BpfElf, SHF_EXECINSTR, STT_FUNC, normalize_name
from bpfcore import (COMPOSITE, FIELD_RELOS, K_ARRAY, K_FUNC, K_PTR,
                     MODIFIERS, R_FIELD_BYTE_OFFSET, Btf, CoreError,
                     core_relo_records, essential_name, load_kernel_btf, parse_spec)
import btf_test_tags
import guard
import naked_verbatim


# A name's files. The Rust side is progs/<name>.rs and bld/<name>.bpf.o, an
# idiomatic variant's (`idiomatic/<n>`) included; the C side is the C name's.
def c_name(name):
    return guard.split_name(name, REPO)[1]


def rust_source(name):
    return os.path.join(REPO, "progs", f"{name}.rs")


def rust_object(name):
    return os.path.join(REPO, "bld", f"{name}.bpf.o")


def c_source(name):
    return os.path.join(C_PROGS, f"{c_name(name)}.c")


def c_object(name):
    return os.path.join(C_OBJ_DIR, f"{c_name(name)}.bpf.o")


def check_variant_pair(name):
    """A variant stands beside the first translation of its C program."""
    first = c_name(name)
    if first != name and not os.path.exists(rust_source(first)):
        yield ("ERROR", f"{name} is an idiomatic variant of {first}, but "
                        f"progs/{first}.rs does not exist: the first translation "
                        f"comes first")


def corpus_names():
    """Every translation in progs/, then every variant in progs/idiomatic/."""
    vdir = os.path.join(REPO, "progs", guard.VARIANT_DIR)
    return (sorted(f[:-3] for f in os.listdir(os.path.join(REPO, "progs"))
                   if f.endswith(".rs"))
            + sorted(f"{guard.VARIANT_DIR}/{f[:-3]}"
                     for f in (os.listdir(vdir) if os.path.isdir(vdir) else [])
                     if f.endswith(".rs")))

SIZES = {"u8": 1, "i8": 1, "u16": 2, "i16": 2, "u32": 4, "i32": 4,
         "u64": 8, "i64": 8, "usize": 8, "isize": 8, "bool": 1, "f32": 4,
         "f64": 8}


def field_size_align(ty):
    ty = ty.strip()
    m = re.fullmatch(r"\[([a-z0-9]+);\s*(\d+)\]", ty)
    if m and m.group(1) in SIZES:
        s = SIZES[m.group(1)]
        return s * int(m.group(2)), s
    if ty in SIZES:
        return SIZES[ty], SIZES[ty]
    if ty.startswith(("*const", "*mut")):
        return 8, 8
    return None, None


def check_padding(src):
    """Yield (struct name, offset, pad bytes) for repr(C) structs with
    implicit padding between sized fields."""
    for m in re.finditer(
            r"#\[repr\(C(?:,\s*packed)?\)\]\s*(?:pub\s+)?struct\s+(\w+)\s*\{([^}]*)\}",
            src, re.DOTALL):
        if "packed" in m.group(0).split("]")[0]:
            continue
        name, body = m.group(1), m.group(2)
        off, maxal, unknown = 0, 1, False
        pads = []
        for fm in re.finditer(r"(?:pub\s+)?(\w+)\s*:\s*([^,\n]+),?", body):
            fname, ty = fm.group(1), fm.group(2)
            size, al = field_size_align(ty)
            if size is None:
                unknown = True
                break
            if off % al:
                if not fname.startswith("_pad"):
                    pads.append((name, off, al - off % al, fname))
                off += al - off % al
            off += size
            maxal = max(maxal, al)
        if not unknown and off % maxal:
            pads.append((name, off, maxal - off % maxal, "<tail>"))
        for p in pads:
            yield p


# The attributes before a `#[repr(...)]`, the repr, any further attributes
# (#[derive(..)], #[btf], #[allow(..)]), visibility, then the struct/union
# keyword and name.
PACKED_TYPE = re.compile(
    r"((?:#\[(?:[^\[\]]|\[[^\]]*\])*\]\s*)*)"
    r"#\[\s*repr\s*\(([^()\]]*(?:\([^()]*\)[^()\]]*)*)\)\s*\]"
    r"((?:\s*#\[(?:[^\[\]]|\[[^\]]*\])*\])*)"
    r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?(struct|union)\s+(\w+)")

# rust-bpf's `#[btf]` / `#[btf(flavor = ..)]` (also as `btf_macros::btf`),
# not `#[btf_tag]`
BTF_ATTR = re.compile(r"#\[\s*(?:\w+\s*::\s*)*btf\s*[(\]]")


def packed_types(src):
    """[(kind, name, N)] of the structs/unions the (comment-stripped) source
    declares `#[repr(packed)]` (N = 1) or `packed(N)`. `#[btf]` types are
    skipped: partial CO-RE views of kernel structs, relocated at load, whose
    layout is not the C object's."""
    out = []
    for m in PACKED_TYPE.finditer(src):
        attrs = m.group(1) + m.group(3)
        reprs = [m.group(2)] + re.findall(
            r"#\[\s*repr\s*\(([^\]]*)\)\s*\]", attrs)
        packs = [p for r in reprs
                 for p in re.findall(r"\bpacked\b(?:\s*\(\s*(\d+)\s*\))?", r)]
        if packs and not BTF_ATTR.search(attrs):
            out.append((m.group(4), m.group(5),
                        min(int(p or 1) for p in packs)))
    return out


BTF_KIND_NAMES = {4: "struct", 5: "union"}


def btf_align(btf, tid, depth=0):
    """A BTF type's natural alignment: what C gives it unpacked."""
    t = btf.types.get(tid)
    if t is None or depth > 32:
        return 1
    if t.kind == 1:                       # INT: __int128 aligns to 16
        return max(1, min(t.size, 16))
    if t.kind in (6, 16, 19):             # ENUM, FLOAT, ENUM64
        return max(1, min(t.size, 8))
    if t.kind == 2:                       # PTR
        return 8
    if t.kind == 3:                       # ARRAY
        return btf_align(btf, t.array[0], depth + 1)
    if t.kind in (4, 5):
        return max((btf_align(btf, mb.type, depth + 1) for mb in t.members),
                   default=1)
    if t.kind in (8, 9, 10, 11, 18):      # TYPEDEF, VOLATILE, CONST, RESTRICT, TYPE_TAG
        return btf_align(btf, t.type, depth + 1)
    return 1


def is_bitfield(btf, mb):
    if mb.bitfield_size or mb.bit_offset % 8:
        return True
    t = btf.resolve(mb.type)
    return t.kind == 1 and t.int_bits != 8 * t.size


def struct_layouts(obj_path, names):
    """name -> [(kind, byte size, ((member, bit offset), ...), natural)]
    for each struct/union of a compiled object's BTF named in `names`
    (BTF may hold several of one name). `natural`: nothing in the layout
    needs packing (every member at a multiple of its alignment, the size a
    multiple of the largest). None when the object can't be read."""
    if not os.path.exists(obj_path):
        return None
    try:
        btf = Btf(BpfElf(obj_path).section_by_name(".BTF").data)
    except Exception:
        return None
    names = set(names)
    out = {}
    for t in btf.types.values():
        if t.kind not in BTF_KIND_NAMES or t.name not in names:
            continue
        natural, maxal = True, 1
        for mb in t.members:
            al = btf_align(btf, mb.type)
            maxal = max(maxal, al)
            if not is_bitfield(btf, mb) and (mb.bit_offset // 8) % al:
                natural = False
        if t.size % maxal:
            natural = False
        out.setdefault(t.name, []).append(
            (BTF_KIND_NAMES[t.kind], t.size,
             tuple((mb.name, mb.bit_offset) for mb in t.members), natural))
    return out


def layout_diffs(rust, c):
    """What differs between a Rust and a C layout (kind, size, the offsets
    of the named members both have), as short phrases."""
    out = []
    if rust[0] != c[0]:
        out.append(f"kind {rust[0]}, C {c[0]}")
    if rust[1] != c[1]:
        out.append(f"size {rust[1]}, C {c[1]}")
    c_off = {n: off for n, off in c[2] if n}
    moved = [(n, off, c_off[n]) for n, off in rust[2]
             if n and n in c_off and c_off[n] != off]
    for n, off, coff in moved[:4]:
        if off % 8 or coff % 8:
            out.append(f"member '{n}' at bit {off}, C {coff}")
        else:
            out.append(f"member '{n}' at byte {off // 8}, C {coff // 8}")
    if len(moved) > 4:
        out.append("...")
    return out


def compare_packed(name, c_layouts, rust_layouts, kind="struct", pack=1):
    """(level, text) findings for one repr(packed(pack)) type: its layout(s)
    in the Rust object against the same-named type(s) in the C object. Each
    text opens with `name:` so `allow(packed:<name>)` silences one type."""
    if not c_layouts:
        return []                         # a Rust-only helper type
    repr_ = "repr(packed)" if pack == 1 else f"repr(packed({pack}))"
    if not rust_layouts:
        return [("NOTE", f"{name}: {kind}, {repr_}, but not in the Rust "
                         f"object's BTF — not compared with the C struct")]
    out = []
    for rust in rust_layouts:
        matched = [c for c in c_layouts if not layout_diffs(rust, c)]
        if not matched:
            same_kind = [c for c in c_layouts if c[0] == rust[0]]
            c = (same_kind or c_layouts)[0]
            msg = (f"{name}: {kind}, {repr_} layout differs from the C "
                   f"{c[0]}: {'; '.join(layout_diffs(rust, c))}")
            level = "WARN"
        elif pack == 1 and rust[3] and all(c[3] for c in matched):
            msg = (f"{name}: {kind}, repr(packed) changes no size or offset "
                   f"(the C layout needs no packing) — it only lowers the "
                   f"alignment to 1; drop it unless the C declaration is "
                   f"packed")
            level = "NOTE"
        else:
            # the C struct is packed too, the Rust members differ from the
            # C ones, or packed(N > 1) caps the alignment at N, not 1
            continue
        if (level, msg) not in out:
            out.append((level, msg))
    return out


def check_packed(name, rs):
    types = packed_types(rs)
    if not types:
        return []
    c_obj = c_object(name)
    if os.path.exists(c_obj + ".corig"):
        c_obj = c_obj + ".corig"
    names = {n for _k, n, _p in types}
    want = struct_layouts(c_obj, names)
    got = struct_layouts(rust_object(name), names)
    if want is None or got is None:
        return []
    out, seen = [], set()
    for kind, n, pack in types:
        if n in seen:
            continue
        seen.add(n)
        out += compare_packed(n, want.get(n), got.get(n), kind, pack)
    return out


# Helpers that write into a caller's buffer of a caller-given size: id ->
# (name, pointer argument, size argument), arguments counted from 1. Derived
# by hand from kernel 7a632bb2cc8f (kernel-commit): every bpf_func_proto in
# kernel/ and net/ with an `.argN_type` of ARG_PTR_TO_UNINIT_MEM, or of
# ARG_PTR_TO_MEM[_OR_NULL] | MEM_UNINIT, whose next argument is ARG_MEM_SIZE or
# ARG_MEM_SIZE_OR_ZERO (ARG_CONST_SIZE* in older kernels); ids from FN() in
# include/uapi/linux/bpf.h. Protos that differ per program type share the id
# (get_stack, getsockopt, skb_load_bytes; probe_read[_str] are the _compat
# protos). Out of scope, having no size argument: fixed-size outputs
# (ARG_PTR_TO_FIXED_SIZE_MEM: strtol, strtoul, kallsyms_lookup_name,
# get_func_arg, get_func_ret), map values (map_pop_elem, map_peek_elem) and
# dynptrs (ringbuf_reserve_dynptr, dynptr_from_mem's fourth argument).
UNINIT_MEM_HELPERS = {
    4: ("bpf_probe_read", 1, 2),
    16: ("bpf_get_current_comm", 1, 2),
    20: ("bpf_skb_get_tunnel_key", 2, 3),
    26: ("bpf_skb_load_bytes", 3, 4),
    29: ("bpf_skb_get_tunnel_opt", 2, 3),
    45: ("bpf_probe_read_str", 1, 2),
    55: ("bpf_perf_event_read_value", 3, 4),
    56: ("bpf_perf_prog_read_value", 2, 3),
    57: ("bpf_getsockopt", 4, 5),
    66: ("bpf_skb_get_xfrm_state", 3, 4),
    67: ("bpf_get_stack", 2, 3),
    68: ("bpf_skb_load_bytes_relative", 3, 4),
    101: ("bpf_sysctl_get_name", 2, 3),
    102: ("bpf_sysctl_get_current_value", 2, 3),
    103: ("bpf_sysctl_get_new_value", 2, 3),
    112: ("bpf_probe_read_user", 1, 2),
    113: ("bpf_probe_read_kernel", 1, 2),
    114: ("bpf_probe_read_user_str", 1, 2),
    115: ("bpf_probe_read_kernel_str", 1, 2),
    119: ("bpf_read_branch_records", 2, 3),
    120: ("bpf_get_ns_current_pid_tgid", 3, 4),
    141: ("bpf_get_task_stack", 2, 3),
    147: ("bpf_d_path", 2, 3),
    148: ("bpf_copy_from_user", 1, 2),
    149: ("bpf_snprintf_btf", 1, 2),
    161: ("bpf_ima_inode_hash", 2, 3),
    165: ("bpf_snprintf", 1, 2),
    176: ("bpf_get_branch_snapshot", 1, 2),
    189: ("bpf_xdp_load_bytes", 3, 4),
    191: ("bpf_copy_from_user_task", 1, 2),
    193: ("bpf_ima_file_hash", 2, 3),
    197: ("bpf_dynptr_from_mem", 1, 2),
    201: ("bpf_dynptr_read", 1, 2),
}

STORE_WIDTH = {0x00: 4, 0x08: 2, 0x10: 1, 0x18: 8}      # BPF_W, H, B, DW


def jump_targets(code):
    """Indexes the jumps of decoded instructions go to."""
    out, i = set(), 0
    while i < len(code):
        op, _dst, _src, off, imm = code[i]
        if op == 0x06:                                  # gotol
            out.add(i + 1 + imm)
        elif op & 7 in (5, 6) and op & 0xF0 not in (0x80, 0x90):
            out.add(i + 1 + off)                        # not call, not exit
        i += 2 if op == 0x18 else 1
    return out


def output_buffer_sites(insns, relocated):
    """[(helper id, size, state, zero offsets)] of a function's calls to the
    helpers in UNINIT_MEM_HELPERS, in instruction order. `insns` is its
    bytecode, `relocated` the indexes of the instructions that carry a
    relocation. The zero offsets are the bytes of the stack buffer, counted
    from its start, that the stores before the call left zero; the state
    says how many: `zeroed` (all), `partly` or `not`. (id, None, 'unknown',
    empty) when the buffer is not at a known stack offset, its size not a
    known constant, or a value the pass does not know was stored in it.

    One linear pass, no path analysis: registers are forgotten at a jump
    target, the stack is not. A stack pointer that was in a register then, or
    that was stored to memory, may be in any untracked register afterwards,
    so from there on a store through one makes the whole stack unknown."""
    code = [(op, regs & 0xF, regs >> 4, off, imm)
            for op, regs, off, imm in struct.iter_unpack("<BBhi", insns)]
    targets = jump_targets(code)
    fp = {10: ("fp", 0)}
    regs = dict(fp)                # register -> ("const", n) or ("fp", offset)
    stack = {}                     # stack offset -> "zero", "nonzero", "unknown"
    default = "nonzero"            # of the bytes not in `stack`: never stored
    fp_escaped = False             # an untracked register may point to the stack
    sites = []
    i = 0
    while i < len(code):
        op, dst, src, off, imm = code[i]
        if i in targets:
            fp_escaped |= any(v[0] == "fp" for r, v in regs.items() if r != 10)
            regs = dict(fp)
        cls, mode = op & 7, op & 0xE0
        if op == 0x85 or op == 0x8D:                    # call, callx
            if op == 0x85 and src == 0 and i not in relocated \
                    and imm in UNINIT_MEM_HELPERS:
                _name, ptr_arg, size_arg = UNINIT_MEM_HELPERS[imm]
                ptr, size = regs.get(ptr_arg), regs.get(size_arg)
                # a buffer that runs past the frame's top is no buffer
                if ptr and size and ptr[0] == "fp" and size[0] == "const" \
                        and 0 < size[1] <= -ptr[1]:
                    held = [stack.get(ptr[1] + k, default)
                            for k in range(size[1])]
                else:
                    held = ["unknown"]
                if "unknown" in held:
                    sites.append((imm, None, "unknown", frozenset()))
                else:
                    zero = frozenset(k for k, byte in enumerate(held)
                                     if byte == "zero")
                    sites.append((imm, size[1],
                                  "zeroed" if len(zero) == size[1]
                                  else "partly" if zero else "not", zero))
            for r in range(6):
                regs.pop(r, None)
        elif cls in (2, 3):                             # ST, STX
            load_acquire = cls == 3 and mode == 0xC0 and imm == 0x100
            base = regs.get(dst)
            value = ("const", imm) if cls == 2 else regs.get(src)
            if load_acquire:
                pass                                    # stores nothing
            elif base and base[0] == "fp":
                for k in range(STORE_WIDTH[op & 0x18]):
                    if mode != 0x60 or value is None:
                        byte = "unknown"
                    elif value[0] == "const" and not value[1] >> 8 * k & 0xFF:
                        byte = "zero"
                    else:
                        byte = "nonzero"
                    stack[base[1] + off + k] = byte
            elif base is None and fp_escaped:
                stack, default = {}, "unknown"
            if cls == 3 and not load_acquire and value and value[0] == "fp":
                fp_escaped = True                       # spilled
            if load_acquire:
                regs.pop(dst, None)
            elif cls == 3 and mode == 0xC0 and imm & 1:  # fetching atomics
                regs.pop(0 if imm == 0xF1 else src, None)
        elif cls in (4, 7):                             # ALU, ALU64
            new = None
            if op == 0xB7 and off == 0:                 # mov r, imm
                new = ("const", imm)
            elif op == 0xB4 and off == 0:               # mov w, imm
                new = ("const", imm & 0xFFFFFFFF)
            elif op in (0xAF, 0xAC) and dst == src:     # xor r, r
                new = ("const", 0)
            elif op == 0xBF and off == 0:               # mov r, r
                new = regs.get(src)
            elif op == 0xBC and off == 0:               # mov w, w
                new = regs.get(src)
                new = ("const", new[1] & 0xFFFFFFFF) \
                    if new and new[0] == "const" else None
            elif op == 0x07 and regs.get(dst, ("",))[0] == "fp":
                new = ("fp", regs[dst][1] + imm)        # add r, imm
            if new:
                regs[dst] = new
            else:
                regs.pop(dst, None)
        elif op == 0x18:                                # lddw, two slots
            if src == 0 and i not in relocated and i + 1 < len(code):
                regs[dst] = ("const", code[i + 1][4] << 32 | imm & 0xFFFFFFFF)
            else:
                regs.pop(dst, None)
            i += 1
        elif cls == 0:                                  # LD_ABS, LD_IND: calls
            for r in range(6):
                regs.pop(r, None)
        elif cls == 1:                                  # LDX
            regs.pop(dst, None)
        i += 1
    return sites


def zero_init_sites(obj_path):
    """Function name -> output_buffer_sites() for each function of a compiled
    object, .text subprograms included. Rust's mangled names are reduced to
    the source identifier; a name two functions reduce to maps to None. None
    when the object can't be read."""
    if not os.path.exists(obj_path):
        return None
    try:
        elf = BpfElf(obj_path)
    except Exception:
        return None
    out = {}
    for sec in elf.exec_sections():
        relocs = elf.relocs.get(sec.idx, {})
        for y in elf.symbols:
            if y.shndx != sec.idx or y.type != STT_FUNC or not y.size:
                continue
            relocated = {(o - y.value) // 8 for o in relocs
                         if y.value <= o < y.value + y.size}
            name = normalize_name(y.name)
            out[name] = None if name in out else output_buffer_sites(
                sec.data[y.value:y.value + y.size], relocated)
    return out


def compare_zero_init(c_sites, rust_sites):
    """(level, text) findings for the functions both objects have; the
    arguments are what zero_init_sites() returns. Each text opens with
    `program:` so `allow(zero-init:<program>)` silences one.

    The call sites of one helper and size are not paired up: a finding is a
    site whose zero bytes no site of the other side covers, which holds for
    every pairing. A helper with an unknown site is not compared."""
    def grouped(sites):
        """helper -> size -> the zero offsets of each site"""
        out = {}
        for helper, size, _state, zero in sites:
            out.setdefault(helper, {}).setdefault(size, []).append(zero)
        return out

    def uncovered(sites, others):
        """[(bytes, sites)]: how many sites zero that many bytes more than
        the closest site of the other side"""
        counts = {}
        for zero in sites:
            n = min(len(zero - other) for other in others)
            if n:
                counts[n] = counts.get(n, 0) + 1
        return sorted(counts.items())

    out = []
    for prog, sites in c_sites.items():
        if sites is None or rust_sites.get(prog) is None:
            continue        # ambiguous, or the Rust may inline differently
        c_calls, rust_calls = grouped(sites), grouped(rust_sites[prog])
        for helper, want in sorted(c_calls.items()):
            got = rust_calls.get(helper, {})
            if None in want or None in got or \
                    sum(map(len, want.values())) != sum(map(len, got.values())):
                continue
            for size, c in sorted(want.items()):
                rust = got.get(size, [])
                if len(rust) != len(c):
                    continue
                head = (f"{prog}: {UNINIT_MEM_HELPERS[helper][0]} fills a "
                        f"{size}-byte stack buffer; the ")
                for n, k in uncovered(c, rust):
                    out.append(("WARN", f"{head}C zeroes {n} "
                                        f"byte{'s' if n > 1 else ''} of it "
                                        f"that the Rust does not ({k} of "
                                        f"{len(c)} C call sites)"))
                for n, k in uncovered(rust, c):
                    out.append(("NOTE", f"{head}Rust zeroes {n} "
                                        f"byte{'s' if n > 1 else ''} of it "
                                        f"that the C does not: dead stores, "
                                        f"use MaybeUninit (#2) ({k} of "
                                        f"{len(c)} Rust call sites)"))
    return out


def check_zero_init(name):
    c_obj = c_object(name)
    if os.path.exists(c_obj + ".corig"):
        c_obj = c_obj + ".corig"
    want = zero_init_sites(c_obj)
    got = zero_init_sites(rust_object(name))
    if want is None or got is None:
        return []
    return compare_zero_init(want, got)


# One CO-RE field relocation: its section, the root struct, the member names
# from the root to the leaf (array indices and anonymous steps left out), the
# relocation kind, for each member of the path the innermost named
# struct/union holding it (no `___suffix` flavour), whether the leaf is a
# bitfield, and the byte offset from the root of the whole access, array
# indices included (in the object's own BTF).
CoreField = namedtuple("CoreField",
                       "section root path kind owners bitfield offset")

# Context structs that the C object's BTF does not show as a program's first
# parameter: name -> why.
CORE_FIELD_CONTEXT = {
    "pt_regs": "read at fixed offsets, a documented idiom",
    "bpf_nf_ctx": "netfilter program context; the C programs are __naked "
                  "f(void), so BTF has no first parameter",
}

# Structs that are, at every place a C selftest relocates them, the program's
# own memory (stack, map value, global) or a wire format, never kernel-owned
# memory: name -> why. Not for a fixed-offset read of kernel memory.
CORE_FIELD_OWNED = {
    "bpf_crypto_params": "crypto_bench, crypto_sanity: a static global, the "
                         "argument of bpf_crypto_ctx_create",
    "bpf_ct_opts": "test_bpf_nf, xdp_synproxy_kern: on the stack, the options "
                   "argument of the conntrack kfuncs",
    "bpf_fou_encap": "test_tunnel_kern: on the stack, the argument of "
                     "bpf_skb_{set,get}_fou_encap",
    "bpf_ksock_create_opts": "ksock_lsm: on the stack, the argument of "
                             "bpf_ksock_create",
    "bpf_tcp_req_attrs": "test_tcp_custom_syncookie: in the program's struct "
                         "tcp_syncookie on the stack, the argument of "
                         "bpf_sk_assign_tcp_reqsk",
    "bpf_xfrm_info": "xfrm_info: on the stack, the argument of "
                     "bpf_skb_{set,get}_xfrm_info",
    "bpf_xfrm_state_opts": "test_tunnel_kern: on the stack, the argument of "
                           "bpf_xdp_get_xfrm_state",
    "flow_ports": "packet bytes (wire layout), read from the packet in "
                  "xdp_flowtable",
    "geneve_opt": "test_tunnel_kern: on the stack, the buffer of "
                  "bpf_skb_{set,get}_tunnel_opt",
    "siphash_key_t": "test_tcp_custom_syncookie: a static global, never "
                     "passed to the kernel",
    "vxlanhdr": "test_lwt_ip_encap: in the header built on the stack for "
                "bpf_lwt_push_encap",
}


def composite_name(btf, tid):
    """The name of the struct/union a type id leads to, without its
    `___suffix` flavour; an anonymous one takes the name of its typedef.
    None when it has neither, or the type is no struct/union."""
    named = None
    for _ in range(64):
        t = btf.types.get(tid)
        if t is None:
            return None
        named = named or t.name
        if t.kind not in MODIFIERS:
            return (essential_name(t.name or named)
                    if t.kind in COMPOSITE and (t.name or named) else None)
        tid = t.type
    return None


def core_field(btf, section, type_id, access, kind):
    """The CoreField of one relocation record, None when it names no member."""
    spec = parse_spec(btf, type_id, access, kind)
    root = composite_name(btf, type_id)
    path, owners, holder, bitfield = [], [], root or "(anon)", False
    for parent, acc in zip(spec.accessors, spec.accessors[1:]):
        holder = composite_name(btf, parent.type_id) or holder
        if acc.name:
            path.append(acc.name)
            owners.append(holder)
            bitfield = is_bitfield(
                btf, btf.resolve(parent.type_id).members[acc.idx])
    if not path:
        return None
    return CoreField(section, root or "(anon)", tuple(path), kind,
                     tuple(owners), bitfield, spec.bit_offset // 8)


def context_structs(elf, btf):
    """The structs the programs of an object take a pointer to as their first
    parameter."""
    programs = program_names(elf)
    out = set()
    for t in btf.types.values():
        if t.kind != K_FUNC or t.name not in programs:
            continue
        params = btf.types[t.type].proto[1]
        ptr = btf.resolve(params[0]) if params else None
        if ptr is not None and ptr.kind == K_PTR:
            out.add(composite_name(btf, ptr.type))
    return out - {None}


def core_fields(obj_path):
    """([CoreField, ...], context_structs()) of a compiled object; None when
    it can't be read."""
    if not os.path.exists(obj_path):
        return None
    try:
        elf = BpfElf(obj_path)
        btf = Btf(elf.section_by_name(".BTF").data)
        records = core_relo_records(elf)
        contexts = context_structs(elf, btf)
    except Exception:
        return None
    fields = []
    for section, recs in records.items():
        for _insn, type_id, access, kind in recs:
            if kind not in FIELD_RELOS:
                continue
            try:
                field = core_field(btf, section, type_id, access, kind)
            except CoreError:
                continue
            if field:
                fields.append(field)
    return fields, contexts


UAPI_DIRS = ("include/uapi", "tools/include/uapi")
UAPI_STRUCT = re.compile(r"\b(?:struct|union)\s+(\w+)\s*\{")


@functools.lru_cache(maxsize=None)
def uapi_structs(kernel):
    """Names of the structs and unions a kernel tree's UAPI headers define."""
    names = set()
    for top in UAPI_DIRS:
        for d, _dirs, files in os.walk(os.path.join(kernel, top)):
            for f in files:
                if f.endswith(".h"):
                    with open(os.path.join(d, f), errors="replace") as fh:
                        names.update(UAPI_STRUCT.findall(fh.read()))
    return frozenset(names)


def member_offsets(btf, tid, path):
    """The byte offsets of a member path in a struct/union type, looking
    through anonymous members and arrays (at index 0). Empty when the path
    does not resolve."""
    t = btf.resolve(tid)
    while t.kind == K_ARRAY:
        t = btf.resolve(t.array[0])
    if t.kind not in COMPOSITE:
        return set()
    out = set()
    for mb in t.members:
        if not mb.name:
            rest = path
        elif mb.name == path[0]:
            rest = path[1:]
        else:
            continue
        inner = member_offsets(btf, mb.type, rest) if rest else {0}
        out |= {mb.bit_offset // 8 + off for off in inner}
    return out


@functools.lru_cache(maxsize=None)
def kernel_btf(path):
    """The pinned kernel's BTF; None when it can't be read."""
    try:
        return load_kernel_btf(path)
    except Exception:
        return None


@functools.lru_cache(maxsize=None)
def kernel_offsets(root, path):
    """The byte offsets of a member path in the pinned kernel's types of the
    name `root` (BTF may hold several); empty when it has none, None when the
    kernel's BTF can't be read."""
    btf = kernel_btf(paths.VMLINUX_BTF)
    if btf is None:
        return None
    return frozenset(off for tid in btf.by_name(root)
                     for off in member_offsets(btf, tid, path))


# Why a field no Rust relocation names is not reported. Each takes the
# CoreField, the UAPI struct names, the first-parameter structs of the C
# programs and kernel_offsets().

def is_uapi(field, uapi, _contexts, _kernel):
    """The kernel never moves a member of a UAPI struct. A UAPI struct inside
    a kernel struct is no reason: the way to it moves (core_field_target)."""
    return field.root in uapi


def is_context(field, uapi, contexts, _kernel):
    """The verifier checks and rewrites context accesses. A first parameter
    of another kernel struct (a task_struct argument, a tracepoint record) is
    no such context."""
    return field.root in CORE_FIELD_CONTEXT or (
        field.root in contexts
        and (field.root.startswith("bpf_iter__") or field.root in uapi))


def is_core_bitfield(field, _uapi, _contexts, _kernel):
    """rust-bpf cannot relocate a bitfield: TRANSLATING.md's anchor byte."""
    return field.bitfield


def is_at_offset_0(field, _uapi, _contexts, kernel):
    """A cast to the first member cannot be told from it. The C object's own
    offset is not enough: a cut-down local declaration (`struct bpf_map { int
    id; }`) can put first what the kernel has elsewhere. Every kernel type of
    the name must have it at 0; a struct or member the kernel lacks is not
    allowed. Without the kernel's BTF the C object's offset decides."""
    return field.offset == 0 and kernel(field.root, field.path) in ({0}, None)


def is_bpf_iter_meta(field, _uapi, _contexts, _kernel):
    """A policy call #213 left open: 29 objects read `ctx->meta->seq` and
    the like without a relocation, and are not reported."""
    return field.root == "bpf_iter_meta"


def is_owned(field, _uapi, _contexts, _kernel):
    """The program's own memory or a wire format, by the table above."""
    return field.root in CORE_FIELD_OWNED


CORE_FIELD_ALLOWANCES = (
    ("uapi", is_uapi), ("context", is_context),
    ("bpf_iter_meta", is_bpf_iter_meta), ("bitfield", is_core_bitfield),
    ("offset-0", is_at_offset_0), ("owned", is_owned))


def core_field_allowance(field, uapi, contexts, kernel):
    """The name of the first allowance that covers a field, or None."""
    return next((name for name, holds in CORE_FIELD_ALLOWANCES
                 if holds(field, uapi, contexts, kernel)), None)


def core_field_target(field, uapi):
    """(struct, member, parent) a Rust relocation has to name for a C field:
    the last member on the path that a non-UAPI struct owns, and the member
    before it on the path (None for the first). What follows it lies in a
    UAPI struct, whose layout is fixed."""
    steps = list(zip(field.owners, field.path, (None, *field.path)))
    return next((s for s in reversed(steps) if s[0] not in uapi), steps[-1])


def compare_core_fields(c_fields, rust_fields, uapi, contexts, kernel):
    """(level, text) findings, one per C section, root struct and member
    path: the C's byte-offset relocations whose core_field_target() no field
    relocation of the Rust has anywhere in its path. The same member name
    under another struct does not count, and the text names those structs,
    unless the member before it on the path is the same too: the Rust has to
    give C's anonymous struct behind a named member (`icsk_ack.pending`) a
    name of its own. The first member of a path has no such fallback.
    `contexts`: the first-parameter structs of the C programs; `kernel`:
    kernel_offsets(). Each text opens with its own `section:`, so
    `allow(core-field:<section>)` silences that section only."""
    named, steps = {}, set()
    for f in rust_fields:
        steps.update(zip(f.path, f.path[1:]))
        for owner, member in zip(f.owners, f.path):
            named.setdefault(member, set()).add(owner)
    out = {}
    for f in c_fields:
        owner, member, parent = core_field_target(f, uapi)
        others = named.get(member, set())
        if (f.kind != R_FIELD_BYTE_OFFSET or owner in others
                or (parent and (parent, member) in steps)
                or core_field_allowance(f, uapi, contexts, kernel)):
            continue
        text = (f"{f.section}: C relocates {f.root}::{'.'.join(f.path)} by "
                f"name (CO-RE); no Rust relocation names {owner}::{member}")
        if others:
            text += (f"; the Rust relocates `{member}` only in "
                     + ", ".join(f"`{o}`" for o in sorted(others)))
        out.setdefault((f.section, f.root, f.path), ("WARN", text))
    return list(out.values())


def check_core_field(name):
    c_obj = c_object(name)
    if os.path.exists(c_obj + ".corig"):
        c_obj = c_obj + ".corig"
    want = core_fields(c_obj)
    got = core_fields(rust_object(name))
    if want is None or got is None:
        return []
    c_fields, contexts = want
    return compare_core_fields(c_fields, got[0],
                               uapi_structs(paths.KERNEL_SRC), contexts,
                               kernel_offsets)


def core_field_fallback():
    """The line that says this run compared without the kernel's BTF; None
    when it had it, or no field needed it."""
    if not kernel_btf.cache_info().currsize or \
            kernel_btf(paths.VMLINUX_BTF) is not None:
        return None
    return (f"  NOTE  [core-field] no kernel BTF at {paths.VMLINUX_BTF}: a "
            f"field at byte 0 of the C object's own struct is not reported, "
            f"wherever the kernel has it")


def count_trace_printk(obj_path):
    """Count bpf_trace_printk (helper 6) / trace_vprintk (177) call sites in
    a compiled .bpf.o — exact, unlike source counting which includes
    #ifdef'd-out debug prints."""
    if not os.path.exists(obj_path):
        return None
    try:
        elf = BpfElf(obj_path)
    except Exception:
        return None
    n = 0
    for s in elf.sections:
        if not (s.flags & SHF_EXECINSTR) or not s.data:
            continue
        d = s.data
        for i in range(len(d) // 8):
            if d[i * 8] == 0x85 and d[i * 8 + 1] == 0:  # call helper
                imm = int.from_bytes(d[i * 8 + 4:i * 8 + 8], "little",
                                     signed=True)
                if imm in (6, 177):
                    n += 1
    return n


def c_test_tags(obj_path):
    """Program name -> [decl tag payload, ...] from a compiled object's BTF,
    in the loader's own order. None when the object can't be read."""
    if not os.path.exists(obj_path):
        return None
    try:
        elf = BpfElf(obj_path)
        types = elf.btf_types()
    except Exception:
        return None
    funcs = {tid: t[1] for tid, t in types.items() if t[0] == 12}
    out = {}
    for _tid, (kind, tname, target, _vlen, _extra) in types.items():
        if kind == 17 and target in funcs and tname.startswith("comment:"):
            out.setdefault(funcs[target], []).append(tname)
    for fn in out:
        # test_loader sorts with strverscmp, which compares the __COUNTER__
        # run numerically; sorting by the parsed counter is the same order.
        out[fn] = [re.sub(r"^comment:\d+:", "", t) for t in
                   sorted(out[fn], key=lambda s: int(s.split(":")[1]))]
    return out


# Tokens of a verifier log line that depend on register allocation and stack
# layout, i.e. the only things a translation may relax with the matcher's own
# {{regex}} brackets. Everything else in the message is the assertion.
CODEGEN_TOKENS = [
    (re.compile(r"\{\{[^}]*\}\}"), "<X>"),   # an explicit relaxation
    (re.compile(r"\bR\d+\b"), "<X>"),        # R1, R2, ...
    (re.compile(r"\bfp-\d+\b"), "<X>"),      # stack slots
    (re.compile(r"\boff=-?\d+\b"), "<X>"),
    (re.compile(r"\binsn \d+\b"), "insn <X>"),
    # "<func> @ <file>.c": the source file of the line info is the .rs
    (re.compile(r" @ (\w+)\.(?:c|rs)\b"), r" @ \1.<src>"),
    (re.compile(r"processed \d+ insns"), "processed <X> insns"),
]


def normalize_msg(s):
    for pat, repl in CODEGEN_TOKENS:
        s = pat.sub(repl, s)
    return s


def program_names(elf):
    """Names of the SEC()'d programs in a parsed object: GLOBAL FUNC symbols
    defined outside .text (where global subprograms live)."""
    text_idx = next((s.idx for s in elf.sections if s.name == ".text"), -1)
    return {s.name for s in elf.symbols
            if s.type == 2 and s.bind == 1 and s.shndx not in (0, text_idx)
            and s.shndx < len(elf.sections)}


def program_set(obj_path):
    """program_names() of a compiled object; None when it can't be read."""
    if not os.path.exists(obj_path):
        return None
    try:
        return program_names(BpfElf(obj_path))
    except Exception:
        return None


def check_program_set(name):
    c_obj = c_object(name)
    if os.path.exists(c_obj + ".corig"):
        c_obj = c_obj + ".corig"
    want = program_set(c_obj)
    got = program_set(rust_object(name))
    if want is None or got is None:
        return
    missing, extra = sorted(want - got), sorted(got - want)
    if missing:
        yield ("ERROR", f"C object defines program(s) the translation "
                        f"lacks: {', '.join(missing)}")
    if extra:
        yield ("ERROR", f"translation defines program(s) the C object "
                        f"does not: {', '.join(extra)}")


# The level of a global-set "C global is missing" finding (an extra Rust
# global is always a WARN). The intended level is ERROR (issue
# #70); it is WARN until the corpus hits listed on #70 are fixed, because
# the nightly needs a whole-corpus run with no ERROR. Flipping this constant
# is the whole promotion.
GLOBAL_SET_MISSING_LEVEL = "WARN"


def symbol_visibility(elf):
    """Symbol table index -> st_other & 3 (STV_DEFAULT 0, INTERNAL 1,
    HIDDEN 2, PROTECTED 3) of a parsed object, read from its SHT_SYMTAB
    section (BpfElf's Symbol does not carry st_other)."""
    symtab = next((s for s in elf.sections if s.type == 2), None)
    if symtab is None:
        return {}
    return {i: symtab.data[i * 24 + 5] & 3
            for i in range(len(symtab.data) // 24)}


def global_objects(elf):
    """Global data symbol name -> name of the section it sits in, for a
    parsed object: GLOBAL or WEAK OBJECT symbols that are defined (any
    section index but SHN_UNDEF; an index past the section table, ABS or
    COMMON, is shown as the number) and not HIDDEN or INTERNAL. A C
    `__hidden` global is a private static in the translation (see
    TRANSLATING.md); private-layout compares those."""
    vis = symbol_visibility(elf)
    out = {}
    for s in elf.symbols:
        if s.type != 1 or s.bind not in (1, 2) or s.shndx == 0 or not s.name:
            continue
        if vis.get(s.idx, 0) in (1, 2):
            continue
        out[s.name] = (elf.sections[s.shndx].name if s.shndx < len(elf.sections)
                       else f"shndx {s.shndx:#x}")
    return out


def global_set(obj_path):
    """(global_objects(), set of section names) of a compiled object; None
    when it can't be read."""
    if not os.path.exists(obj_path):
        return None
    try:
        elf = BpfElf(obj_path)
        return global_objects(elf), {s.name for s in elf.sections}
    except Exception:
        return None


def compare_global_sets(want, got, got_sections):
    """[(level, text)] for the C object's global data symbols `want` against
    the Rust object's `got` (both name -> section), `got_sections` being the
    Rust object's section names. A name in both is compared for section
    only when the C has it in `license` (a license moved to .data or
    .rodata loads as non-GPL); where any other shared name sits is the
    layout classes' business. Missing and misplaced C globals come first,
    sorted by name, then the extra Rust globals."""
    level = GLOBAL_SET_MISSING_LEVEL
    first = []
    for n in set(want) - set(got):
        sec = want[n]
        if sec != "license":
            first.append((n, f"C global '{n}' ({sec}) is missing from the "
                             f"Rust object"))
            continue
        instead = sorted(m for m, s in got.items() if s == "license")
        if instead:
            why = (f"the Rust object names its license "
                   f"{', '.join(repr(m) for m in instead)} instead")
        elif "license" in got_sections:
            why = "the Rust object's license section has no global symbol"
        else:
            why = "the Rust object has no license and loads as non-GPL"
        first.append((n, f"C global '{n}' (license section) is missing: "
                         f"{why}"))
    for n in set(want) & set(got):
        if want[n] != "license" or got[n] == "license":
            continue
        if "license" in got_sections:
            why = "outside the Rust object's license section"
        else:
            why = "the Rust object has no license and loads as non-GPL"
        first.append((n, f"C global '{n}' (license section) is in {got[n]}: "
                         f"{why}"))
    out = [(level, text) for _n, text in sorted(first)]
    for n in sorted(set(got) - set(want)):
        out.append(("WARN", f"extra global '{n}' ({got[n]}): the skeleton "
                            f"gets a member the C object has not"))
    return out


def check_global_set(name):
    c_obj = os.path.join(C_OBJ_DIR, f"{name}.bpf.o")
    if os.path.exists(c_obj + ".corig"):
        c_obj = c_obj + ".corig"
    want = global_set(c_obj)
    got = global_set(os.path.join(REPO, "bld", f"{name}.bpf.o"))
    if want is None or got is None:
        return
    yield from compare_global_sets(want[0], got[0], got[1])


def check_test_tags(name, rs_raw):
    """The C object's decl tags are the ground truth for what the loader must
    assert. Yield (level, text) for any divergence."""
    obj = c_object(name)
    if os.path.exists(obj + ".corig"):
        obj = obj + ".corig"           # pristine C, even mid-swap
    c_tags = c_test_tags(obj)
    if c_tags is None:
        return
    try:
        declared = dict(btf_test_tags.parse_source(rust_source(name)))
    except btf_test_tags.TagError as e:
        yield "ERROR", f"test_tags! does not parse: {e}"
        return

    if c_tags and not declared:
        kinds = sorted({t.split("=")[0] for tl in c_tags.values() for t in tl})
        # A dropped __failure INVERTS the test: the loader defaults to
        # expect-success (test_loader.c:parse_test_spec), so a translation the
        # verifier rejects for exactly the right reason is reported as a pass.
        # Dropping only positive tags (__retval, __xlated, __auxiliary, ...)
        # doesn't invert anything, it just tests the translation more weakly
        # than the C object is tested.
        inverts = any(k.startswith("test_expect_failure") for k in kinds)
        yield ("ERROR" if inverts else "WARN",
               f"the C object carries test_loader decl tags ({', '.join(kinds)}) "
               f"but this translation declares no test_tags! — "
               + ("without them the loader defaults to expect-success and the "
                  "test inverts" if inverts else
                  "those assertions are not being made against the translation"))
        return
    if declared and not c_tags:
        yield ("ERROR",
               "test_tags! is declared but the C object carries none")
        return

    for fn in sorted(set(c_tags) | set(declared)):
        want, got = c_tags.get(fn, []), declared.get(fn, [])
        if not want:
            yield "ERROR", f"{fn}: declares tags the C object does not have"
            continue
        if not got:
            yield "ERROR", f"{fn}: C object tags this program, translation does not"
            continue
        if len(want) != len(got):
            yield ("ERROR",
                   f"{fn}: {len(got)} tag(s) declared, C object has {len(want)}")
            continue
        for w, g in zip(want, got):
            if w == g:
                continue
            if normalize_msg(w) == normalize_msg(g):
                yield ("NOTE",
                       f"{fn}: relaxed {w!r} -> {g!r} (codegen-dependent "
                       f"tokens only)")
                continue
            yield ("ERROR",
                   f"{fn}: declared tag {g!r} diverges from the C object's "
                   f"{w!r} beyond register/offset relaxation")


# Decl tags the kernel acts on: without them it rejects the object, or (an
# exception callback) runs a different program. The rest only weaken a test.
LOAD_BEARING_TAGS = ("contains:", "exception_callback:")


def plain_var_name(name):
    """A private Rust static keeps its v0-mangled symbol name in BTF
    (`_RNvCs..._16linked_list_peek5ghead` for C's `__hidden` `ghead`);
    the kernel finds graph roots by the tag on the variable, never by its
    name, so compare by the trailing identifier."""
    if not name.startswith("_R"):
        return name
    for m in re.finditer(r"\d+", name):
        n = int(m.group())
        if m.end() + n == len(name):
            ident = name[m.end():]
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", ident):
                return ident
    return name


def decl_tags(obj_path):
    """The non-test_loader decl tags of a compiled object, as a set of
    (target kind, target name, component, payload). The component is the
    member name for a struct/union member, the parameter index for a function
    parameter, else None. None when the object can't be read."""
    if not os.path.exists(obj_path):
        return None
    try:
        types = BpfElf(obj_path).btf_types()
    except Exception:
        return None
    kinds = {4: "struct", 5: "union", 8: "typedef", 12: "func", 14: "var"}
    out = set()
    for kind, payload, target, _vlen, comp in types.values():
        if kind != 17 or payload.startswith("comment:"):
            continue
        tkind, tname, _t, _v, members = types[target]
        what = kinds.get(tkind, f"kind{tkind}")
        if tkind == 14:
            tname = plain_var_name(tname)
        if comp < 0:
            comp = None
        elif tkind in (4, 5):
            comp = members[comp][0]
        out.add((what, tname, comp, payload))
    return out


def check_decl_tags(name):
    c_obj = c_object(name)
    if os.path.exists(c_obj + ".corig"):
        c_obj = c_obj + ".corig"
    want = decl_tags(c_obj)
    got = decl_tags(rust_object(name))
    if want is None or got is None:
        return

    def where(t):
        what, tname, comp, _payload = t
        if comp is None:
            return f"{what} {tname}"
        if what == "func":
            return f"func {tname} parameter {comp}"
        return f"{what} {tname}.{comp}"

    missing, extra = want - got, got - want
    # An anonymous C struct/union (bpf_obj_new(struct { ... }) in a
    # negative test) has a NAMED Rust stand-in (scripts/type_id.py's
    # `(anonymous)`): a tag on the anonymous C type is matched by the same
    # tag on the same member of a Rust type the C object does not have.
    c_names = {t[1] for t in want}
    for t in sorted(missing, key=str):
        if t[0] not in ("struct", "union") or t[1]:
            continue
        for u in sorted(extra, key=str):
            if (u[0], u[2], u[3]) == (t[0], t[2], t[3]) and u[1] not in c_names:
                missing.discard(t)
                extra.discard(u)
                break
    for t in sorted(missing, key=str):
        level = "ERROR" if t[3].startswith(LOAD_BEARING_TAGS) else "WARN"
        yield (level, f"C object tags {where(t)} with {t[3]!r}, the "
                      f"translation does not")
    for t in sorted(extra, key=str):
        yield ("ERROR", f"translation tags {where(t)} with {t[3]!r}, the "
                        f"C object does not")


def kconfig_externs(obj_path):
    """name -> (type description, weak) for a compiled object's `.kconfig`
    externs; None when the object can't be read. The description spells
    the whole declared chain (typedefs, qualifiers, int name/size/sign,
    enum name/size/values, array shape), what libbpf's find_kcfg_type and
    the skeleton see."""
    if not os.path.exists(obj_path):
        return None
    try:
        elf = BpfElf(obj_path)
        types = elf.btf_types()
        btf = Btf(elf.section_by_name(".BTF").data)
    except Exception:
        return None

    def describe(tid):
        t = btf.types.get(tid)
        if t is None or t.kind == 0:
            return "void"
        if t.kind == 1:
            enc = types[tid][4] or 0
            return (f"{t.name}:{t.size}" + (":signed" if enc & 1 else "")
                    + (":bool" if enc & 4 else ""))
        if t.kind == 3:
            return f"[{t.array[1]} x {describe(t.array[0])}]"
        if t.kind == 6:
            vals = ", ".join(f"{n}={v}" for n, v in t.enums)
            return f"enum {t.name}:{t.size}{':signed' if t.kflag else ''} {{{vals}}}"
        if t.kind == 8:
            return f"typedef {t.name} = {describe(t.type)}"
        if t.kind in (9, 10, 11):
            return {9: "volatile ", 10: "const ", 11: "restrict "}[t.kind] + describe(t.type)
        return f"kind{t.kind} {t.name}:{t.size}"

    weak = {s.name for s in elf.symbols if s.shndx == 0 and s.bind == 2}
    out = {}
    for kind, sname, _s, _v, members in types.values():
        if kind != 15 or sname != ".kconfig":
            continue
        for vid in members:
            _k, vname, vtype, _vl, _x = types[vid]
            out[vname] = (describe(vtype), vname in weak)
    return out


def check_kconfig(name):
    c_obj = c_object(name)
    if os.path.exists(c_obj + ".corig"):
        c_obj = c_obj + ".corig"
    want = kconfig_externs(c_obj)
    got = kconfig_externs(rust_object(name))
    if want is None or got is None or (not want and not got):
        return
    if want and not got:
        yield ("WARN", f"C object declares .kconfig externs {', '.join(sorted(want))}; "
                       "the translation declares none (a hardcoded stand-in; "
                       "declare them with `// BTF_KCONFIG: NAME`, see TRANSLATING.md)")
        return
    for n in sorted(set(want) - set(got)):
        yield ("ERROR", f"C object declares .kconfig extern {n} ({want[n][0]}), "
                        "the translation does not")
    for n in sorted(set(got) - set(want)):
        yield ("ERROR", f"translation declares .kconfig extern {n} ({got[n][0]}), "
                        "the C object does not")
    for n in sorted(set(want) & set(got)):
        if want[n][0] != got[n][0]:
            yield ("ERROR", f".kconfig extern {n}: C type `{want[n][0]}`, "
                            f"translation `{got[n][0]}`")
        if want[n][1] != got[n][1]:
            yield ("ERROR", f".kconfig extern {n} is {'weak' if want[n][1] else 'strong'} "
                            f"in the C object, {'weak' if got[n][1] else 'strong'} in the translation")


PRIVATE_SECTION = re.compile(r"^\.(data|bss)\.[A-Za-z_][A-Za-z0-9_]*$")


def private_layout(obj_path, extra=()):
    """Section name -> [(plain variable name, offset, size)] by offset for
    every `.data.X` / `.bss.X` section of a compiled object, and the
    `extra` sections (the translation's `// C_LAYOUT:`). None when the
    object can't be read."""
    if not os.path.exists(obj_path):
        return None
    try:
        elf = BpfElf(obj_path)
    except Exception:
        return None
    out = {}
    for sec in elf.sections:
        if PRIVATE_SECTION.match(sec.name) or sec.name in extra:
            out[sec.name] = []
    for sym in elf.symbols:
        if sym.type != 1 or sym.shndx >= len(elf.sections):
            continue
        sec = elf.sections[sym.shndx]
        if sec.name not in out:
            continue
        # rustc may suffix a static's symbol (`...3ref.0`)
        name = plain_var_name(re.sub(r"\.\d+$", "", sym.name))
        out[sec.name].append((name, sym.value, sym.size))
    return {k: sorted(v, key=lambda t: t[1]) for k, v in out.items()}


def check_private_layout(name):
    c_obj = c_object(name)
    if os.path.exists(c_obj + ".corig"):
        c_obj = c_obj + ".corig"
    with open(rust_source(name), encoding="utf-8") as f:
        extra = tuple(w for m in re.finditer(r"^// C_LAYOUT: (.*)$", f.read(), re.M)
                      for w in m.group(1).split())
    want = private_layout(c_obj, extra)
    got = private_layout(rust_object(name), extra)
    if want is None or got is None:
        return

    def show(layout):
        return ", ".join(f"{n}@{off}+{sz}" for n, off, sz in layout) or "(empty)"

    for sec in sorted(set(want) | set(got)):
        if sec not in got:
            yield ("ERROR", f"C object has section {sec} ({show(want[sec])}), "
                            f"the translation does not")
        elif sec not in want:
            yield ("ERROR", f"translation has section {sec} ({show(got[sec])}), "
                            f"the C object does not")
        elif want[sec] != got[sec]:
            yield ("ERROR", f"{sec} layout differs: C {show(want[sec])}; "
                            f"Rust {show(got[sec])} (a static missing, of "
                            f"another size, or more aligned than C's)")


SECTION_FLAGS = ((0x1, "W"), (0x2, "A"), (0x4, "X"), (0x10, "M"), (0x20, "S"),
                 (0x40, "I"), (0x80, "L"), (0x100, "O"), (0x200, "G"),
                 (0x400, "T"), (0x200000, "R"), (0x80000000, "E"))


def flag_letters(flags):
    """sh_flags in llvm-readelf's letters (`WA`, `A`, `AX`)."""
    return "".join(c for bit, c in SECTION_FLAGS if flags & bit) or "-"


def duplicate_map_sections(elf):
    """Section name -> [(section index, sh_flags, [symbol names defined in
    it])] by index, for each map section name (`.maps`, `.maps.*`) that more
    than one section of a parsed BpfElf carries."""
    by_name = {}
    for sec in elf.sections:
        if sec.name == ".maps" or sec.name.startswith(".maps."):
            by_name.setdefault(sec.name, []).append(sec)
    out = {}
    for sname, secs in sorted(by_name.items()):
        if len(secs) < 2:
            continue
        out[sname] = [(s.idx, s.flags,
                       [y.name for y in elf.symbols
                        if y.shndx == s.idx and y.name and y.type != 3])
                      for s in secs]
    return out


def check_maps_sections(name):
    obj = rust_object(name)
    if not os.path.exists(obj):
        return []
    try:
        dups = duplicate_map_sections(BpfElf(obj))
    except Exception:
        return []
    out = []
    for sname, secs in dups.items():
        # the linker's find_src_sec_by_name takes the first section of the
        # name; the variables in every later one are not found
        lost = [y for _idx, _flags, syms in secs[1:] for y in syms]
        # rustc puts an immutable `static` in a read-only (no SHF_WRITE)
        # section, whichever of the two comes first
        immutable = [y for _idx, flags, syms in secs if not flags & 0x1
                     for y in syms]
        if immutable:
            fix = (f"make the immutable `static` map(s) {', '.join(immutable)} "
                   f"`static mut` and take `addr_of!(map)` (rustc puts an "
                   f"immutable static in a read-only section)")
        else:
            fix = (f"every `static` map in {sname} must be `static mut` "
                   f"(taken with `addr_of!(map)`) so they share one section")
        out.append(("ERROR",
                    f"{len(secs)} sections named {sname} (flags "
                    f"{', '.join(flag_letters(f) for _i, f, _s in secs)}): "
                    f"libbpf's linker resolves the name to the first one and "
                    f"will not find {', '.join(lost) or 'the variables in the others'}"
                    f" — {fix}"))
    return out


def check_naked_verbatim(name, rs_raw):
    names = re.findall(r"^// BPF_NAKED: ([A-Za-z_][A-Za-z_0-9]*)\s*$", rs_raw, re.M)
    if not names:
        return
    c_obj = c_object(name)
    if os.path.exists(c_obj + ".corig"):
        c_obj = c_obj + ".corig"
    r_obj = rust_object(name)
    if not os.path.exists(c_obj) or not os.path.exists(r_obj):
        return
    try:
        c_elf, r_elf = BpfElf(c_obj), BpfElf(r_obj)
    except Exception:
        return
    for fn in names:
        for d in naked_verbatim.compare(c_elf, r_elf, fn):
            yield "ERROR", d


def lint(name):
    rs_path = rust_source(name)
    c_path = c_source(name)
    rs_raw = open(rs_path).read()
    allowed = set(re.findall(r"//\s*translint:\s*allow\((\S+)\)", rs_raw))
    # blank out comments (preserving newlines so line numbers stay valid)
    # so a `==` or field name in prose can't count as a code use
    rs = re.sub(r"//[^\n]*", "", rs_raw)
    rs = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)),
                rs, flags=re.DOTALL)
    c = open(c_path).read() if os.path.exists(c_path) else None
    msgs = []

    def emit(level, cls, text):
        # `allow(<class>)` silences a class; `allow(<class>:<name>)` only its
        # findings about one program/function (`<name>: ...` messages)
        if cls in allowed or any(a == f"{cls}:{text.split(':', 1)[0]}" for a in allowed):
            return
        msgs.append((level, cls, text))

    for level, text in check_variant_pair(name):
        emit(level, "variant-pair", text)
    for level, text in check_program_set(name):
        emit(level, "program-set", text)
    for level, text in check_global_set(name):
        emit(level, "global-set", text)
    for level, text in check_test_tags(name, rs_raw):
        emit(level, "test-tags", text)
    for level, text in check_decl_tags(name):
        emit(level, "decl-tags", text)
    for level, text in check_private_layout(name):
        emit(level, "private-layout", text)
    for level, text in check_kconfig(name):
        emit(level, "kconfig", text)
    for level, text in check_maps_sections(name):
        emit(level, "maps-sections", text)
    for level, text in check_naked_verbatim(name, rs_raw):
        emit(level, "naked-verbatim", text)

    # bool-global: only an error when the BPF side BRANCHES on it (reads);
    # write-only status flags (data.skip = true) store 1 identically in
    # both languages and are benign
    for m in re.finditer(r"static\s+mut\s+(\w+)\s*:\s*bool", rs):
        nm = m.group(1)
        reads = re.search(
            rf"(?:if[^;{{\n]*|!\s*|==[^;\n]*|!=[^;\n]*)\b{nm}\b"
            rf"|\b{nm}\b\s*(?:==|!=|\}})", rs)
        writes_only = re.search(rf"\b{nm}\b\s*=\s*(?:true|false)", rs)
        if reads:
            emit("ERROR", "bool-global",
                 f"`static mut {nm}: bool` is branched on — use u8 and "
                 f"mirror the C object's byte compare (jne 0 vs jne 1 "
                 f"varies per site)")
        elif writes_only:
            emit("NOTE", "bool-global",
                 f"`static mut {nm}: bool` is write-only (benign)")

    # bool-kfunc: a foreign function declared to return `bool` (a
    # declaration ends in `;`, a Rust function returning bool has a body)
    for blk in re.finditer(r'extern\s+"C"\s*\{(.*?)\n\}', rs, re.DOTALL):
        for m in re.finditer(r"\bfn\s+(\w+)\s*\([^;{]*\)\s*->\s*bool\s*;",
                             blk.group(1)):
            emit("ERROR", "bool-kfunc",
                 f"{m.group(1)}: extern declared `-> bool` — declare `-> u8` "
                 f"and test `& 1` where the C object has `w0 &= 1`")

    # big-hex (skip u32/u64-suffixed or _u32-typed const lines; flag bare)
    for m in re.finditer(r"0x[89a-fA-F][0-9a-fA-F]{7}\b(?!_?u)", rs):
        line = rs[:m.start()].count("\n") + 1
        ctx = rs.splitlines()[line - 1].strip()
        if re.search(r":\s*u(32|64)\b|as u(32|64)\b|wrapping_", ctx):
            continue
        if rs[rs.rfind("\n", 0, m.start()) + 1:m.start()].count('"') % 2:
            continue                      # inside a string: raw asm text
        emit("WARN", "big-hex",
             f"line {line}: literal {m.group(0)} doesn't fit i32 — C types "
             f"it UNSIGNED int; arithmetic wraps at 32 bits ({ctx[:60]})")

    # padding
    for sname, off, n, before in check_padding(rs):
        emit("WARN", "padding",
             f"struct {sname}: {n} implicit padding byte(s) at offset {off} "
             f"(before {before}) — C's `= {{}}` zeroes padding, a Rust "
             f"literal doesn't; add explicit `_pad: [u8; {n}]`")

    # packed: a repr(packed) type against the same-named C type
    for level, text in check_packed(name, rs):
        emit(level, "packed", text)

    # zero-init: stack buffers zeroed before a helper fills them
    for level, text in check_zero_init(name):
        emit(level, "zero-init", text)

    # core-field: kernel struct fields the C relocates by name
    for level, text in check_core_field(name):
        emit(level, "core-field", text)

    # narrow-cast
    for m in re.finditer(r"as \*mut u(8|16|32)\b", rs):
        line = rs[:m.start()].count("\n") + 1
        emit("NOTE", "narrow-cast",
             f"line {line}: pointer cast to *mut u{m.group(1)} — confirm "
             f"the C pointee width matches (u32 store via __u64* class)")

    if c is not None:
        # printk-count from the COMPILED objects (exact; source counting
        # would include #ifdef DEBUG prints absent from the build). A
        # dropped trace_printk diverges the trace observable.
        nc, nr = count_trace_printk(c_object(name)), count_trace_printk(rust_object(name))
        if nc is not None and nr is not None and nc != nr:
            level = "ERROR" if nr < nc else "NOTE"
            emit(level, "printk-count",
                 f"compiled C object has {nc} bpf_trace_printk call(s), "
                 f"Rust has {nr} — {'dropped' if nr < nc else 'extra'} "
                 f"logging changes the trace observable")
        # ptr-scaling
        hits = [ln + 1 for ln, line in enumerate(c.splitlines())
                if re.search(r"\+\s*sizeof\b|\bsizeof\s*\*|\w+\s*\+=\s*1\s*;",
                             line)]
        if hits:
            emit("NOTE", "ptr-scaling",
                 f"C lines {hits[:8]} do sizeof/increment arithmetic — if "
                 f"on a pointer, C scales by the element size")
    return msgs


def main():
    names = sys.argv[1:] or corpus_names()
    n_err = n_warn = 0
    for name in names:
        msgs = lint(name)
        errs = [m for m in msgs if m[0] == "ERROR"]
        warns = [m for m in msgs if m[0] == "WARN"]
        n_err += len(errs)
        n_warn += len(warns)
        if msgs:
            print(f"== {name}")
            for level, cls, text in msgs:
                print(f"  {level:5s} [{cls}] {text}")
    fallback = core_field_fallback()
    if fallback:
        print(f"\n{fallback}")
    print(f"\n{n_err} error(s), {n_warn} warning(s) across {len(names)} "
          f"translation(s)")
    return 1 if n_err else 0


if __name__ == "__main__":
    sys.exit(main())
