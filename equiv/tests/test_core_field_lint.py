"""Hermetic tests for translint's core-field class: a kernel struct field the
C object finds by name (a CO-RE field byte-offset relocation) must be named by
some relocation of the Rust object too (issue #213). The Rust may otherwise
read it at a fixed offset, wrong on a kernel with another layout.

No build tree: the comparison and the allowances run on hand-made fields, the
path reader on synthesized BTF, the kernel offsets on a scratch BTF file, the
object reader on a synthesized ELF, the UAPI scan on a scratch tree and the
lint() wiring on a stubbed reader.
"""
import os
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import translint  # noqa: E402
from bpfcore import Btf  # noqa: E402

BYTE_OFFSET, FIELD_EXISTS, TYPE_EXISTS = 0, 2, 8


def field(root, path, section="iter/task", kind=BYTE_OFFSET, owner=None,
          bitfield=False, offset=8):
    return translint.CoreField(section, root, tuple(path.split(".")), kind,
                               owner or root, bitfield, offset)


def compare(c, rust=(), uapi=(), contexts=(),
            kernel=lambda _root, _path: set()):
    return translint.compare_core_fields(c, rust, set(uapi), set(contexts),
                                         kernel)


PID = field("task_struct", "pid")


# ---- the comparison --------------------------------------------------------

def test_a_field_no_rust_relocation_names_is_a_warning():
    assert compare([PID], [field("task_struct", "tgid")]) == [
        ("WARN", "iter/task: C relocates task_struct::pid by name (CO-RE); "
                 "no Rust relocation names 'pid'")]


@pytest.mark.parametrize("rust", [
    PID, field("task_struct", "pid", section=".text"),
    field("other", "a.pid"), field("task_struct", "pid.val"),
    field("task_struct", "pid", kind=FIELD_EXISTS),
], ids=["same", "accessor", "other-root", "deeper-path", "exists"])
def test_any_rust_relocation_with_the_member_covers_it(rust):
    assert compare([PID], [rust]) == []


def test_only_the_leaf_has_to_be_named():
    f = field("sock", "__sk_common.skc_state")
    assert compare([f], [field("sock_common", "skc_state")]) == []
    (_level, text), = compare([f], [field("sock", "__sk_common")])
    assert "sock::__sk_common.skc_state" in text
    assert text.endswith("names 'skc_state'")


def test_only_byte_offset_relocations_of_the_c_count():
    assert compare([field("task_struct", "pid", kind=FIELD_EXISTS)]) == []


def test_one_warning_per_root_and_path():
    got = compare([PID, PID._replace(section="tc"), field("pid_ns", "pid"),
                   field("task_struct", "x.pid")])
    assert [t.split(" by name")[0] for _l, t in got] == [
        "iter/task: C relocates task_struct::pid",
        "iter/task: C relocates pid_ns::pid",
        "iter/task: C relocates task_struct::x.pid"]


# ---- the allowances --------------------------------------------------------

def test_a_kernel_struct_field_has_no_allowance():
    assert translint.core_field_allowance(
        PID, {"iphdr"}, {"__sk_buff"}, lambda _root, _path: {8}) is None


@pytest.mark.parametrize("f, why", [
    (field("iphdr", "ttl"), "uapi"),
    (field("unix_address", "name.sun_path", owner="sockaddr_un"), "uapi"),
    (field("bpf_iter__task", "task"), "context"),
    (field("pt_regs", "di"), "context"),
    (field("bpf_nf_ctx", "skb"), "context"),
    (field("bpf_iter_meta", "seq_num"), "bpf_iter_meta"),
    (field("sk_buff", "ip_summed", bitfield=True), "bitfield"),
    (field("socket_alloc", "socket", offset=0), "offset-0"),
    (field("bpf_ct_opts", "error"), "owned"),
    (field("flow_ports", "dest"), "owned"),
])
def test_each_allowance(f, why):
    uapi, contexts = {"iphdr", "sockaddr_un"}, {"bpf_iter__task"}
    def kernel(_root, _path):
        return {0}
    assert translint.core_field_allowance(f, uapi, contexts, kernel) == why
    assert compare([f], uapi=uapi, contexts=contexts, kernel=kernel) == []


@pytest.mark.parametrize("local, kernel, reported", [
    (0, {0}, False), (0, {84}, True), (0, set(), True), (0, {0, 8}, True),
    (0, None, False), (8, {0}, True), (8, None, True),
], ids=["both-0", "kernel-84", "not-in-kernel", "two-kernel-types",
        "no-kernel-btf", "local-8", "local-8-no-kernel-btf"])
def test_offset_0_has_to_hold_in_the_kernel_too(local, kernel, reported):
    asked = []

    def offsets(root, path):
        asked.append((root, path))
        return kernel
    got = compare([field("bpf_map", "id", offset=local)], kernel=offsets)
    assert len(got) == reported
    assert asked == ([("bpf_map", ("id",))] if local == 0 else [])


def test_uapi_and_context_come_from_the_arguments():
    f = field("iphdr", "ttl")
    assert len(compare([f])) == 1
    assert compare([f], contexts={"iphdr"}) == []


def test_the_named_contexts():
    assert set(translint.CORE_FIELD_CONTEXT) == {"pt_regs", "bpf_nf_ctx"}
    assert all(translint.CORE_FIELD_CONTEXT.values())


def test_every_owned_struct_has_a_reason():
    assert all(translint.CORE_FIELD_OWNED.values())
    # kernel memory in some program: never in the table
    assert not {"task_struct", "sock", "scatterlist", "unix_address",
                "bpf_map"} & set(translint.CORE_FIELD_OWNED)


# ---- synthesized BTF -------------------------------------------------------

class BtfBuilder:
    """Appends types; each method returns the new type's id."""
    def __init__(self):
        self.strings, self.types, self.n = b"\0", b"", 0

    def string(self, s):
        if not s:
            return 0
        off = len(self.strings)
        self.strings += s.encode() + b"\0"
        return off

    def add(self, kind, name="", size_or_type=0, vlen=0, extra=b"", kflag=0):
        self.types += struct.pack("<III", self.string(name),
                                  kflag << 31 | kind << 24 | vlen,
                                  size_or_type) + extra
        self.n += 1
        return self.n

    def int(self):
        return self.add(1, "int", 4, extra=struct.pack("<I", 1 << 24 | 32))

    def ptr(self, to):
        return self.add(2, size_or_type=to)

    def array(self, of, n):
        return self.add(3, extra=struct.pack("<III", of, of, n))

    def struct(self, name, size, *members, kind=4):
        """members: (name, type, bit offset[, bitfield size])"""
        kflag = any(len(m) > 3 for m in members)
        extra = b"".join(struct.pack(
            "<III", self.string(m[0]), m[1],
            m[2] | (m[3] if len(m) > 3 else 0) << 24) for m in members)
        return self.add(kind, name, size, len(members), extra, kflag)

    def func(self, name, *params):
        proto = self.add(13, size_or_type=0, vlen=len(params), extra=b"".join(
            struct.pack("<II", self.string("a"), p) for p in params))
        return self.add(12, name, proto, 1)

    def data(self):
        return struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(self.types),
                           len(self.types), len(self.strings)) + \
            self.types + self.strings


def read(b, type_id, access):
    f = translint.core_field(Btf(b.data()), "tc", type_id, access, BYTE_OFFSET)
    return f and (f.root, ".".join(f.path), f.owner, f.bitfield, f.offset)


def test_a_nested_path_and_the_owner_of_its_leaf():
    b = BtfBuilder()
    i = b.int()
    inner = b.struct("sock_common", 8, ("skc_family", i, 0),
                     ("skc_state", i, 32))
    sock = b.struct("sock", 16, ("lock", i, 0), ("__sk_common", inner, 64))
    assert read(b, sock, "0:1:1") == (
        "sock", "__sk_common.skc_state", "sock_common", False, 12)
    assert read(b, sock, "0:1:0")[4] == 8
    assert read(b, sock, "0:0")[4] == 0


def test_array_indices_and_anonymous_steps_are_left_out():
    b = BtfBuilder()
    i = b.int()
    elem = b.struct("elem", 8, ("x", i, 0), ("y", i, 32))
    anon = b.struct("", 16, ("arr", b.array(elem, 2), 0), kind=5)
    s = b.struct("s", 24, ("a", i, 0), ("", anon, 64))
    assert read(b, s, "0:1:0:1:1") == ("s", "arr.y", "elem", False, 20)
    # the leaf is an array element: the member is the array's, whose
    # anonymous union counts as the struct around it
    assert read(b, s, "0:1:0:1") == ("s", "arr", "s", False, 16)
    assert read(b, s, "1:0") == ("s", "a", "s", False, 24)


def test_a_flavour_suffix_is_stripped():
    b = BtfBuilder()
    s = b.struct("bpf_ct_opts___local", 8, ("a", b.int(), 0),
                 ("error", b.int(), 32))
    assert read(b, s, "0:1")[:3] == ("bpf_ct_opts", "error", "bpf_ct_opts")


def test_an_anonymous_struct_takes_its_typedef_name():
    b = BtfBuilder()
    anon = b.struct("", 4, ("counter", b.int(), 0))
    atomic = b.add(8, "atomic_t", anon)
    const = b.add(10, "", atomic)
    assert read(b, const, "0:0")[:3] == ("atomic_t", "counter", "atomic_t")


def test_a_bitfield_leaf():
    b = BtfBuilder()
    i = b.int()
    s = b.struct("sk_buff", 8, ("len", i, 0, 0), ("ip_summed", i, 40, 2))
    assert read(b, s, "0:1")[3] is True
    assert read(b, s, "0:0")[3] is False


def test_an_access_without_a_member_is_no_field():
    b = BtfBuilder()
    assert read(b, b.struct("s", 4, ("a", b.int(), 0)), "1") is None


# ---- the kernel's offsets --------------------------------------------------

@pytest.fixture
def kernel(tmp_path, monkeypatch):
    """Points VMLINUX_BTF at a file; set(bytes) writes it."""
    path = tmp_path / "vmlinux"

    def clear():
        translint.kernel_btf.cache_clear()
        translint.kernel_offsets.cache_clear()
    monkeypatch.setattr(translint.paths, "VMLINUX_BTF", str(path))
    clear()
    yield path.write_bytes
    clear()


def test_kernel_offsets(kernel):
    b = BtfBuilder()
    i = b.int()
    inner = b.struct("inner", 8, ("a", i, 0), ("b", i, 32))
    anon = b.struct("", 16, ("arr", b.array(inner, 2), 0))
    b.struct("s", 24, ("x", i, 0), ("", anon, 64))
    b.struct("twice", 4, ("m", i, 0))
    b.struct("twice", 8, ("n", i, 0), ("m", i, 32))
    b.add(8, "atomic_t", b.struct("", 4, ("counter", i, 0)))
    kernel(b.data())
    for root, path, want in (
            ("s", "x", {0}), ("s", "arr", {8}), ("s", "arr.b", {12}),
            ("s", "x.y", set()), ("s", "gone", set()), ("gone", "x", set()),
            ("twice", "m", {0, 4}), ("atomic_t", "counter", {0})):
        assert translint.kernel_offsets(root, tuple(path.split("."))) == want
    assert translint.core_field_fallback() is None


@pytest.mark.parametrize("junk", [None, b"junk"], ids=["absent", "junk"])
def test_an_unreadable_kernel_btf_falls_back_with_a_note(kernel, junk):
    if junk:
        kernel(junk)
    assert translint.core_field_fallback() is None       # nothing asked yet
    assert translint.kernel_offsets("bpf_map", ("id",)) is None
    assert compare([field("bpf_map", "id", offset=0)],
                   kernel=translint.kernel_offsets) == []
    assert translint.core_field_fallback().startswith("  NOTE  [core-field] ")


def test_main_prints_the_fallback_note_once(kernel, monkeypatch, capsys):
    def lint(_name):
        translint.kernel_offsets("bpf_map", ("id",))
        return []
    monkeypatch.setattr(translint, "lint", lint)
    monkeypatch.setattr(sys, "argv", ["translint.py", "a", "b"])
    assert translint.main() == 0
    out = capsys.readouterr().out
    assert out.count("no kernel BTF at") == 1
    assert out.endswith("0 error(s), 0 warning(s) across 2 translation(s)\n")


# ---- the object side: a synthetic ELF --------------------------------------

def btf_ext(b, relocs):
    """.BTF.ext with core relocations; relocs: section -> [(type, access,
    kind)]. Adds the strings to `b`, so call it before b.data()."""
    core = struct.pack("<I", 16)
    for sec, recs in relocs.items():
        core += struct.pack("<II", b.string(sec), len(recs))
        for n, (tid, access, kind) in enumerate(recs):
            core += struct.pack("<IIII", 8 * n, tid, b.string(access), kind)
    return struct.pack("<HBBIIIIIII", 0xEB9F, 1, 0, 32, 0, 0, 0, 0, 0,
                       len(core)) + core


def write_elf(path, funcs, btf, ext):
    """funcs: (name, section), section '.text' or 'tc', each one `exit`."""
    text = struct.pack("<Q", 0x95)
    names = b"\0.text\0tc\0.symtab\0.strtab\0.BTF\0.BTF.ext\0"
    strtab, syms = b"\0", b"\0" * 24
    for name, section in funcs:
        syms += struct.pack("<IBBHQQ", len(strtab), 1 << 4 | 2, 0,
                            {".text": 1, "tc": 2}[section], 0, len(text))
        strtab += name.encode() + b"\0"
    # name, type, flags, data, link, info, entsize
    secs = [("", 0, 0, b"", 0, 0, 0), (".text", 1, 6, text, 0, 0, 0),
            ("tc", 1, 6, text, 0, 0, 0), (".symtab", 2, 0, syms, 4, 1, 24),
            (".strtab", 3, 0, strtab, 0, 0, 0), (".BTF", 1, 0, btf, 0, 0, 0),
            (".BTF.ext", 1, 0, ext, 0, 0, 0), ("", 3, 0, names, 0, 0, 0)]
    body, headers = b"", b""
    for name, typ, flags, data, link, info, entsize in secs:
        off = names.index(b"\0" + name.encode() + b"\0") + 1 if name else 0
        headers += struct.pack("<IIQQQQIIQQ", off, typ, flags, 0,
                               64 + len(body), len(data), link, info, 8,
                               entsize)
        body += data
    out = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    out += struct.pack("<HHI", 1, 247, 1)                # ET_REL, EM_BPF
    out += struct.pack("<QQQ", 0, 0, 64 + len(body))
    out += struct.pack("<IHHHHHH", 0, 64, 0, 0, 64, len(secs), 7)
    with open(path, "wb") as f:
        f.write(out + body + headers)


def test_reads_the_field_relocations_and_the_contexts(tmp_path):
    b = BtfBuilder()
    i = b.int()
    task = b.struct("task_struct", 8, ("flags", i, 0), ("pid", i, 32))
    ctx = b.struct("bpf_iter__task___x", 8, ("task", b.ptr(task), 0))
    b.func("dump", b.ptr(b.add(10, "", ctx)), b.ptr(task))
    b.func("subprog", b.ptr(task))                   # in .text: no program
    b.func("no_args")
    b.func("scalar", i)
    ext = btf_ext(b, {"tc": [(ctx, "0:0", BYTE_OFFSET),
                             (task, "0:1", BYTE_OFFSET),
                             (task, "0", TYPE_EXISTS)],
                      ".text": [(task, "0:0", FIELD_EXISTS)]})
    obj = str(tmp_path / "t.bpf.o")
    write_elf(obj, [("dump", "tc"), ("no_args", "tc"), ("scalar", "tc"),
                    ("subprog", ".text")], b.data(), ext)
    fields, contexts = translint.core_fields(obj)
    assert contexts == {"bpf_iter__task"}
    assert fields == [
        field("bpf_iter__task", "task", "tc", offset=0),
        field("task_struct", "pid", "tc", offset=4),
        field("task_struct", "flags", ".text", FIELD_EXISTS, offset=0)]


def test_an_absent_or_junk_object_reads_as_none(tmp_path):
    assert translint.core_fields(str(tmp_path / "absent.bpf.o")) is None
    junk = tmp_path / "junk.bpf.o"
    junk.write_bytes(b"not an elf")
    assert translint.core_fields(str(junk)) is None


def test_the_uapi_names_come_from_both_header_trees(tmp_path):
    for path, text in (
            ("include/uapi/linux/ip.h",
             "struct iphdr {\n};\nunion u\n{\n};\nstruct fwd;\n"),
            ("tools/include/uapi/linux/bpf.h", "struct bpf_attr2 { int a; };"),
            ("include/linux/sched.h", "struct task_struct {\n};\n")):
        p = tmp_path / path
        p.parent.mkdir(parents=True)
        p.write_text(text)
    assert translint.uapi_structs(str(tmp_path)) == {"iphdr", "u", "bpf_attr2"}


# ---- the lint() wiring -----------------------------------------------------

@pytest.fixture
def scratch(tmp_path, monkeypatch):
    """A scratch repo whose core_fields() is stubbed: `objs` maps 'c' /
    'rust' to (fields, contexts), or None (unreadable)."""
    for d in ("bld/idiomatic", "progs/idiomatic", "c"):
        (tmp_path / d).mkdir(parents=True)
    monkeypatch.setattr(translint, "REPO", str(tmp_path))
    monkeypatch.setattr(translint, "C_OBJ_DIR", str(tmp_path / "c"))
    monkeypatch.setattr(translint, "C_PROGS", str(tmp_path / "c"))
    monkeypatch.setattr(translint, "uapi_structs", lambda _kernel: {"iphdr"})
    objs = {"c": ([PID, field("iphdr", "ttl"), field("ctx", "a")], {"ctx"}),
            "rust": ([], set())}
    calls = []

    def stub(path):
        calls.append(path)
        c_dir = str(tmp_path / "c") + os.sep
        return objs["c" if path.startswith(c_dir) else "rust"]
    monkeypatch.setattr(translint, "core_fields", stub)

    def run(src="", name="t"):
        (tmp_path / "progs" / "t.rs").write_text(src)
        (tmp_path / "progs" / f"{name}.rs").write_text(src)
        return [m for m in translint.lint(name) if m[1] == "core-field"]
    return run, objs, calls


@pytest.mark.parametrize("name", ["t", "idiomatic/t"])
def test_lint_reports_the_class(scratch, tmp_path, name):
    run, _objs, calls = scratch
    (level, cls, text), = run(name=name)
    assert (level, cls) == ("WARN", "core-field")
    assert "task_struct::pid" in text
    assert calls == [str(tmp_path / "c" / "t.bpf.o"),
                     str(tmp_path / "bld" / f"{name}.bpf.o")]


@pytest.mark.parametrize("allow, silent", [
    ("core-field", True), ("core-field:iter/task", True),
    ("core-field:tc", False), ("zero-init", False)])
def test_lint_honours_allow(scratch, allow, silent):
    run, _objs, _calls = scratch
    got = run(f"// translint: allow({allow}) — reason\n")
    assert (got == []) is silent


@pytest.mark.parametrize("missing", ["c", "rust"])
def test_an_unreadable_object_is_skipped(scratch, missing):
    run, objs, _calls = scratch
    objs[missing] = None
    assert run() == []


def test_the_pristine_c_object_is_read_mid_swap(scratch, tmp_path):
    run, _objs, calls = scratch
    (tmp_path / "c" / "t.bpf.o.corig").write_bytes(b"")
    run()
    assert calls[0] == str(tmp_path / "c" / "t.bpf.o.corig")
