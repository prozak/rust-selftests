// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

// Direct translation of tools/testing/selftests/bpf/progs/unwind_attach.c,
// bpf-rs-core idiom.
//
// The targets are global_unwinds() and global_never_unwinds() in
// verifier_unwind.c: prog_tests/unwind_attach.c loads that object and
// attaches these programs to its subprograms one at a time.
//
// The C writes unwind_exit as a raw insn,
// BPF_RAW_INSN(BPF_JMP | BPF_EXIT, 0, BPF_UNWIND_EXIT, 0, 0): `.8byte 4245`
// (0x1095) here.

use bpf_rs_core::bpf_object;
use btf_macros::btf_tag;

extern "C" {
    fn bpf_throw(cookie: u64);
}

#[no_mangle]
static mut fentry_cnt: i32 = 0;

// BPF_PROG(fentry_unwind): no arguments
#[link_section = "?fentry/global_unwinds"]
#[no_mangle]
extern "C" fn fentry_unwind(_ctx: *const u64) -> i32 {
    unsafe { fentry_cnt += 1 };
    0
}

#[link_section = "?fexit/global_unwinds"]
#[no_mangle]
extern "C" fn fexit_unwind(_ctx: *const u64) -> i32 {
    0
}

#[link_section = "?freplace/global_unwinds"]
#[no_mangle]
extern "C" fn freplace_returns() -> u64 {
    9
}

#[link_section = "?freplace/global_unwinds"]
#[no_mangle]
// BPF_NAKED: freplace_unwinds
extern "C" fn freplace_unwinds() -> u64 {
    unsafe { core::arch::asm!("r0 = 3;", ".8byte 4245;", options(noreturn)) }
}

// Not naked: the argument has to have a name in BTF
//
// An early return, not the C's `if (cookie) asm`: the verifier rejects an insn
// after unwind_exit that nothing jumps to, so the asm has to fall through into
// the `return 0` as in clang's object (see progs/hand/verifier_unwind.rs).
#[no_mangle]
#[inline(never)]
extern "C" fn throws_cb(cookie: u64) -> i32 {
    if cookie == 0 {
        return 0;
    }
    unsafe { core::arch::asm!("r0 = 3", ".8byte 4245", out("r0") _, options(nostack)) };
    0
}

// It has no unwind_exit, so it can replace a subprog that cannot unwind
#[btf_tag(decl_tag = "exception_callback:throws_cb")]
#[link_section = "?freplace/global_never_unwinds"]
#[no_mangle]
extern "C" fn freplace_throws() -> u64 {
    unsafe { bpf_throw(1) };
    0
}

bpf_object!("GPL");
