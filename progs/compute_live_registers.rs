// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/compute_live_registers.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/compute_live_registers.rs
// (include!d below): static_two, global_two, kfunc_implicit_arg.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py compute_live_registers` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: assign_chain arithmetics store load endian atomic atomic_load_acq_store_rel regular_call if1 if2 if3_jset_bug loop gotol may_goto ldimm64 ldabs addr_space_cast aux1 static_two global_two subprog_declared_args subprog1 aux2 subprog_ret_reg_pair gotox kfunc_implicit_arg kfunc_root

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    assign_chain:
        __log_level("2"),
        __msg(" 0: .......... (b7) r0 = 42"),
        __msg(" 1: 0......... (bf) r1 = r0"),
        __msg(" 2: .1........ (bf) r2 = r1"),
        __msg(" 3: ..2....... (bf) r3 = r2"),
        __msg(" 4: ...3...... (bf) r4 = r3"),
        __msg(" 5: ....4..... (bf) r5 = r4"),
        __msg(" 6: .....5.... (bf) r6 = r5"),
        __msg(" 7: ......6... (bf) r7 = r6"),
        __msg(" 8: .......7.. (bf) r8 = r7"),
        __msg(" 9: ........8. (bf) r9 = r8"),
        __msg("10: .........9 (bf) r0 = r9"),
        __msg("11: 0......... (95) exit");
    arithmetics:
        __log_level("2"),
        __msg("0: .......... (b7) r1 = 7"),
        __msg("1: .1........ (07) r1 += 7"),
        __msg("2: .......... (b7) r2 = 7"),
        __msg("3: ..2....... (b7) r3 = 42"),
        __msg("4: ..23...... (0f) r2 += r3"),
        __msg("5: .......... (b7) r0 = 0"),
        __msg("6: 0......... (95) exit");
    store:
        __log_level("2"),
        __msg("  1: .1........ (07) r1 += -8"),
        __msg("  2: .1........ (7a) *(u64 *)(r1 +0) = 7"),
        __msg("  3: .1........ (b7) r2 = 42"),
        __msg("  4: .12....... (7b) *(u64 *)(r1 +0) = r2"),
        __msg("  5: .12....... (7b) *(u64 *)(r1 +0) = r2"),
        __msg("  6: .......... (b7) r0 = 0");
    load:
        __log_level("2"),
        __msg("1: ....4..... (07) r4 += -8"),
        __msg("2: ....4..... (79) r5 = *(u64 *)(r4 +0)"),
        __msg("3: ....45.... (07) r4 += -8");
    endian:
        __log_level("2"),
        __msg("0: .1........ (61) r2 = *(u32 *)(r1 +0)"),
        __msg("1: ..2....... (d4) r2 = le64 r2"),
        __msg("2: ..2....... (bf) r0 = r2");
    atomic:
        __log_level("2"),
        __msg(" 8: 0......... (b7) r1 = 1"),
        __msg(" 9: 01........ (db) r1 = atomic64_fetch_add((u64 *)(r0 +0), r1)"),
        __msg("10: 01........ (c3) lock *(u32 *)(r0 +0) += r1"),
        __msg("11: 01........ (db) r1 = atomic64_xchg((u64 *)(r0 +0), r1)"),
        __msg("12: 01........ (bf) r2 = r0"),
        __msg("13: .12....... (bf) r0 = r1"),
        __msg("14: 012....... (db) r0 = atomic64_cmpxchg((u64 *)(r2 +0), r0, r1)");
    atomic_load_acq_store_rel:
        __log_level("2"),
        __msg("2: .12....... (db) store_release((u64 *)(r2 -8), r1)"),
        __msg("3: .......... (bf) r3 = r10"),
        __msg("4: ...3...... (db) r4 = load_acquire((u64 *)(r3 -8))");
    regular_call:
        __log_level("2"),
        __msg("4: .12....7.. (85) call bpf_trace_printk#6"),
        __msg("5: 0......7.. (0f) r0 += r7");
    if1:
        __log_level("2"),
        __msg("2: 012....... (25) if r1 > 0x7 goto pc+1"),
        __msg("3: ..2....... (bf) r0 = r2");
    if2:
        __log_level("2"),
        __msg("3: 0123...... (2d) if r1 > r3 goto pc+1"),
        __msg("4: ..2....... (bf) r0 = r2");
    if3_jset_bug:
        __log_level("2"),
        __msg("2: 012....... (45) if r1 & 0x7 goto pc+1");
    loop:
        __log_level("2"),
        __msg("0: .......... (b7) r1 = 0"),
        __msg("1: .1........ (b7) r2 = 7"),
        __msg("2: .12....... (25) if r1 > 0x7 goto pc+4"),
        __msg("3: .12....... (07) r1 += 1"),
        __msg("4: .12....... (27) r2 *= 2"),
        __msg("5: .12....... (05) goto pc+0"),
        __msg("6: .12....... (05) goto pc-5"),
        __msg("7: .......... (b7) r0 = 0"),
        __msg("8: 0......... (95) exit");
    gotol:
        __log_level("2"),
        __msg("2: .123...... (25) if r1 > 0x7 goto pc+2"),
        __msg("3: ..2....... (bf) r0 = r2"),
        __msg("4: 0......... (06) gotol pc+1"),
        __msg("5: ...3...... (bf) r0 = r3"),
        __msg("6: 0......... (95) exit");
    may_goto:
        __log_level("2"),
        __msg("0: .1........ (b7) r1 = 1"),
        __msg("1: .1........ (e5) may_goto pc+1"),
        __msg("2: .1........ (05) goto pc-3"),
        __msg("3: .1........ (bf) r0 = r1"),
        __msg("4: 0......... (95) exit");
    ldimm64:
        __log_level("2"),
        __msg("1: 0......... (18) r2 = 0x7"),
        __msg("3: 0.2....... (0f) r0 += r2");
    ldabs:
        __log_level("2"),
        __msg("2: ......67.. (30) r0 = *(u8 *)skb[42]"),
        __msg("3: 0.....67.. (0f) r7 += r0"),
        __msg("4: ......67.. (b7) r3 = 42"),
        __msg("5: ...3..67.. (50) r0 = *(u8 *)skb[r3 + 0]"),
        __msg("6: 0......7.. (0f) r7 += r0");
    addr_space_cast:
        __log_level("2"),
        __msg(" 6: .12345.... (85) call bpf_arena_alloc_pages"),
        __msg(" 7: 0......... (bf) r1 = addr_space_cast(r0, 0, 1)"),
        __msg(" 8: .1........ (b7) r2 = 42");
    subprog_declared_args:
        __log_level("2"),
        __msg("2: .1........ (85) call pc+"),
        __msg("5: .12....... (85) call pc+");
    subprog1:
        __log_level("2"),
        __msg("0: .......... (b7) r1 = 1"),
        __msg("1: .1........ (b7) r2 = 2"),
        __msg("2: .12....... (b7) r3 = 3"),
        __msg("3: .12....... (85) call pc+2"),
        __msg("4: .......... (b7) r0 = 0"),
        __msg("5: 0......... (95) exit"),
        __msg("6: .12....... (bf) r0 = r1"),
        __msg("7: 0.2....... (0f) r0 += r2"),
        __msg("8: 0......... (95) exit");
    subprog_ret_reg_pair:
        __load_if_JITed,
        __log_level("2"),
        __msg("0: .......... (85) call pc+2"),
        __msg("1: ..2....... (bf) r0 = r2"),
        __msg("2: 0......... (95) exit"),
        __msg("3: .......... (b7) r0 = 1"),
        __msg("4: 0......... (b7) r2 = 2"),
        __msg("5: 0.2....... (95) exit");
    gotox:
        __log_level("2"),
        __msg("2: .1........ (07) r1 += 8"),
        __msg("3: .1........ (79) r2 = *(u64 *)(r1 +0)"),
        __msg("4: ..2....... (b7) r3 = 1"),
        __msg("5: ..23...... (b7) r4 = 2"),
        __msg("6: ..234..... (0d) gotox r2"),
        __msg("7: ...3...... (bf) r0 = r3"),
        __msg("8: 0......... (95) exit"),
        __msg("9: ....4..... (bf) r0 = r4"),
        __msg("10: 0......... (95) exit");
    kfunc_implicit_arg:
        __log_level("2"),
        __msg(": .1234..... (85) call bpf_stream_vprintk");
}

bpf_map! {
    test_map {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const u64,
    }
}

bpf_map! {
    arena {
        r#type: *const [i32; 33],
        map_flags: *const [i32; 1024],
        max_entries: *const [i32; 1],
    }
}

#[allow(non_upper_case_globals)]
#[export_name = "kfunc_implicit_arg.___fmt"]
static kfunc_implicit_arg____fmt: [i8; 2] = [120, 0];

extern "C" {
    fn bpf_stream_vprintk(a0: i32, a1: *mut c_void, a2: *mut c_void, a3: u32) -> i32;
    fn bpf_arena_alloc_pages(a0: *mut c_void, a1: *mut c_void, a2: u32, a3: i32, a4: u64) -> *mut c_void;
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: assign_chain
extern "C" fn assign_chain() {
    unsafe {
        core::arch::asm!(
            "r0 = 42;",
            "r1 = r0;",
            "r2 = r1;",
            "r3 = r2;",
            "r4 = r3;",
            "r5 = r4;",
            "r6 = r5;",
            "r7 = r6;",
            "r8 = r7;",
            "r9 = r8;",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arithmetics
extern "C" fn arithmetics() {
    unsafe {
        core::arch::asm!(
            "r1 = 7;",
            "r1 += 7;",
            "r2 = 7;",
            "r3 = 42;",
            "r2 += r3;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: store
extern "C" fn store() {
    unsafe {
        core::arch::asm!(
            "r1 = r10;",
            "r1 += -8;",
            "*(u64 *)(r1 +0) = 7;",
            "r2 = 42;",
            "*(u64 *)(r1 +0) = r2;",
            "*(u64 *)(r1 +0) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: load
extern "C" fn load() {
    unsafe {
        core::arch::asm!(
            "r4 = r10;",
            "r4 += -8;",
            "r5 = *(u64 *)(r4 +0);",
            "r4 += -8;",
            "r0 = r5;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: endian
extern "C" fn endian() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 +0);",
            "r2 = le64 r2;",
            "r0 = r2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: atomic
extern "C" fn atomic() {
    unsafe {
        core::arch::asm!(
            "r2 = r10;",
            "r2 += -8;",
            "r1 = 0;",
            "*(u64 *)(r2 +0) = r1;",
            "r1 = {test_map} ll;",
            "call 1;",
            "if r0 == 0 goto 1f;",
            "r1 = 1;",
            "r1 = atomic_fetch_add((u64 *)(r0 +0), r1);",
            ".8byte 4291;",
            "r1 = xchg_64(r0 + 0, r1);",
            "r2 = r0;",
            "r0 = r1;",
            "r0 = cmpxchg_64(r2 + 0, r0, r1);",
            "1:",
            "exit;",
            test_map = sym test_map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: atomic_load_acq_store_rel
extern "C" fn atomic_load_acq_store_rel() {
    unsafe {
        core::arch::asm!(
            "r1 = 42;",
            "r2 = r10;",
            ".8byte 1172525552347;",
            "r3 = r10;",
            ".8byte 1103806084315;",
            "r0 = r4;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: regular_call
extern "C" fn regular_call() {
    unsafe {
        core::arch::asm!(
            "r7 = 1;",
            "r1 = r10;",
            "r1 += -8;",
            "r2 = 1;",
            "call 6;",
            "r0 += r7;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: if1
extern "C" fn if1() {
    unsafe {
        core::arch::asm!(
            "r0 = 1;",
            "r2 = 2;",
            "if r1 > 0x7 goto +1;",
            "r0 = r2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: if2
extern "C" fn if2() {
    unsafe {
        core::arch::asm!(
            "r0 = 1;",
            "r2 = 2;",
            "r3 = 7;",
            "if r1 > r3 goto +1;",
            "r0 = r2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: if3_jset_bug
extern "C" fn if3_jset_bug() {
    unsafe {
        core::arch::asm!(
            "r0 = 1;",
            "r2 = 2;",
            "if r1 & 0x7 goto +1;",
            "exit;",
            "r0 = r2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop
extern "C" fn r#loop() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "r2 = 7;",
            "if r1 > 0x7 goto +4;",
            "r1 += 1;",
            "r2 *= 2;",
            "goto +0;",
            "goto -5;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: gotol
extern "C" fn gotol() {
    unsafe {
        core::arch::asm!(
            "r2 = 42;",
            "r3 = 24;",
            "if r1 > 0x7 goto +2;",
            "r0 = r2;",
            "gotol +1;",
            "r0 = r3;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: may_goto
extern "C" fn may_goto() {
    unsafe {
        core::arch::asm!(
            "1:",
            "r1 = 1;",
            ".8byte 65765;",
            "goto 1b;",
            "r0 = r1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ldimm64
extern "C" fn ldimm64() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "r2 = 0x7 ll;",
            "r0 += r2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ldabs
extern "C" fn ldabs() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "r7 = 0;",
            "r0 = *(u8 *)skb[42];",
            "r7 += r0;",
            "r3 = 42;",
            ".8byte 12368;",
            "r7 += r0;",
            "r0 = r7;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "?fentry.s/__x64_sys_getpgid"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: addr_space_cast
extern "C" fn addr_space_cast() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r2 = 0;",
            "r3 = 1;",
            "r4 = 0;",
            "r5 = 0;",
            "call {bpf_arena_alloc_pages};",
            "r1 = addr_space_cast(r0, 0, 1);",
            "r2 = 42;",
            "*(u64 *)(r1 +0) = r2;",
            "r0 = 0;",
            "exit;",
            bpf_arena_alloc_pages = sym bpf_arena_alloc_pages,
            arena = sym arena,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: aux1
extern "C" fn aux1() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += r2;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog_declared_args
extern "C" fn subprog_declared_args() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "call {static_two};",
            "r1 = 1;",
            "r2 = 2;",
            "call {global_two};",
            "r0 = 0;",
            "exit;",
            static_two = sym static_two,
            global_two = sym global_two,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog1
extern "C" fn subprog1() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "call {aux1};",
            "r0 = 0;",
            "exit;",
            aux1 = sym aux1,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: aux2
extern "C" fn aux2() -> u128 {
    unsafe {
        core::arch::asm!(
            "r0 = 1;",
            "r2 = 2;",
            "exit;",
            options(nostack, noreturn)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog_ret_reg_pair
extern "C" fn subprog_ret_reg_pair() {
    unsafe {
        core::arch::asm!(
            "call {aux2};",
            "r0 = r2;",
            "exit;",
            aux2 = sym aux2,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: gotox
extern "C" fn gotox() {
    unsafe {
        core::arch::asm!(
            ".pushsection .jumptables,\"\",@progbits;",
            "jt0_0:",
            ".quad l0_0 - socket;",
            ".quad l1_0 - socket;",
            ".size jt0_0, 16;",
            ".global jt0_0;",
            ".popsection;",
            "r1 = jt0_0 ll;",
            "r1 += 8;",
            "r2 = *(u64 *)(r1 + 0);",
            "r3 = 1;",
            "r4 = 2;",
            ".8byte 525;",
            "l0_0:",
            "r0 = r3;",
            "exit;",
            "l1_0:",
            "r0 = r4;",
            "exit;",
            options(nostack)
        );
    }
}

// kfunc_root: the C's reference to each kfunc the asm calls, for its
// BTF prototype (llc emits one only for a real call or address load).
#[no_mangle]
#[inline(never)]
extern "C" fn kfunc_root() {
    unsafe {
        bpf_arena_alloc_pages(core::ptr::null_mut(), core::ptr::null_mut(), 0, 0, 0);
    }
}

include!("hand/compute_live_registers.rs");

bpf_object!("GPL");
