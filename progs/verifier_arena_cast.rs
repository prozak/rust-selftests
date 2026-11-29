// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_arena_cast.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_arena_cast.rs
// (include!d below): __kfunc_btf_root, untrusted_btf_id, untrusted_mem.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_arena_cast` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: __kfunc_btf_root map_value map_value_same_reg map_value_bounds map_value_or_null map_value_null_check_of_src ctx btf_id untrusted_btf_id untrusted_mem ref_released ref_leaked number stack spill_through_cast writes_through_cast callee_writes reads_through_cast callee_reads stale_spill_store stale_spill_store_r10 stale_spill_live_slot writes_arena_reads_stack stale_spill_live_slot_of_caller store_over_spilled_r10 r10_stored_to_arena fills_through_cast callee_writes_in_loop number_and_pointer pointer_and_number cast_user

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    map_value:
        __description("arena cast: a pointer to map value, it's a move"),
        __success,
        __retval("7"),
        __xlated("r6 = r0"),
        __xlated("r0 = *(u64 *)(r6 +0)");
    map_value_same_reg:
        __description("arena cast: a pointer to map value into the same register, it's removed"),
        __success,
        __retval("7"),
        __xlated("r7 = r0"),
        __xlated("r0 = *(u64 *)(r0 +0)"),
        __xlated("exit");
    map_value_bounds:
        __description("arena cast: bounds of map value are checked after the cast"),
        __failure,
        __msg("invalid access to map value, value_size=8 off=8 size=8");
    map_value_or_null:
        __description("arena cast: a pointer that may be NULL has to be checked after the cast"),
        __failure,
        __msg("R6 invalid mem access 'map_value_or_null'");
    map_value_null_check_of_src:
        __description("arena cast: NULL check of the pointer is for its copy too"),
        __success,
        __retval("7");
    ctx:
        __description("arena cast: a pointer to ctx"),
        __success,
        __log_level("2"),
        __msg("R6=ctx()");
    btf_id:
        __description("arena cast: a pointer to task_struct"),
        __success,
        __log_level("2"),
        __msg("R6=trusted_ptr_task_struct()");
    untrusted_btf_id:
        __description("arena cast: an untrusted pointer to task_struct, it's a move"),
        __success,
        __log_level("2"),
        __msg("R6=untrusted_ptr_task_struct()"),
        __xlated("r6 = r1");
    untrusted_mem:
        __description("arena cast: an untrusted pointer to kernel memory, it's a move"),
        __success,
        __log_level("2"),
        __msg("R6=rdonly_untrusted_mem(sz=0)"),
        __xlated("r6 = r1");
    ref_released:
        __description("arena cast: a reference is released through the copy"),
        __success,
        __retval("0");
    ref_leaked:
        __description("arena cast: a reference doesn't go away"),
        __failure,
        __msg("Unreleased reference");
    number:
        __description("arena cast: a number"),
        __success,
        __log_level("2"),
        __msg("R6=arena"),
        __xlated("w6 = w6");
    stack:
        __description("arena cast: a pointer to stack"),
        __success,
        __retval("7"),
        __log_level("2"),
        __msg("R6=fp-8");
    spill_through_cast:
        __description("arena cast: a pointer is spilled through the cast of a pointer to stack"),
        __success;
    callee_writes:
        __description("arena cast: the callee writes to the stack of the caller"),
        __success,
        __retval("7");
    callee_reads:
        __description("arena cast: the callee reads the stack of the caller"),
        __success,
        __retval("5");
    stale_spill_store:
        __description("arena cast: a store to arena doesn't replace what is spilled to the stack"),
        __failure,
        __msg("invalid access to map value, value_size=8 off=4096 size=1");
    stale_spill_store_r10:
        __description("arena cast: a store to arena doesn't replace what is spilled, stale r10"),
        __failure,
        __msg("invalid access to map value, value_size=8 off=4096 size=1");
    stale_spill_live_slot:
        __description("arena cast: a stack slot is live over a store to arena"),
        __success;
    stale_spill_live_slot_of_caller:
        __description("arena cast: a stack slot of the caller is live over a store to arena in the callee"),
        __success;
    store_over_spilled_r10:
        __description("arena cast: a pointer to map value is stored over r10 through the cast"),
        __failure,
        __msg("invalid access to map value, value_size=8 off=4096 size=1");
    r10_stored_to_arena:
        __description("arena cast: r10 is stored to arena, a pointer to map value is in the stack"),
        __failure,
        __msg("invalid access to map value, value_size=8 off=4096 size=1");
    callee_writes_in_loop:
        __description("arena cast: the callee writes to a local, the counter of the loop is in the stack"),
        __success;
    number_and_pointer:
        __description("arena cast: a number and a pointer at the same insn"),
        __failure,
        __msg("same addr_space_cast insn cannot be used with a number and with a pointer");
    pointer_and_number:
        __description("arena cast: a pointer and a number at the same insn"),
        __failure,
        __msg("same addr_space_cast insn cannot be used with a number and with a pointer");
    cast_user:
        __description("arena cast: the cast to as(1) of a pointer is a number"),
        __success,
        __log_level("2"),
        __msg("R6=scalar()");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types)]
#[repr(u64)]
enum arena__map_extra {
    __unique_value = 0x100000000000,
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct arena {
    r#type: *const [i32; 33],
    map_flags: *const [i32; 1024],
    max_entries: *const [i32; 4],
    map_extra: arena__map_extra,
}
unsafe impl Sync for arena {}

#[link_section = ".maps"]
#[no_mangle]
static arena: arena = arena {
    r#type: core::ptr::null(),
    map_flags: core::ptr::null(),
    max_entries: core::ptr::null(),
    map_extra: arena__map_extra::__unique_value,
};

bpf_map! {
    hash {
        r#type: *const [i32; 1],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const i64,
    }
}

extern "C" {
    fn bpf_task_acquire(a0: *mut c_void) -> *mut c_void;
    fn bpf_task_release(a0: *mut c_void);
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: map_value
extern "C" fn map_value() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 2;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            "if r0 == 0 goto 1f;",
            ".8byte 4295034559;",
            "r0 = *(u64 *)(r6 + 0);",
            "1:",
            "exit;",
            arena = sym arena,
            hash = sym hash,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: map_value_same_reg
extern "C" fn map_value_same_reg() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 2;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            "if r0 == 0 goto 1f;",
            "r7 = r0;",
            ".8byte 4295033023;",
            "r0 = *(u64 *)(r0 + 0);",
            "1:",
            "exit;",
            arena = sym arena,
            hash = sym hash,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: map_value_bounds
extern "C" fn map_value_bounds() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 2;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            "if r0 == 0 goto 1f;",
            ".8byte 4295034559;",
            "r0 = *(u64 *)(r6 + 8);",
            "1:",
            "exit;",
            arena = sym arena,
            hash = sym hash,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: map_value_or_null
extern "C" fn map_value_or_null() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 2;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            ".8byte 4295034559;",
            "r0 = *(u64 *)(r6 + 0);",
            "exit;",
            arena = sym arena,
            hash = sym hash,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: map_value_null_check_of_src
extern "C" fn map_value_null_check_of_src() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 2;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            ".8byte 4295034559;",
            "if r0 == 0 goto 1f;",
            "r0 = *(u64 *)(r6 + 0);",
            "1:",
            "exit;",
            arena = sym arena,
            hash = sym hash,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ctx
extern "C" fn ctx() {
    unsafe {
        core::arch::asm!(
            "r2 = {arena} ll;",
            ".8byte 4295038655;",
            "r0 = *(u32 *)(r6 + 0);",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: btf_id
extern "C" fn btf_id() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "call 158;",
            ".8byte 4295034559;",
            "r0 = *(u32 *)(r6 + 0);",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ref_released
extern "C" fn ref_released() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "call 158;",
            "r1 = r0;",
            "call {bpf_task_acquire};",
            "if r0 == 0 goto 1f;",
            ".8byte 4295033279;",
            "call {bpf_task_release};",
            "1:",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            bpf_task_acquire = sym bpf_task_acquire,
            bpf_task_release = sym bpf_task_release,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ref_leaked
extern "C" fn ref_leaked() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "call 158;",
            "r1 = r0;",
            "call {bpf_task_acquire};",
            "if r0 == 0 goto 1f;",
            ".8byte 4295033023;",
            "1:",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            bpf_task_acquire = sym bpf_task_acquire,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: number
extern "C" fn number() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r6 = 17592186044416 ll;",
            ".8byte 4295059135;",
            "r0 = *(u64 *)(r6 + 0);",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack
extern "C" fn stack() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r6 = r10;",
            "r6 += -8;",
            ".8byte 4295059135;",
            "r0 = 7;",
            "*(u64 *)(r6 + 0) = r0;",
            "r0 = *(u64 *)(r10 - 8);",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill_through_cast
extern "C" fn spill_through_cast() {
    unsafe {
        core::arch::asm!(
            "r2 = {arena} ll;",
            "r6 = r10;",
            "r6 += -8;",
            ".8byte 4295059135;",
            "*(u64 *)(r6 + 0) = r1;",
            "r2 = *(u64 *)(r10 - 8);",
            "r0 = *(u32 *)(r2 + 0);",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: writes_through_cast
extern "C" fn writes_through_cast(_p: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 4295037375;",
            "r0 = 7;",
            "*(u64 *)(r1 + 0) = r0;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_writes
extern "C" fn callee_writes() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r0 = 0;",
            "*(u64 *)(r10 - 8) = r0;",
            "r1 = r10;",
            "r1 += -8;",
            "call {writes_through_cast};",
            "r0 = *(u64 *)(r10 - 8);",
            "exit;",
            arena = sym arena,
            writes_through_cast = sym writes_through_cast,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: reads_through_cast
extern "C" fn reads_through_cast(_p: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call 7;",
            "if r0 == 0 goto +0;",
            ".8byte 4295059135;",
            "r0 = *(u64 *)(r6 + 0);",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_reads
extern "C" fn callee_reads() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r0 = 5;",
            "*(u64 *)(r10 - 8) = r0;",
            "r1 = r10;",
            "r1 += -8;",
            "call {reads_through_cast};",
            "exit;",
            arena = sym arena,
            reads_through_cast = sym reads_through_cast,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stale_spill_store
extern "C" fn stale_spill_store() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 2;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r9 = r0;",
            "r1 = r10;",
            "r1 += -8;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = 8;",
            "call 16;",
            "r7 = *(u64 *)(r10 - 16);",
            ".8byte 4295063487;",
            "r1 = r10;",
            "r1 += -24;",
            "*(u64 *)(r10 - 8) = r1;",
            "r0 = 0;",
            "*(u64 *)(r7 + 0) = r0;",
            "r8 = *(u64 *)(r10 - 8);",
            "r1 = 0;",
            "*(u64 *)(r10 - 24) = r1;",
            "r6 = 0;",
            "1:",
            "r1 = *(u64 *)(r10 - 24);",
            "r2 = r9;",
            "r2 += r1;",
            "r0 = *(u8 *)(r2 + 0);",
            "r1 += 1;",
            "*(u64 *)(r10 - 24) = r1;",
            "r3 = 4096;",
            "*(u64 *)(r8 + 0) = r3;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            hash = sym hash,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stale_spill_store_r10
extern "C" fn stale_spill_store_r10() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 2;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r9 = r0;",
            "r1 = r10;",
            "r1 += 0;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = 8;",
            "call 16;",
            "r7 = *(u64 *)(r10 - 16);",
            ".8byte 4295063487;",
            "r1 = r10;",
            "r1 += -24;",
            "*(u64 *)(r10 - 8) = r1;",
            "r0 = 0;",
            "*(u64 *)(r7 - 8) = r0;",
            "r8 = *(u64 *)(r10 - 8);",
            "r1 = 0;",
            "*(u64 *)(r10 - 24) = r1;",
            "r6 = 0;",
            "1:",
            "r1 = *(u64 *)(r10 - 24);",
            "r2 = r9;",
            "r2 += r1;",
            "r0 = *(u8 *)(r2 + 0);",
            "r1 += 1;",
            "*(u64 *)(r10 - 24) = r1;",
            "r3 = 4096;",
            "*(u64 *)(r8 + 0) = r3;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            hash = sym hash,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stale_spill_live_slot
extern "C" fn stale_spill_live_slot() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 2;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            "if r0 == 0 goto 3f;",
            "r9 = r0;",
            "call 7;",
            "r6 = r0;",
            "r1 = r10;",
            "r1 += -8;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = 8;",
            "call 16;",
            "r7 = *(u64 *)(r10 - 16);",
            ".8byte 4295063487;",
            "r1 = 0;",
            "if r6 == 0 goto 1f;",
            "r1 = 7;",
            "1:",
            "*(u64 *)(r10 - 8) = r1;",
            "if r6 == 1 goto +0;",
            "r1 = 0;",
            "*(u64 *)(r7 + 0) = r1;",
            "r1 = *(u64 *)(r10 - 8);",
            "r9 += r1;",
            "r0 = *(u8 *)(r9 + 0);",
            "3:",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            hash = sym hash,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: writes_arena_reads_stack
extern "C" fn writes_arena_reads_stack(_a: i64, _p: *mut c_void) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 4295037375;",
            "r0 = 0;",
            "*(u64 *)(r1 + 0) = r0;",
            "r0 = *(u64 *)(r2 + 0);",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stale_spill_live_slot_of_caller
extern "C" fn stale_spill_live_slot_of_caller() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 2;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            "if r0 == 0 goto 3f;",
            "r9 = r0;",
            "call 7;",
            "r6 = r0;",
            "r1 = r10;",
            "r1 += -8;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = 8;",
            "call 16;",
            "r7 = *(u64 *)(r10 - 16);",
            "r1 = 0;",
            "if r6 == 0 goto 1f;",
            "r1 = 7;",
            "1:",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = r7;",
            "r2 = r10;",
            "r2 += -8;",
            "call {writes_arena_reads_stack};",
            "r9 += r0;",
            "r0 = *(u8 *)(r9 + 0);",
            "3:",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            hash = sym hash,
            writes_arena_reads_stack = sym writes_arena_reads_stack,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_over_spilled_r10
extern "C" fn store_over_spilled_r10() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 2;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r9 = r0;",
            "*(u64 *)(r10 - 16) = r10;",
            "r7 = r10;",
            "r7 += -16;",
            ".8byte 4295063487;",
            "r1 = r9;",
            "r1 += 8;",
            "*(u64 *)(r7 + 0) = r1;",
            "r7 = *(u64 *)(r10 - 16);",
            "r1 = r10;",
            "r1 += -24;",
            "*(u64 *)(r10 - 8) = r1;",
            "r0 = 0;",
            "*(u64 *)(r7 - 8) = r0;",
            "r8 = *(u64 *)(r10 - 8);",
            "r1 = 0;",
            "*(u64 *)(r10 - 24) = r1;",
            "r6 = 0;",
            "1:",
            "r1 = *(u64 *)(r10 - 24);",
            "r2 = r9;",
            "r2 += r1;",
            "r0 = *(u8 *)(r2 + 0);",
            "r1 += 1;",
            "*(u64 *)(r10 - 24) = r1;",
            "r3 = 4096;",
            "*(u64 *)(r8 + 0) = r3;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            hash = sym hash,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: r10_stored_to_arena
extern "C" fn r10_stored_to_arena() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 2;",
            "r1 = {hash} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r9 = r0;",
            "r1 = r10;",
            "r1 += -8;",
            "*(u64 *)(r10 - 16) = r1;",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = 8;",
            "call 16;",
            "r7 = *(u64 *)(r10 - 16);",
            ".8byte 4295063487;",
            "r1 = r9;",
            "r1 += 8;",
            "*(u64 *)(r10 - 32) = r1;",
            "*(u64 *)(r7 + 0) = r10;",
            "r7 = *(u64 *)(r10 - 32);",
            "r1 = r10;",
            "r1 += -24;",
            "*(u64 *)(r10 - 8) = r1;",
            "r0 = 0;",
            "*(u64 *)(r7 - 8) = r0;",
            "r8 = *(u64 *)(r10 - 8);",
            "r1 = 0;",
            "*(u64 *)(r10 - 24) = r1;",
            "r6 = 0;",
            "1:",
            "r1 = *(u64 *)(r10 - 24);",
            "r2 = r9;",
            "r2 += r1;",
            "r0 = *(u8 *)(r2 + 0);",
            "r1 += 1;",
            "*(u64 *)(r10 - 24) = r1;",
            "r3 = 4096;",
            "*(u64 *)(r8 + 0) = r3;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            hash = sym hash,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fills_through_cast
extern "C" fn fills_through_cast(_p: *mut c_void, _v: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 4295037375;",
            "*(u64 *)(r1 + 0) = r2;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_writes_in_loop
extern "C" fn callee_writes_in_loop() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "1:",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = *(u64 *)(r10 - 8);",
            "call {fills_through_cast};",
            "r1 = *(u64 *)(r10 - 8);",
            "r1 += 1;",
            "*(u64 *)(r10 - 8) = r1;",
            "if r1 < 1000000 goto 1b;",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            fills_through_cast = sym fills_through_cast,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: number_and_pointer
extern "C" fn number_and_pointer() {
    unsafe {
        core::arch::asm!(
            "r2 = {arena} ll;",
            "r6 = r1;",
            "call 7;",
            "if r0 == 0 goto 1f;",
            "r6 = 4096;",
            "1:",
            ".8byte 4295059135;",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pointer_and_number
extern "C" fn pointer_and_number() {
    unsafe {
        core::arch::asm!(
            "r2 = {arena} ll;",
            "r6 = 4096;",
            "r7 = r1;",
            "call 7;",
            "if r0 == 0 goto 1f;",
            "r6 = r7;",
            "1:",
            ".8byte 4295059135;",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cast_user
extern "C" fn cast_user() {
    unsafe {
        core::arch::asm!(
            "r2 = {arena} ll;",
            ".8byte 281474976782015;",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

include!("hand/verifier_arena_cast.rs");

bpf_object!("GPL");
