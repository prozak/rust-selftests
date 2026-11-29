// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/arena_race.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/arena_race.rs
// (include!d below): alloc_old, free_page, try_realloc, deferred_free_prog, trace_free_worker, trace_free_worker_ret, trace_zap.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py arena_race` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: alloc_old free_page try_realloc deferred_free_prog trace_free_worker trace_free_worker_ret trace_zap

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_object, btf_type_tags};
use core::ffi::c_void;

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
btf_type_tags! {
    realloc_ptr: arena;
    ptr: arena;
}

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
    max_entries: *const [i32; 1024],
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

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut realloc_ptr: *mut c_void = core::ptr::null_mut();

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut page_idx: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut ptr: *mut c_void = core::ptr::null_mut();

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut current_marker: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut realloc_after_free: bool = false;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut marker_seq: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut skip: bool = false;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut target_tid: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut pause_on_zap: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut zap_entered: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut release: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut timed_out: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut trigger_pid_tgid: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut trigger_syscall: i64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut deferred_free: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut worker_armed: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut worker_exited: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static old_marker: u64 = 1229801703532086340;

#[no_mangle]
#[allow(non_upper_case_globals)]
static new_marker: u64 = 6148933456521300104;

extern "C" {
    fn bpf_arena_alloc_pages(a0: *mut c_void, a1: *mut c_void, a2: u32, a3: i32, a4: u64) -> *mut c_void;
    fn bpf_arena_free_pages(a0: *mut c_void, a1: *mut c_void, a2: u32);
}

include!("hand/arena_race.rs");

bpf_object!("GPL");
