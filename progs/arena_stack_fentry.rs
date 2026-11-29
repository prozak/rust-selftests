// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Direct translation of tools/testing/selftests/bpf/progs/arena_stack_fentry.c,
// bpf-rs-core idiom. prog_tests/arena_stack.c sets the attach target: a
// subprogram of arena_stack.c.

use bpf_rs_core::bpf_object;

// BPF_PROG(on_entry): no arguments
#[link_section = "fentry"]
#[no_mangle]
extern "C" fn on_entry(_ctx: *const u64) -> i32 {
    0
}

bpf_object!("GPL");
