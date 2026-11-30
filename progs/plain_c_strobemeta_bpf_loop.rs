// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/plain_c_strobemeta_bpf_loop.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_strobemeta_bpf_loop.rs
// (include!d below): read_var_callback, on_event.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_strobemeta_bpf_loop` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: read_var_callback on_event

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    on_event:
        __success;
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct strobe_map_descr {
    id: u64,
    tag_len: i16,
    cnt: i16,
    key_lens: [u16; 20],
    val_lens: [u16; 20],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct strobemeta_payload {
    req_id: i64,
    req_meta_valid: u8,
    int_vals_set_mask: u64,
    int_vals: [i64; 2],
    str_lens: [u16; 25],
    map_descrs: [strobe_map_descr; 100],
    payload: [i8; 4125],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct strobe_value_loc {
    tls_mode: i64,
    offset: i64,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct strobemeta_cfg {
    req_meta_idx: i64,
    int_locs: [strobe_value_loc; 2],
    str_locs: [strobe_value_loc; 25],
    map_locs: [strobe_value_loc; 100],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct read_var_ctx {
    data: *mut strobemeta_payload,
    tls_base: *mut c_void,
    cfg: *mut strobemeta_cfg,
    payload_off: u64,
    value: *mut c_void,
    r#type: u32,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct strobelight_bpf_sample {
    ktime: u64,
    comm: [i8; 16],
    pid: u32,
    user_stack_id: i32,
    kernel_stack_id: i32,
    has_meta: i32,
    metadata: strobemeta_payload,
    dummy_safeguard: i8,
}

bpf_map! {
    sample_heap {
        r#type: *const [i32; 6],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const strobelight_bpf_sample,
    }
}

bpf_map! {
    stacks_1 {
        r#type: *const [i32; 7],
        max_entries: *const [i32; 16],
        key_size: *const [i32; 4],
        value_size: *const [i32; 1016],
    }
}

bpf_map! {
    stacks_0 {
        r#type: *const [i32; 7],
        max_entries: *const [i32; 16],
        key_size: *const [i32; 4],
        value_size: *const [i32; 1016],
    }
}

bpf_map! {
    samples {
        r#type: *const [i32; 4],
        max_entries: *const [i32; 32],
        key_size: *const [i32; 4],
        value_size: *const [i32; 4],
    }
}

bpf_map! {
    strobemeta_cfgs {
        r#type: *const [i32; 6],
        max_entries: *const [i32; 32],
        key: *const u32,
        value: *const strobemeta_cfg,
    }
}

include!("hand/plain_c_strobemeta_bpf_loop.rs");

bpf_object!("GPL");
