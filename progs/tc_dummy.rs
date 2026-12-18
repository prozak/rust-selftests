// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Direct translation of tools/testing/selftests/bpf/progs/tc_dummy.c
// (bpf-rs-core idiom). Trivial TC program used as a tail-call target in
// tailcall_hierarchy tests; it always returns 1.

use bpf_rs_core::bpf_object;
use bpf_rs_core::ctx::__sk_buff;

#[link_section = "tc"]
#[no_mangle]
extern "C" fn entry(_skb: *const __sk_buff) -> i32 {
    1
}

// The C names its license global `__license`; the build keeps only the C
// object's global names, so the macro's `_license` alone is dropped and
// the object would load as non-GPL.
#[link_section = "license"]
#[no_mangle]
static __license: [u8; 4] = bpf_rs_core::__lic_bytes::<4>("GPL");

bpf_object!("GPL");
