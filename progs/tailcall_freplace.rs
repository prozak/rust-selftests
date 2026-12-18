// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

use bpf_rs_core::ctx::__sk_buff;
use bpf_rs_core::helpers::bpf_tail_call;
use bpf_rs_core::{bpf_map, bpf_object, maps};

bpf_map! {
    jmp_table {
        r#type: *const [i32; maps::PROG_ARRAY],
        max_entries: *const [i32; 1],
        key_size: *const [i32; 4],
        value_size: *const [i32; 4],
    }
}

#[no_mangle]
static mut count: i32 = 0;

#[link_section = "freplace"]
#[no_mangle]
extern "C" fn entry_freplace(skb: *const __sk_buff) -> i32 {
    unsafe { count += 1 };
    bpf_tail_call(skb as *const core::ffi::c_void, &jmp_table, 0);
    unsafe { count }
}

// The C names its license global `__license`; the build keeps only the C
// object's global names, so the macro's `_license` alone is dropped and
// the object would load as non-GPL.
#[link_section = "license"]
#[no_mangle]
static __license: [u8; 4] = bpf_rs_core::__lic_bytes::<4>("GPL");

bpf_object!("GPL");
