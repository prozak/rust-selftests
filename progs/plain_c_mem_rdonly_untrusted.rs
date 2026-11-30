// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of progs/plain_c_mem_rdonly_untrusted.c: offset_not_tracked of
// progs/mem_rdonly_untrusted.c with a plain counted loop in place of
// bpf_for() (progs/mem_rdonly_untrusted.rs has the bpf_iter_num one).

use core::ffi::c_void;
use core::ptr::null;

use bpf_rs_core::bpf_object;

extern "C" {
    fn bpf_rdonly_cast(obj: *const c_void, btf_id: u32) -> *mut c_void;
}

bpf_rs_core::test_tags! {
    offset_not_tracked: __success;
}

#[link_section = "socket"]
#[no_mangle]
extern "C" fn offset_not_tracked(_ctx: *const c_void) -> i32 {
    unsafe {
        let mut p = bpf_rdonly_cast(null(), 0) as *const i32;
        let mut s: i32 = 0;
        let mut i: i32 = 0;
        while i < 1000 * 1000 * 1000 {
            p = p.add(1);
            s = s.wrapping_add(*p);
            i += 1;
        }
        s
    }
}

bpf_object!("GPL");
