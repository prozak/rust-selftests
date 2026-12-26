// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Direct translation of
// tools/testing/selftests/bpf/progs/test_core_read_macros.c, bpf-rs-core
// idiom.
//
// The C source chases a self-referencing `next` pointer twice and reads the
// final `func` field, for a kernel and for a user pointer, each once with
// BPF_PROBE_READ[_USER] and once with BPF_CORE_READ[_USER]. Every field offset
// is a CO-RE relocation here, as in the C object: `callback_head` comes from
// vmlinux.h there, whose types all carry `preserve_access_index`, so even the
// two "PROBE" chains are relocated.
//
// `callback_head___shuffled` is the point of the test. Its local order is
// `func`, `next`; the kernel's `struct callback_head` is `next`, `func`.
// libbpf drops the `___shuffled` suffix and rewrites the offsets, and the
// consumer (prog_tests/core_read_macros.c) fills its memory in the kernel's
// order, so a read or store left at the local offset fails the test.

use bpf_rs_core::bpf_object;
use bpf_rs_core::helpers::{bpf_get_current_pid_tgid, bpf_probe_read_kernel, bpf_probe_read_user};
use btf::BtfType;
use btf_macros::btf;
use core::ffi::c_void;
use core::mem::{size_of, zeroed, MaybeUninit};

// `func` is a function pointer in the C, which a `#[btf]` member cannot be
// (btf has no `BtfType` for `fn`). Only its value is read, and libbpf
// matches any pointer member with any other.
#[btf]
pub struct callback_head {
    pub next: *mut callback_head,
    pub func: *mut u8,
}

#[btf]
pub struct callback_head___shuffled {
    pub func: *mut u8,
    pub next: *mut callback_head___shuffled,
}

// A `#[btf]` type is a zero-sized view. Its carrier is the struct with the
// members, under the C name in BTF: the type of everything in memory.
type CallbackHead = <callback_head as BtfType>::Carrier;
type CallbackHeadShuffled = <callback_head___shuffled as BtfType>::Carrier;

#[no_mangle]
static mut k_probe_in: CallbackHead = unsafe { zeroed() };

#[no_mangle]
static mut k_core_in: CallbackHeadShuffled = unsafe { zeroed() };

#[no_mangle]
static mut u_probe_in: *mut CallbackHead = core::ptr::null_mut();

#[no_mangle]
static mut u_core_in: *mut CallbackHeadShuffled = core::ptr::null_mut();

#[no_mangle]
static mut k_probe_out: isize = 0;

#[no_mangle]
static mut u_probe_out: isize = 0;

#[no_mangle]
static mut k_core_out: isize = 0;

#[no_mangle]
static mut u_core_out: isize = 0;

#[no_mangle]
static mut my_pid: i32 = 0;

// bpf_probe_read_user with the signature of the crate's bpf_probe_read_kernel.
#[inline(always)]
fn probe_read_user<T>(dst: &mut T, size: u32, src: *const c_void) -> i64 {
    bpf_probe_read_user(dst as *mut T as *mut c_void, size, src)
}

// One hop: read the pointer-sized member at `$src`, a relocated address. This
// macro and the next expand inside the `unsafe` block of `handler`.
macro_rules! read_ptr {
    ($read:ident, $src:expr) => {{
        let src = $src as *const c_void;
        let mut val = MaybeUninit::<*mut c_void>::uninit();
        $read(&mut val, size_of::<*mut c_void>() as u32, src);
        val.assume_init()
    }};
}

// BPF_PROBE_READ(src, next, next, func) and its _CORE_ and _USER variants:
// read src->next, then ->next again, then the resulting object's ->func.
macro_rules! read_chain {
    ($read:ident, $ty:ty, $src:expr) => {{
        let head = $src as *const $ty;
        let head = read_ptr!($read, (*head).next().as_ptr()) as *const $ty;
        let head = read_ptr!($read, (*head).next().as_ptr()) as *const $ty;
        read_ptr!($read, (*head).func().as_ptr()) as isize
    }};
}

#[link_section = "raw_tracepoint/sys_enter"]
#[no_mangle]
extern "C" fn handler(_ctx: *const c_void) -> i32 {
    let pid = (bpf_get_current_pid_tgid() >> 32) as i32;
    if unsafe { my_pid } != pid {
        return 0;
    }

    unsafe {
        // next pointers for kernel address space have to be initialized from
        // BPF side, user-space mmaped addresses are still user-space addresses.
        // Both stores are relocated, so they land where the reads below look.
        let kp = &raw mut k_probe_in;
        *(*(kp as *const callback_head)).next().as_mut_ptr() = kp as *mut callback_head;
        let kc = &raw mut k_core_in;
        *(*(kc as *const callback_head___shuffled)).next().as_mut_ptr() =
            kc as *mut callback_head___shuffled;

        k_probe_out = read_chain!(bpf_probe_read_kernel, callback_head, kp);
        k_core_out = read_chain!(bpf_probe_read_kernel, callback_head___shuffled, kc);
        u_probe_out = read_chain!(probe_read_user, callback_head, u_probe_in);
        u_core_out = read_chain!(probe_read_user, callback_head___shuffled, u_core_in);
    }

    0
}

bpf_object!("GPL");
