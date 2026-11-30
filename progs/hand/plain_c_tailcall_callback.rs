// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_tailcall_callback.c, translated
// by hand; include!d by the generated progs/plain_c_tailcall_callback.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_loop, bpf_strtoul, bpf_tail_call};

// A fixed-size array-literal copy gets MemCpyOpt-recognized and rewritten
// to an unresolvable bpf_arena_memcpy kfunc call; a volatile-byte loop is
// the one pattern the optimizer cannot merge into a memcpy.
#[inline(always)]
unsafe fn vcopy(dst: *mut u8, src: *const u8, len: usize) {
    let mut i = 0usize;
    while i < len {
        core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i)));
        i += 1;
    }
}

// bpf_test_utils.h's clobber_regs_stack(): a helper call over a stack
// buffer, then __sink(tmp).
#[inline(always)]
fn clobber_regs_stack() {
    const SRC: [u8; 10] = *b"123456789\0";
    let mut tmp_str = [0u8; 10];
    unsafe { vcopy(tmp_str.as_mut_ptr(), SRC.as_ptr(), tmp_str.len()) };
    let mut tmp: u64 = 0;
    bpf_strtoul(
        tmp_str.as_ptr() as *const c_void,
        tmp_str.len() as u64,
        0,
        &mut tmp as *mut u64 as *mut c_void,
    );
    unsafe {
        core::arch::asm!("{0} = {0}", inout(reg) tmp, options(nostack, preserves_flags));
    }
    let _ = tmp;
}

// bpf_misc.h's __sink(expr), `asm volatile("" : "+g"(expr))`. An empty asm
// block on a constant leaves a line_info record without an insn of its own
// ("Invalid line_info[..].insn_off" at load); the self-move is one real
// insn.
#[inline(always)]
fn sink_i32(v: i32) {
    let mut v = v;
    unsafe {
        core::arch::asm!("{0} = {0}", inout(reg) v, options(nostack, preserves_flags));
    }
    let _ = v;
}

// The C callbacks are `int (int index, void *)`; bpf_loop()'s binding takes
// the kernel's `long (u64, void *)`.
#[inline(always)]
fn loop_cb(f: extern "C" fn(i32, *mut c_void) -> i32) -> extern "C" fn(u64, *mut c_void) -> i64 {
    unsafe { core::mem::transmute(f) }
}

// HAND: classifier_0 -- translate the C below (see the file comment)
//   SEC("tc")
//   __auxiliary
//   int classifier_0(struct __sk_buff *skb)
//   {
//       return 0;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn classifier_0(_skb: *mut __sk_buff) -> i32 {
    0
}

// HAND: subprog_tail0 -- translate the C below (see the file comment)
//   static __noinline
//   int subprog_tail0(struct __sk_buff *skb)
//   {
//       int ret = 0;
//
//       bpf_tail_call_static(skb, &jmp_table, 0);
//       return ret;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn subprog_tail0(skb: *mut __sk_buff) -> i32 {
    let ret: i32 = 0;

    bpf_tail_call(skb as *const c_void, &jmp_table, 0);
    ret
}

// HAND: callback_loop -- translate the C below (see the file comment)
//   static __noinline
//   int callback_loop(int index, void **cb_ctx)
//   {
//       int ret;
//
//       ret = subprog_tail0(*cb_ctx);
//       return ret ? 1 : 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn callback_loop(_index: i32, cb_ctx: *mut c_void) -> i32 {
    let ret = subprog_tail0(unsafe { *(cb_ctx as *mut *mut __sk_buff) });
    if ret != 0 { 1 } else { 0 }
}

// HAND: callback_empty -- translate the C below (see the file comment)
//   static __noinline
//   int callback_empty(int index, void *data)
//   {
//       return 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn callback_empty(_index: i32, _data: *mut c_void) -> i32 {
    0
}

// HAND: tailcall_callback_1 -- translate the C below (see the file comment)
//   /* callback involving subprog with tail call is rejected */
//   SEC("tc")
//   __failure
//   __msg("cannot tail call within callback")
//   int tailcall_callback_1(struct __sk_buff *skb)
//   {
//       clobber_regs_stack();
//
//       bpf_loop(1, callback_loop, &skb, 0);
//       return 0;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn tailcall_callback_1(skb: *mut __sk_buff) -> i32 {
    let mut skb = skb;

    clobber_regs_stack();

    bpf_loop(1, loop_cb(callback_loop), &mut skb as *mut *mut __sk_buff as *mut c_void, 0);
    0
}

// HAND: tailcall_callback_2 -- translate the C below (see the file comment)
//   /* subprogs with tailcall do not affect no-tailcall callback */
//   SEC("tc")
//   __success __retval(0)
//   int tailcall_callback_2(struct __sk_buff *skb)
//   {
//       int ret;
//
//       clobber_regs_stack();
//
//       ret = subprog_tail0(skb);
//       __sink(ret);
//
//       bpf_loop(1, callback_empty, NULL, 0);
//       return 0;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn tailcall_callback_2(skb: *mut __sk_buff) -> i32 {
    clobber_regs_stack();

    let ret = subprog_tail0(skb);
    sink_i32(ret);

    bpf_loop(1, loop_cb(callback_empty), core::ptr::null_mut(), 0);
    0
}
