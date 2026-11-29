// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/exceptions_dead_subprog.c, translated
// by hand; include!d by the generated progs/exceptions_dead_subprog.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::vload;
use btf_macros::btf_tag;

// HAND: dead_subprog -- translate the C below (see the file comment)
//   /* Only called from dead code, hence removed as a whole before the JIT runs. */
//   static __noinline int dead_subprog(struct __sk_buff *ctx)
//   {
//       return ctx->len;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn dead_subprog(ctx: *mut __sk_buff) -> i32 {
    unsafe { vload!((*ctx).len) as i32 }
}

// HAND: exception_cb_behind_dead_subprog_cb -- translate the C below (see the file comment)
//   __noinline int exception_cb_behind_dead_subprog_cb(u64 cookie)
//   {
//       return 42;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn exception_cb_behind_dead_subprog_cb(_cookie: u64) -> i32 {
    42
}

// HAND: exception_cb_behind_dead_subprog -- translate the C below (see the file comment)
//   /*
//    * libbpf appends the exception callback behind the subprograms reached by
//    * calls, so removing the dead one compacts subprog_info[] underneath the
//    * callback's index.
//    */
//   SEC("?tc")
//   __exception_cb(exception_cb_behind_dead_subprog_cb)
//   __success __retval(42)
//   int exception_cb_behind_dead_subprog(struct __sk_buff *ctx)
//   {
//       if (never)
//           return dead_subprog(ctx);
//       bpf_throw(0);
//       return 0;
//   }
// __exception_cb(exception_cb_behind_dead_subprog_cb)
#[btf_tag(decl_tag = "exception_callback:exception_cb_behind_dead_subprog_cb")]
#[link_section = "?tc"]
#[no_mangle]
extern "C" fn exception_cb_behind_dead_subprog(ctx: *mut __sk_buff) -> i32 {
    if unsafe { core::ptr::read_volatile(core::ptr::addr_of!(never)) } != 0 {
        return dead_subprog(ctx);
    }
    unsafe {
        bpf_throw(0);
    }
    0
}
