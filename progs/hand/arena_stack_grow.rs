// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/arena_stack_grow.c, translated
// by hand; include!d by the generated progs/arena_stack_grow.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_get_smp_processor_id, bpf_loop};

// HAND: is_freed -- translate the C below (see the file comment)
//   static long is_freed(__u64 i, void *ctx)
//   {
//       return *(volatile int *)&freed != 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn is_freed(_i: u64, _ctx: *mut c_void) -> i64 {
    (unsafe { core::ptr::read_volatile(core::ptr::addr_of!(freed)) } != 0) as i64
}

// HAND: wait_for_worker -- translate the C below (see the file comment)
//   /* The old pages are queued. Keep outer_cb() here until the worker has preempted it. */
//   SEC("fexit/arena_free_pages")
//   int wait_for_worker(void *ctx)
//   {
//       if (nest && !bpf_get_smp_processor_id()) {
//           waited = 1;
//           bpf_loop(1 << 23, is_freed, NULL, 0);
//       }
//       return 0;
//   }
#[link_section = "fexit/arena_free_pages"]
#[no_mangle]
extern "C" fn wait_for_worker(_ctx: *mut c_void) -> i32 {
    unsafe {
        if nest != 0 && bpf_get_smp_processor_id() == 0 {
            waited = 1;
            bpf_loop(1 << 23, is_freed, core::ptr::null_mut::<c_void>(), 0);
        }
    }
    0
}
