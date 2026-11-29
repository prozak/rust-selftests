// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/arena_stack.c, translated
// by hand; include!d by the generated progs/arena_stack.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_map_lookup_elem, bpf_timer_init, bpf_timer_start};

/// bpf_timer_set_callback (helper 170) with the type of the naked timer_cb,
/// `int (void *map, void *key, void *val)` (bpf-rs-core's binding wants an
/// i64-returning callback).
#[inline(always)]
fn timer_set_callback(timer: *mut bpf_timer, cb: extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i32) -> i64 {
    let f: extern "C" fn(*mut bpf_timer, extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i32) -> i64 = unsafe { core::mem::transmute(170usize) };
    f(timer, cb)
}

// HAND: start_timer -- translate the C below (see the file comment)
//   SEC("syscall")
//   int start_timer(void *ctx)
//   {
//       struct elem *e;
//       int key = 0;
//
//       /* the program has to have an arena */
//       asm volatile ("" :: "r"(&arena));
//       e = bpf_map_lookup_elem(&timers, &key);
//       if (!e)
//           return 2;
//       bpf_timer_init(&e->t, &timers, 1 /* CLOCK_MONOTONIC */);
//       if (bpf_timer_set_callback(&e->t, timer_cb))
//           return 3;
//       return bpf_timer_start(&e->t, 0, 0) ? 4 : 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn start_timer(_ctx: *mut c_void) -> i32 {
    let key: i32 = 0;
    unsafe {
        // asm volatile ("" :: "r"(&arena)): the map's address in a register
        // is all it takes for the program to have an arena
        core::arch::asm!("/* {0} */", in(reg) &arena as *const _ as usize, options(nostack, preserves_flags));
        let e = bpf_map_lookup_elem(&timers, &key) as *mut elem;
        if e.is_null() {
            return 2;
        }
        let t = core::ptr::addr_of_mut!((*e).t);
        bpf_timer_init(t, &timers, 1 /* CLOCK_MONOTONIC */);
        if timer_set_callback(t, timer_cb) != 0 {
            return 3;
        }
        if bpf_timer_start(t, 0, 0) != 0 { 4 } else { 0 }
    }
}
