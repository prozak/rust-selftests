// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_trip_count.c, translated
// by hand; include!d by the generated progs/verifier_trip_count.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_ringbuf_reserve, bpf_ringbuf_submit};

// no_widen_dynptr_kfunc_arg's C loop has `#pragma clang loop unroll(disable)`,
// and the test is about the loop. Rust has no such pragma (#4): at the
// default opt-level 3 the four calls come out in a row. Optimizing for size
// keeps the loop; every other function of the object is naked asm or one of
// the two small bodies below.
// RUSTC_OPT_LEVEL: s

// HAND: global_noop_counter -- translate the C below (see the file comment)
//   /* Even a no-op global callee can be freplaced with one that writes to *p. */
//   __noinline int global_noop_counter(__u64 *p)
//   {
//       return 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn global_noop_counter(_p: *mut u64) -> i32 {
    0
}

// HAND: no_widen_dynptr_kfunc_arg -- translate the C below (see the file comment)
//   /*
//    * A dynptr/iter/irq/res_spin_lock call initializes a stack object through a
//    * pointer argument, which acts like a spill base: the induction variable
//    * computing that argument's varying stack offset must not be widened, otherwise
//    * the slot can't be resolved. Here each iteration constructs an xdp dynptr at
//    * &dptrs[i].
//    */
//   SEC("xdp")
//   __success
//   __log_level(2)
//   __flag(BPF_F_TEST_STATE_FREQ)
//   ONCE
//   #ifndef __clang__
//   __skip("GCC emits a stack-pointer loop condition the verifier cannot resolve")
//   #endif
//   int no_widen_dynptr_kfunc_arg(struct xdp_md *ctx)
//   {
//       struct bpf_dynptr dptrs[4];
//       int i;
//
//   #ifdef __clang__
//   #pragma clang loop unroll(disable)
//   #else
//   #pragma GCC unroll 0
//   #endif
//       for (i = 0; i < 4; i++)
//           bpf_dynptr_from_xdp(ctx, 0, &dptrs[i]);
//
//       return 0;
//   }
#[link_section = "xdp"]
#[no_mangle]
extern "C" fn no_widen_dynptr_kfunc_arg(ctx: *mut xdp_md) -> i32 {
    // struct bpf_dynptr dptrs[4]: __u64 __opaque[2] each
    let mut dptrs = core::mem::MaybeUninit::<[[u64; 2]; 4]>::uninit();
    let base = dptrs.as_mut_ptr() as *mut [u64; 2];
    let mut i = 0;

    while i < 4 {
        unsafe {
            bpf_dynptr_from_xdp(ctx as *mut c_void, 0, base.add(i) as *mut c_void);
        }
        i += 1;
    }
    0
}

// HAND: loop_takes_reference_once -- translate the C below (see the file comment)
//   SEC("socket")
//   __success __retval(0)
//   int loop_takes_reference_once(void *ctx)
//   {
//       __u64 *sum = NULL;
//       int i;
//
//       bpf_for(i, 0, nr_vals) {
//           if (i >= 64 || !vals[i])
//               continue;
//           if (!sum) {
//               sum = bpf_ringbuf_reserve(&ringbuf, sizeof(*sum), 0);
//               if (!sum)
//                   break;
//               *sum = 0;
//           }
//           *sum += vals[i];
//       }
//       if (sum)
//           bpf_ringbuf_submit(sum, 0);
//       return 0;
//   }
#[link_section = "socket"]
#[no_mangle]
extern "C" fn loop_takes_reference_once(_ctx: *mut c_void) -> i32 {
    let mut sum: *mut u64 = core::ptr::null_mut();
    // struct bpf_iter_num: __u64 __opaque[1]
    let mut it = core::mem::MaybeUninit::<u64>::uninit();
    let itp = it.as_mut_ptr() as *mut c_void;

    unsafe {
        // bpf_for(i, 0, nr_vals)
        bpf_iter_num_new(itp, 0, nr_vals as i32);
        loop {
            let t = bpf_iter_num_next(itp) as *mut i32;
            if t.is_null() {
                break;
            }
            let i = *t;
            if i < 0 || (i as u64) >= nr_vals {
                break;
            }
            if i >= 64 || vals[i as usize] == 0 {
                continue;
            }
            if sum.is_null() {
                sum = bpf_ringbuf_reserve(&ringbuf, 8, 0) as *mut u64;
                if sum.is_null() {
                    break;
                }
                *sum = 0;
            }
            *sum = (*sum).wrapping_add(vals[i as usize]);
        }
        bpf_iter_num_destroy(itp);
        if !sum.is_null() {
            bpf_ringbuf_submit(sum as *mut c_void, 0);
        }
    }
    0
}
