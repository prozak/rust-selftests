// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_loop_latch.c, translated
// by hand; include!d by the generated progs/verifier_loop_latch.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_map_lookup_elem, bpf_probe_read_kernel};

// #define READ(dst)	bpf_probe_read_kernel(&dst, sizeof(dst), &word)
#[inline(always)]
fn read_word(dst: &mut core::mem::MaybeUninit<u64>) -> bool {
    bpf_probe_read_kernel(dst, 8, core::ptr::addr_of!(word) as *const c_void) != 0
}

// #define FRAMES(name, max)
//   int name(void *ctx)
//   {
//       int i, j, n, idx = 0, frames = 0;
//       u64 a, b, c, d, e, *out;
//       u32 zero = 0;
//
//       out = bpf_map_lookup_elem(&map, &zero);
//       if (!out)
//           return -1;
//       bpf_for(i, 0, 100) {
//           if (frames == max)
//               break;
//           if (READ(a) || READ(b) || READ(c) || READ(d) || READ(e))
//               break;
//           n = 32 - (a & 1);
//           for (j = 0; j < n; j++)
//               out[idx + j] = b + c + d + e;
//           idx += n;
//           frames++;
//       }
//       return idx;
//   }
macro_rules! frames {
    (fn $name:ident, $max:expr) => {
        #[link_section = "socket"]
        #[no_mangle]
        extern "C" fn $name(_ctx: *mut c_void) -> i32 {
            let mut idx: i32 = 0;
            let mut frames: i32 = 0;
            let mut a = core::mem::MaybeUninit::<u64>::uninit();
            let mut b = core::mem::MaybeUninit::<u64>::uninit();
            let mut c = core::mem::MaybeUninit::<u64>::uninit();
            let mut d = core::mem::MaybeUninit::<u64>::uninit();
            let mut e = core::mem::MaybeUninit::<u64>::uninit();
            let zero: u32 = 0;
            // struct bpf_iter_num: __u64 __opaque[1]
            let mut it = core::mem::MaybeUninit::<u64>::uninit();
            let itp = it.as_mut_ptr() as *mut c_void;

            let out = bpf_map_lookup_elem(&map, &zero) as *mut u64;
            if out.is_null() {
                return -1;
            }
            unsafe {
                // bpf_for(i, 0, 100)
                bpf_iter_num_new(itp, 0, 100);
                loop {
                    let t = bpf_iter_num_next(itp) as *mut i32;
                    if t.is_null() {
                        break;
                    }
                    let i = *t;
                    if i < 0 || i >= 100 {
                        break;
                    }
                    if frames == $max {
                        break;
                    }
                    if read_word(&mut a) || read_word(&mut b) || read_word(&mut c) || read_word(&mut d) || read_word(&mut e) {
                        break;
                    }
                    let n = 32 - (a.assume_init() & 1) as i32;
                    let mut j = 0;
                    while j < n {
                        *out.offset((idx + j) as isize) =
                            b.assume_init().wrapping_add(c.assume_init()).wrapping_add(d.assume_init()).wrapping_add(e.assume_init());
                        j += 1;
                    }
                    idx += n;
                    frames += 1;
                }
                bpf_iter_num_destroy(itp);
            }
            idx
        }
    };
}

// HAND: eight_frames
//   /* trips prove it */
//   SEC("socket") __description("latch: frames of a stack walker") __success __retval(256)
//   FRAMES(eight_frames, 8)
frames!(fn eight_frames, 8);

// HAND: nine_frames
//   BAD("frames of a stack walker, one too many")
//   FRAMES(nine_frames, 9)
frames!(fn nine_frames, 9);
