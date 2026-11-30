// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_verifier_loop_as_is.c, translated
// by hand; include!d by the generated progs/plain_c_verifier_loop_as_is.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_map_lookup_elem;

// HAND: inner_loop_stops_at_8 -- translate the C below (see the file comment)
//   /* 8 comes back to the head of the inner loop, and goes from there to the head of the outer one */
//   SEC("socket")
//   __success __retval(0)
//   #ifndef __clang__
//   __skip("GCC unrolls the inner loop")
//   #endif
//   int inner_loop_stops_at_8(void *ctx)
//   {
//       __u32 key = 0;
//       __u64 n = 0, *v;
//       int i, j;
//
//       v = bpf_map_lookup_elem(&map, &key);
//       if (!v)
//           return 0;
//       for (i = 0; i < 100; i++) {
//           for (j = 0; j < 100; j++) {
//               if (*(volatile __u64 *)v == 1)
//                   continue;
//               if (n < 8)
//                   v[n++] = 0;
//           }
//       }
//       return v[n];
//   }
#[link_section = "socket"]
#[no_mangle]
extern "C" fn inner_loop_stops_at_8(_ctx: *mut c_void) -> i32 {
    let key: u32 = 0;
    let mut n: u64 = 0;

    let v = bpf_map_lookup_elem(&map, &key) as *mut u64;
    if v.is_null() {
        return 0;
    }
    unsafe {
        let mut i: i32 = 0;
        while i < 100 {
            let mut j: i32 = 0;
            while j < 100 {
                if core::ptr::read_volatile(v) != 1 && n < 8 {
                    *v.add(n as usize) = 0;
                    n += 1;
                }
                j += 1;
            }
            i += 1;
        }
        *v.add(n as usize) as i32
    }
}
