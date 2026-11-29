// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_loop_as_is.c, translated
// by hand; include!d by the generated progs/verifier_loop_as_is.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_map_lookup_elem;

// HAND: inner_loop_stops_at_8 -- translate the C below (see the file comment)
//   /* 8 comes back to the head of the inner loop, and goes from there to the head of the outer one */
//   OK("a jump of the inner loop stops a number at 8")
//   int inner_loop_stops_at_8(void *ctx)
//   {
//       __u32 key = 0;
//       __u64 n = 0, *v;
//       int i, j;
//
//       v = bpf_map_lookup_elem(&map, &key);
//       if (!v)
//           return 0;
//       bpf_for(i, 0, 100) {
//           bpf_for(j, 0, 100) {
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
    // struct bpf_iter_num: __u64 __opaque[1]
    let mut it_i = core::mem::MaybeUninit::<u64>::uninit();
    let mut it_j = core::mem::MaybeUninit::<u64>::uninit();
    let ip = it_i.as_mut_ptr() as *mut c_void;
    let jp = it_j.as_mut_ptr() as *mut c_void;

    let v = bpf_map_lookup_elem(&map, &key) as *mut u64;
    if v.is_null() {
        return 0;
    }
    unsafe {
        // bpf_for(i, 0, 100)
        bpf_iter_num_new(ip, 0, 100);
        loop {
            let t = bpf_iter_num_next(ip) as *mut i32;
            if t.is_null() {
                break;
            }
            let i = *t;
            if i < 0 || i >= 100 {
                break;
            }
            // bpf_for(j, 0, 100)
            bpf_iter_num_new(jp, 0, 100);
            loop {
                let t = bpf_iter_num_next(jp) as *mut i32;
                if t.is_null() {
                    break;
                }
                let j = *t;
                if j < 0 || j >= 100 {
                    break;
                }
                if core::ptr::read_volatile(v) == 1 {
                    continue;
                }
                if n < 8 {
                    *v.add(n as usize) = 0;
                    n += 1;
                }
            }
            bpf_iter_num_destroy(jp);
        }
        bpf_iter_num_destroy(ip);
        *v.add(n as usize) as i32
    }
}
