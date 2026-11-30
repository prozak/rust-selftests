// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_verifier_iterating_callbacks.c, translated
// by hand; include!d by the generated progs/plain_c_verifier_iterating_callbacks.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

const ARR_SZ: u64 = 1000000;

// HAND: cond_break1 -- translate the C below (see the file comment)
//   SEC("socket")
//   __success __retval(0xd495cdc0)
//   int cond_break1(const void *ctx)
//   {
//       unsigned long i;
//       unsigned int sum = 0;
//
//       for (i = 0; i < ARR_SZ; i++)
//           sum += i;
//       for (i = 0; i < ARR_SZ; i++) {
//           sum += i + arr[i];
//       }
//
//       return sum;
//   }
#[link_section = "socket"]
#[no_mangle]
extern "C" fn cond_break1(_ctx: *mut c_void) -> i32 {
    let mut sum: u32 = 0;

    let mut i: u64 = 0;
    while i < ARR_SZ {
        sum = sum.wrapping_add(i as u32);
        i += 1;
    }
    let mut i: u64 = 0;
    while i < ARR_SZ {
        let c = unsafe { *core::ptr::addr_of!(arr).cast::<i8>().add(i as usize) };
        sum = sum.wrapping_add(i.wrapping_add(c as i64 as u64) as u32);
        i += 1;
    }

    sum as i32
}
