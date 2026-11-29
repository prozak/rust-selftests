// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_barrier.c, translated
// by hand; include!d by the generated progs/verifier_barrier.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::barrier_var;

// HAND: level_0
//   static __noinline long level_0(long n)
//   {
//       return n + data[1];
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn level_0(n: i64) -> i64 {
    n.wrapping_add(unsafe { data[1] })
}

// HAND: level_4 ... level_24 and their _a, _b, _c
//   #define CALLS_TWICE(name, next)                     \
//       static __noinline long name(long n)             \
//       {                                               \
//           long a = next(n);                           \
//                                                       \
//           barrier_var(n);                             \
//           return a + next(n);                         \
//       }
//   #define FOUR_LEVELS(name, next)                     \
//       CALLS_TWICE(name##_a, next)                     \
//       CALLS_TWICE(name##_b, name##_a)                 \
//       CALLS_TWICE(name##_c, name##_b)                 \
//       CALLS_TWICE(name, name##_c)
//
//   FOUR_LEVELS(level_4, level_0)
//   FOUR_LEVELS(level_8, level_4)
//   FOUR_LEVELS(level_12, level_8)
//   FOUR_LEVELS(level_16, level_12)
//   FOUR_LEVELS(level_20, level_16)
//   FOUR_LEVELS(level_24, level_20)
//
// macro_rules! cannot paste `name##_a`, and naked_gen.py looks for each
// `fn name` in this file, so the 24 names are spelled out.
macro_rules! calls_twice {
    (fn $name:ident, $next:ident) => {
        #[no_mangle]
        #[inline(never)]
        extern "C" fn $name(n: i64) -> i64 {
            let a = $next(n);
            let mut v = n as usize;
            barrier_var(&mut v);
            a.wrapping_add($next(v as i64))
        }
    };
}

calls_twice!(fn level_4_a, level_0);
calls_twice!(fn level_4_b, level_4_a);
calls_twice!(fn level_4_c, level_4_b);
calls_twice!(fn level_4, level_4_c);
calls_twice!(fn level_8_a, level_4);
calls_twice!(fn level_8_b, level_8_a);
calls_twice!(fn level_8_c, level_8_b);
calls_twice!(fn level_8, level_8_c);
calls_twice!(fn level_12_a, level_8);
calls_twice!(fn level_12_b, level_12_a);
calls_twice!(fn level_12_c, level_12_b);
calls_twice!(fn level_12, level_12_c);
calls_twice!(fn level_16_a, level_12);
calls_twice!(fn level_16_b, level_16_a);
calls_twice!(fn level_16_c, level_16_b);
calls_twice!(fn level_16, level_16_c);
calls_twice!(fn level_20_a, level_16);
calls_twice!(fn level_20_b, level_20_a);
calls_twice!(fn level_20_c, level_20_b);
calls_twice!(fn level_20, level_20_c);
calls_twice!(fn level_24_a, level_20);
calls_twice!(fn level_24_b, level_24_a);
calls_twice!(fn level_24_c, level_24_b);
calls_twice!(fn level_24, level_24_c);

// HAND: calls_in_a_chain
//   SEC("tc")
//   __description("a speculative call has an instance like any other")
//   __success SPECULATES __success_unpriv
//   int calls_in_a_chain(void *ctx)
//   {
//       long i = data[0] & 7;
//
//       barrier_var(i);
//       return data[i] + level_24(data[2]);
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn calls_in_a_chain(_ctx: *mut c_void) -> i32 {
    unsafe {
        let mut i = (data[0] & 7) as usize;
        barrier_var(&mut i);
        // data[i] without Rust's bounds check: the verifier bounds i by the mask
        let d = *core::ptr::addr_of!(data).cast::<i64>().add(i);
        d.wrapping_add(level_24(data[2])) as i32
    }
}

// HAND: global_func
//   __noinline int global_func(int x)
//   {
//       return x + 1;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn global_func(x: i32) -> i32 {
    x.wrapping_add(1)
}
