// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_calls_in_a_row.c, translated
// by hand; include!d by the generated progs/verifier_calls_in_a_row.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: use -- translate the C below (see the file comment)
//   /*
//    * The states of the 20 calls are joined at the entry of the subprog one by one: x grows. The state
//    * of the first call stays apart from them, however many joins it takes.
//    *
//    * kind 1: idx is an index. kind 3: idx is something else. 2 is not there.
//    */
//   static __noinline __noclone int use(int kind, unsigned int idx, int x)
//   {
//       if (kind == 1)
//           return arr[idx] + x;
//       return idx + x;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn r#use(kind: i32, idx: u32, x: i32) -> i32 {
    if kind == 1 {
        // arr[idx] + x, unchecked as in C
        return (unsafe { *(core::ptr::addr_of!(arr) as *const i8).add(idx as usize) } as i32).wrapping_add(x);
    }
    (idx as i32).wrapping_add(x)
}

// HAND: many_sites_gap -- translate the C below (see the file comment)
//   SEC("socket")
//   __description("20 calls in a row, a number that a jump tests")
//   __success
//   int many_sites_gap(void *ctx)
//   {
//       int r = use(1, 5, 100);
//
//   #define USE(n) if (sel == n) r += use(3, 1000, n);
//       SITES_20(USE)
//       return r;
//   }
#[link_section = "socket"]
#[no_mangle]
extern "C" fn many_sites_gap(_ctx: *mut c_void) -> i32 {
    let mut r = r#use(1, 5, 100);

    // #define USE(n) if (sel == n) r += use(3, 1000, n);
    macro_rules! sites {
        ($($n:expr)*) => {
            $(
                if unsafe { core::ptr::read_volatile(core::ptr::addr_of!(sel)) } == $n {
                    r = r.wrapping_add(r#use(3, 1000, $n));
                }
            )*
        };
    }
    // SITES_20(USE)
    sites!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19);
    r
}

// HAND: inc -- translate the C below (see the file comment)
//   /* The second call gets what the first call returns */
//   static __noinline __noclone int inc(int x)
//   {
//       return x + 1;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn inc(x: i32) -> i32 {
    x.wrapping_add(1)
}

// HAND: inc_two_times -- translate the C below (see the file comment)
//   SEC("socket")
//   __description("x = inc(x), two times in a row")
//   __success __retval(2)
//   int inc_two_times(void *ctx)
//   {
//       int x = 0;
//
//       x = inc(x);
//       x = inc(x);
//       return x;
//   }
#[link_section = "socket"]
#[no_mangle]
extern "C" fn inc_two_times(_ctx: *mut c_void) -> i32 {
    let mut x = 0;

    x = inc(x);
    x = inc(x);
    x
}
