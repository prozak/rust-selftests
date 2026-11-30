// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_iters.c, translated
// by hand; include!d by the generated progs/plain_c_iters.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).
//
// The bodies are the twin's (progs/hand/iters.rs) with the plain C's loops in
// place of bpf_repeat() / bpf_for(): a counter of the C's type, compared and
// stepped as the C does. MY_PID_GUARD() is empty outside REAL_TEST and has no
// counterpart here.

use bpf_rs_core::helpers::{bpf_get_current_comm, bpf_get_prandom_u32, bpf_map_lookup_elem};
use core::mem::MaybeUninit;
use core::ptr::{addr_of, addr_of_mut};

// bpf_printk(fmt, arg) is a bpf_trace_printk() (helper 6) call with exactly
// that argument (libbpf's ___bpf_pick_printk), on the C object's own format
// string (the `<prog>.____fmt` static of the generated file).
#[inline(always)]
unsafe fn printk1<const N: usize>(fmt: &'static [i8; N], a1: u64) {
    let f: extern "C" fn(*const c_void, u32, u64) -> i64 = core::mem::transmute(6usize);
    f(fmt.as_ptr() as *const c_void, N as u32, a1);
}

// HAND: iter_err_too_permissive2 -- translate the C below (see the file comment)
//   SEC("?raw_tp")
//   __failure
//   __msg("invalid mem access 'map_value_or_null'")
//   int iter_err_too_permissive2(const void *ctx)
//   {
//       int *map_val = NULL;
//       int key = 0;
//
//       MY_PID_GUARD();
//
//       map_val = bpf_map_lookup_elem(&hash_map, &key);
//       if (!map_val)
//           return 0;
//
//       for (int i = 0; i < 1000000; i++) {
//           map_val = bpf_map_lookup_elem(&hash_map, &key);
//       }
//
//       *map_val = 123;
//
//       return 0;
//   }
#[link_section = "?raw_tp"]
#[no_mangle]
extern "C" fn iter_err_too_permissive2(_ctx: *mut c_void) -> i32 {
    let mut map_val: *mut i32;
    let key: i32 = 0;

    unsafe {
        map_val = bpf_map_lookup_elem(&hash_map, &key) as *mut i32;
        if map_val.is_null() {
            return 0;
        }

        let mut i: i32 = 0;
        while i < 1000000 {
            map_val = bpf_map_lookup_elem(&hash_map, &key) as *mut i32;
            i += 1;
        }

        *map_val = 123;
    }

    0
}

// HAND: iter_err_too_permissive3 -- translate the C below (see the file comment)
//   SEC("?raw_tp")
//   __failure
//   __msg("invalid mem access 'map_value_or_null'")
//   int iter_err_too_permissive3(const void *ctx)
//   {
//       int *map_val = NULL;
//       int key = 0;
//       bool found = false;
//
//       MY_PID_GUARD();
//
//       for (int i = 0; i < 1000000; i++) {
//           map_val = bpf_map_lookup_elem(&hash_map, &key);
//           found = true;
//       }
//
//       if (found)
//           *map_val = 123;
//
//       return 0;
//   }
#[link_section = "?raw_tp"]
#[no_mangle]
extern "C" fn iter_err_too_permissive3(_ctx: *mut c_void) -> i32 {
    let mut map_val: *mut i32 = core::ptr::null_mut();
    let key: i32 = 0;
    let mut found = false;

    unsafe {
        let mut i: i32 = 0;
        while i < 1000000 {
            map_val = bpf_map_lookup_elem(&hash_map, &key) as *mut i32;
            found = true;
            i += 1;
        }

        if found {
            *map_val = 123;
        }
    }

    0
}

// HAND: nest_2 -- translate the C below (see the file comment)
//   static __noinline bool nest_2(char *str)
//   {
//       /*
//        * some insns (including branch insns) to ensure stacksafe() is triggered
//        * in nest_2(). This way, stacksafe() can compare frame associated with nest_1().
//        */
//       if (str[0] == 't')
//           return true;
//       if (str[1] == 'e')
//           return true;
//       if (str[2] == 's')
//           return true;
//       if (str[3] == 't')
//           return true;
//       return false;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn nest_2(str: *mut i8) -> bool {
    /* some insns (including branch insns) to ensure stacksafe() is triggered
     * in nest_2(). This way, stacksafe() can compare frame associated with nest_1().
     */
    unsafe {
        if str.wrapping_offset(0).read() == b't' as i8 {
            return true;
        }
        if str.wrapping_offset(1).read() == b'e' as i8 {
            return true;
        }
        if str.wrapping_offset(2).read() == b's' as i8 {
            return true;
        }
        if str.wrapping_offset(3).read() == b't' as i8 {
            return true;
        }
    }
    false
}

// HAND: nest_1 -- translate the C below (see the file comment)
//   static __noinline bool nest_1(int n)
//   {
//       /* case 0: allocate stack, case 1: no allocate stack */
//       switch (n) {
//       case 0: {
//           char comm[16];
//
//           if (bpf_get_current_comm(comm, 16))
//               return false;
//           return nest_2(comm);
//       }
//       case 1:
//           return nest_2((char *)&global);
//       default:
//           return false;
//       }
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn nest_1(n: i32) -> bool {
    /* case 0: allocate stack, case 1: no allocate stack */
    match n {
        0 => {
            let mut comm = MaybeUninit::<[i8; 16]>::uninit();

            if bpf_get_current_comm(comm.as_mut_ptr() as *mut c_void, 16) != 0 {
                return false;
            }
            nest_2(comm.as_mut_ptr().cast::<i8>())
        }
        1 => nest_2(addr_of_mut!(global).cast::<i8>()),
        _ => false,
    }
}

// HAND: iter_subprog_check_stacksafe -- translate the C below (see the file comment)
//   SEC("raw_tp")
//   __success __retval(0)
//   int iter_subprog_check_stacksafe(const void *ctx)
//   {
//       long i;
//
//       for (i = 0; i < upper; i++) {
//           if (!nest_1(select_n)) {
//               result = 1;
//               return 0;
//           }
//       }
//
//       result = 2;
//       return 0;
//   }
#[link_section = "raw_tp"]
#[no_mangle]
extern "C" fn iter_subprog_check_stacksafe(_ctx: *mut c_void) -> i32 {
    unsafe {
        // `long i` against the `__u32 upper`, re-read at every step
        let mut i: i64 = 0;
        while i < (*addr_of!(upper)) as i64 {
            if !nest_1((*addr_of!(select_n)) as i32) {
                result = 1;
                return 0;
            }
            i += 1;
        }

        result = 2;
    }
    0
}

// HAND: clean_live_states -- translate the C below (see the file comment)
//   SEC("raw_tp")
//   __success
//   int clean_live_states(const void *ctx)
//   {
//       char buf[1];
//       int i, j, k, l, m, n, o;
//
//       for (i = 0; i < 10; i++)
//       for (j = 0; j < 10; j++)
//       for (k = 0; k < 10; k++)
//       for (l = 0; l < 10; l++)
//       for (m = 0; m < 10; m++)
//       for (n = 0; n < 10; n++)
//       for (o = 0; o < 10; o++) {
//           if (unlikely(bpf_get_prandom_u32()))
//               buf[0] = 42;
//           bpf_printk("%s", buf);
//       }
//       return 0;
//   }
#[link_section = "raw_tp"]
#[no_mangle]
extern "C" fn clean_live_states(_ctx: *mut c_void) -> i32 {
    let mut buf = MaybeUninit::<[i8; 1]>::uninit();

    unsafe {
        let mut i: i32 = 0;
        while i < 10 {
            let mut j: i32 = 0;
            while j < 10 {
                let mut k: i32 = 0;
                while k < 10 {
                    let mut l: i32 = 0;
                    while l < 10 {
                        let mut m: i32 = 0;
                        while m < 10 {
                            let mut n: i32 = 0;
                            while n < 10 {
                                let mut o: i32 = 0;
                                while o < 10 {
                                    if bpf_get_prandom_u32() != 0 {
                                        buf.as_mut_ptr().cast::<i8>().write(42);
                                    }
                                    printk1(&clean_live_states_____fmt, buf.as_ptr() as u64);
                                    o += 1;
                                }
                                n += 1;
                            }
                            m += 1;
                        }
                        l += 1;
                    }
                    k += 1;
                }
                j += 1;
            }
            i += 1;
        }
    }
    0
}
