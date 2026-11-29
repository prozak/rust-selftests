// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_budget.c, translated
// by hand; include!d by the generated progs/verifier_budget.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_copy_from_user;

/// bpf_loop (helper 181) with the C's `int (*)(__u32, void *)` callback type
/// (bpf-rs-core's binding wants `long (*)(u64, void *)`).
#[inline(always)]
fn bpf_loop_cb(nr_loops: u32, cb: extern "C" fn(u32, *mut c_void) -> i32, ctx: *mut c_void, flags: u64) -> i64 {
    let f: extern "C" fn(u32, extern "C" fn(u32, *mut c_void) -> i32, *mut c_void, u64) -> i64 = unsafe { core::mem::transmute(181usize) };
    f(nr_loops, cb, ctx, flags)
}

/// bpf_for_each_map_elem (helper 164) with the C's `int (*)(void *, void *, void *, void *)`
/// callback type.
#[inline(always)]
fn for_each_map_elem_cb(
    map: *const c_void,
    cb: extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> i32,
    ctx: *mut c_void,
    flags: u64,
) -> i64 {
    let f: extern "C" fn(*const c_void, extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> i32, *mut c_void, u64) -> i64 =
        unsafe { core::mem::transmute(164usize) };
    f(map, cb, ctx, flags)
}

// HAND: calls_loop -- translate the C below (see the file comment)
//   static __noinline int calls_loop(int x)
//   {
//       bpf_loop(1, loop_cb, NULL, zero);
//       return 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn calls_loop(x: i32) -> i32 {
    let _ = x;
    bpf_loop_cb(1, loop_cb, core::ptr::null_mut(), unsafe { zero });
    0
}

// HAND: loop_cb -- translate the C below (see the file comment)
//   static __noinline int loop_cb(__u32 i, void *ctx)
//   {
//       return calls_loop(i);
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn loop_cb(i: u32, _ctx: *mut c_void) -> i32 {
    calls_loop(i as i32)
}

// HAND: recursion_through_callback -- translate the C below (see the file comment)
//   SEC("socket")
//   __description("budget: recursion through a helper that calls a callback")
//   __arch_x86_64
//   __arch_arm64
//   __success __retval(0)
//   int recursion_through_callback(void *ctx)
//   {
//       return calls_loop(0);
//   }
#[link_section = "socket"]
#[no_mangle]
extern "C" fn recursion_through_callback(_ctx: *mut c_void) -> i32 {
    calls_loop(0)
}

// HAND: sleeps_at_the_bottom -- translate the C below (see the file comment)
//   static __noinline int sleeps_at_the_bottom(int n, void *user_ptr)
//   {
//       char buf[8];
//
//       if (n)
//           return sleeps_at_the_bottom(n - 1, user_ptr) + 1;
//       return bpf_copy_from_user(buf, sizeof(buf), user_ptr);
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn sleeps_at_the_bottom(n: i32, user_ptr: *mut c_void) -> i32 {
    if n != 0 {
        return sleeps_at_the_bottom(n - 1, user_ptr).wrapping_add(1);
    }
    let mut buf = core::mem::MaybeUninit::<[u8; 8]>::uninit();
    bpf_copy_from_user(buf.as_mut_ptr() as *mut c_void, 8, user_ptr) as i32
}

// HAND: calls_what_sleeps -- translate the C below (see the file comment)
//   static int calls_what_sleeps(void *map, void *key, void *value, void *ctx)
//   {
//       return sleeps_at_the_bottom(1, (void *)zero) & 1;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn calls_what_sleeps(_map: *mut c_void, _key: *mut c_void, _value: *mut c_void, _ctx: *mut c_void) -> i32 {
    sleeps_at_the_bottom(1, unsafe { zero } as *mut c_void) & 1
}

// HAND: recursion_sleeps -- translate the C below (see the file comment)
//   SEC("syscall")
//   __description("budget: recursion in a sleepable prog can sleep")
//   __arch_x86_64
//   __arch_arm64
//   __success
//   int recursion_sleeps(void *ctx)
//   {
//       return sleeps_at_the_bottom(1, (void *)zero) & 1;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn recursion_sleeps(_ctx: *mut c_void) -> i32 {
    sleeps_at_the_bottom(1, unsafe { zero } as *mut c_void) & 1
}

// HAND: recursion_sleeps_in_rcu_callback -- translate the C below (see the file comment)
//   /* The frames of the callers are not there when a recursive subprog is verified */
//   SEC("syscall")
//   __description("budget: recursion in a callback that runs under rcu_read_lock() cannot sleep")
//   __arch_x86_64
//   __arch_arm64
//   __failure __msg("sleepable helper bpf_copy_from_user#148 in callback running under rcu_read_lock")
//   int recursion_sleeps_in_rcu_callback(void *ctx)
//   {
//       bpf_for_each_map_elem(&hash, calls_what_sleeps, NULL, 0);
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn recursion_sleeps_in_rcu_callback(_ctx: *mut c_void) -> i32 {
    for_each_map_elem_cb(&hash as *const _ as *const c_void, calls_what_sleeps, core::ptr::null_mut(), 0);
    0
}

// HAND: loop_around_bpf_for -- translate the C below (see the file comment)
//   SEC("socket")
//   __description("budget: the iterator of bpf_for() doesn't stop the loop around it")
//   __arch_x86_64
//   __arch_arm64
//   __success __retval(0)
//   int loop_around_bpf_for(void *ctx)
//   {
//       volatile unsigned long *cnt = &trips, *max = &many;
//       int i;
//
//       do {
//           bpf_for(i, 0, 2)
//               sum += i;
//           (*cnt)++;
//       } while (*cnt < *max);
//       return 1;
//   }
#[link_section = "socket"]
#[no_mangle]
extern "C" fn loop_around_bpf_for(_ctx: *mut c_void) -> i32 {
    // volatile unsigned long *cnt = &trips, *max = &many;
    let cnt = core::ptr::addr_of_mut!(trips);
    let max = core::ptr::addr_of_mut!(many);
    // struct bpf_iter_num: __u64 __opaque[1]
    let mut it = core::mem::MaybeUninit::<u64>::uninit();
    let itp = it.as_mut_ptr() as *mut c_void;
    unsafe {
        loop {
            // bpf_for(i, 0, 2) sum += i;
            bpf_iter_num_new(itp, 0, 2);
            loop {
                let t = bpf_iter_num_next(itp) as *mut i32;
                if t.is_null() {
                    break;
                }
                let i = *t;
                if i < 0 || i >= 2 {
                    break;
                }
                sum = sum.wrapping_add(i as u64);
            }
            bpf_iter_num_destroy(itp);
            // (*cnt)++;
            core::ptr::write_volatile(cnt, core::ptr::read_volatile(cnt).wrapping_add(1));
            if core::ptr::read_volatile(cnt) >= core::ptr::read_volatile(max) {
                break;
            }
        }
    }
    1
}
