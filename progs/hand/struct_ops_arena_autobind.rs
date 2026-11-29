// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/struct_ops_arena_autobind.c, translated
// by hand; include!d by the generated progs/struct_ops_arena_autobind.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::progs::fentry_arg;

#[path = "../common/arena.rs"]
mod arena_cast;
use arena_cast::cast_kern;

// HAND: test_arena_cb -- translate the C below (see the file comment)
//   /*
//    * Neither the callback nor the unrelated program refers to the arena. libbpf
//    * binds it to them all the same, so the callback can use the __arena argument
//    * the kernel hands it.
//    */
//   SEC("struct_ops/test_arena")
//   int test_arena_cb(unsigned long long *ctx)
//   {
//       u64 __arena *ptr = (u64 __arena *)ctx[0];
//
//       *ptr += 1;
//       return 0;
//   }
#[link_section = "struct_ops/test_arena"]
#[no_mangle]
extern "C" fn test_arena_cb(ctx: *mut u64) -> i32 {
    unsafe {
        // u64 __arena *ptr = (u64 __arena *)ctx[0]; *ptr += 1;
        let ptr = cast_kern(fentry_arg(ctx, 0) as *mut u64);
        *ptr = (*ptr).wrapping_add(1);
    }
    0
}

// HAND: unrelated -- translate the C below (see the file comment)
//   SEC("syscall")
//   int unrelated(void *ctx)
//   {
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn unrelated(_ctx: *mut c_void) -> i32 {
    0
}

// HAND: trigger -- translate the C below (see the file comment)
//   SEC("syscall")
//   int trigger(void *ctx)
//   {
//       u64 __arena *val;
//
//       val = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
//       if (!val)
//           return 1;
//
//       cast_kern(val);
//       *val = 41;
//       if (bpf_testmod_ops3_call_test_arena((u64 *)val))
//           return 2;
//       if (*val != 42)
//           return 3;
//
//       bpf_arena_free_pages(&arena, (void __arena *)val, 1);
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn trigger(_ctx: *mut c_void) -> i32 {
    unsafe {
        // NUMA_NO_NODE is -1
        let val = bpf_arena_alloc_pages(core::ptr::addr_of!(arena) as *mut c_void, core::ptr::null_mut(), 1, -1, 0) as *mut u64;
        if val.is_null() {
            return 1;
        }

        // cast_kern(val)
        let kval = cast_kern(val);
        *kval = 41;
        if bpf_testmod_ops3_call_test_arena(kval as *mut c_void) != 0 {
            return 2;
        }
        if *kval != 42 {
            return 3;
        }

        bpf_arena_free_pages(core::ptr::addr_of!(arena) as *mut c_void, val as *mut c_void, 1);
    }
    0
}
