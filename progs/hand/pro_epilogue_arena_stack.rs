// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/pro_epilogue_arena_stack.c, translated
// by hand; include!d by the generated progs/pro_epilogue_arena_stack.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// struct st_ops_args of bpf_testmod.h
#[allow(non_camel_case_types)]
#[repr(C)]
struct st_ops_args {
    a: u64,
}

//   static bool take_page(void)
//   {
//       return bpf_arena_alloc_pages(&arena, NULL, 1, -1 /* NUMA_NO_NODE */, 0);
//   }
#[inline(always)]
fn take_page() -> bool {
    !unsafe { bpf_arena_alloc_pages(&arena as *const _ as *mut c_void, core::ptr::null_mut(), 1, -1 /* NUMA_NO_NODE */, 0) }.is_null()
}

// HAND: syscall_prologue -- translate the C below (see the file comment)
//   SEC("syscall")
//   __retval(1001) /* PROLOGUE_A [1000] + SUBPROG_A [1] */
//   int syscall_prologue(void *ctx)
//   {
//       struct st_ops_args args = {};
//
//       return bpf_kfunc_st_ops_test_prologue(&args);
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn syscall_prologue(_ctx: *mut c_void) -> i32 {
    let mut args = st_ops_args { a: 0 };
    unsafe { bpf_kfunc_st_ops_test_prologue(&mut args as *mut st_ops_args as *mut c_void) }
}

// HAND: syscall_epilogue -- translate the C below (see the file comment)
//   SEC("syscall")
//   __retval(20002) /* (SUBPROG_A [1] + EPILOGUE_A [10000]) * 2 */
//   int syscall_epilogue(void *ctx)
//   {
//       struct st_ops_args args = {};
//
//       return bpf_kfunc_st_ops_test_epilogue(&args);
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn syscall_epilogue(_ctx: *mut c_void) -> i32 {
    let mut args = st_ops_args { a: 0 };
    unsafe { bpf_kfunc_st_ops_test_epilogue(&mut args as *mut st_ops_args as *mut c_void) }
}

// HAND: syscall_pro_epilogue -- translate the C below (see the file comment)
//   SEC("syscall")
//   __retval(22022) /* (PROLOGUE_A [1000] + MAIN_A [10] + SUBPROG_A [1] + EPILOGUE_A [10000]) * 2 */
//   int syscall_pro_epilogue(void *ctx)
//   {
//       struct st_ops_args args = {};
//
//       return bpf_kfunc_st_ops_test_pro_epilogue(&args);
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn syscall_pro_epilogue(_ctx: *mut c_void) -> i32 {
    let mut args = st_ops_args { a: 0 };
    unsafe { bpf_kfunc_st_ops_test_pro_epilogue(&mut args as *mut st_ops_args as *mut c_void) }
}

// HAND: syscall_prologue_no_stack -- translate the C below (see the file comment)
//   /* A prog that gets no stack is skipped. Its prologue and its epilogue are not. */
//   SEC("syscall")
//   __retval(1000) /* PROLOGUE_A [1000], the prog returns 0 */
//   int syscall_prologue_no_stack(void *ctx)
//   {
//       struct st_ops_args args = {};
//
//       if (!take_page() || bpf_kfunc_st_ops_test_prologue(&args))
//           return -1;
//       return args.a;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn syscall_prologue_no_stack(_ctx: *mut c_void) -> i32 {
    let mut args = st_ops_args { a: 0 };
    if !take_page() || unsafe { bpf_kfunc_st_ops_test_prologue(&mut args as *mut st_ops_args as *mut c_void) } != 0 {
        return -1;
    }
    args.a as i32
}

// HAND: syscall_epilogue_no_stack -- translate the C below (see the file comment)
//   SEC("syscall")
//   __retval(20000) /* EPILOGUE_A [10000] * 2 */
//   int syscall_epilogue_no_stack(void *ctx)
//   {
//       struct st_ops_args args = {};
//
//       if (!take_page())
//           return -1;
//       return bpf_kfunc_st_ops_test_epilogue(&args);
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn syscall_epilogue_no_stack(_ctx: *mut c_void) -> i32 {
    let mut args = st_ops_args { a: 0 };
    if !take_page() {
        return -1;
    }
    unsafe { bpf_kfunc_st_ops_test_epilogue(&mut args as *mut st_ops_args as *mut c_void) }
}
