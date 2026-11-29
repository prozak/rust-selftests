// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/struct_ops_refcounted_subprog.c, translated
// by hand; include!d by the generated progs/struct_ops_refcounted_subprog.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::progs::fentry_arg;
use btf_macros::btf;

#[btf]
struct task_struct {
    pid: i32,
}


// HAND: pid_of -- translate the C below (see the file comment)
//   static __noinline int pid_of(unsigned long long *ctx)
//   {
//       struct task_struct *task = (void *)ctx[1];
//
//       return task->pid;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn pid_of(ctx: *mut u64) -> i32 {
    let task = fentry_arg(ctx, 1) as *mut task_struct;

    *unsafe { &*task }.pid().get().unwrap()
}

// HAND: refcounted_subprog -- translate the C below (see the file comment)
//   /* A static subprog loads the referenced argument from ctx, like the main prog. */
//   SEC("struct_ops/test_refcounted")
//   __success
//   int refcounted_subprog(unsigned long long *ctx)
//   {
//       int pid = pid_of(ctx);
//
//       bpf_task_release((void *)ctx[1]);
//       return pid & 1;
//   }
#[link_section = "struct_ops/test_refcounted"]
#[no_mangle]
extern "C" fn refcounted_subprog(ctx: *mut u64) -> i32 {
    let pid = pid_of(ctx);

    unsafe {
        bpf_task_release(fentry_arg(ctx, 1) as *mut c_void);
    }
    pid & 1
}
