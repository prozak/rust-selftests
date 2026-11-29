// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/test_manual_load.c, translated
// by hand; include!d by the generated progs/test_manual_load.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_get_current_pid_tgid;
use bpf_rs_core::progs::fentry_arg;

#[inline(always)]
fn from_test() -> bool {
    (bpf_get_current_pid_tgid() >> 32) == unsafe { test_pid } as u64
}

// HAND: prog1 -- translate the C below (see the file comment)
//   SEC("raw_tp/sys_enter")
//   int prog1(const void *ctx)
//   {
//       if ((bpf_get_current_pid_tgid() >> 32) != test_pid)
//           return 0;
//
//       prog1_called = true;
//       return 0;
//   }
#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn prog1(_ctx: *mut c_void) -> i32 {
    if !from_test() {
        return 0;
    }

    unsafe { prog1_called = true };
    0
}

// HAND: prog2 -- translate the C below (see the file comment)
//   SEC("raw_tp/sys_enter")
//   int prog2(const void *ctx)
//   {
//       if ((bpf_get_current_pid_tgid() >> 32) != test_pid)
//           return 0;
//
//       prog2_called = true;
//       return 0;
//   }
#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn prog2(_ctx: *mut c_void) -> i32 {
    if !from_test() {
        return 0;
    }

    unsafe { prog2_called = true };
    0
}

// HAND: prog3 -- translate the C below (see the file comment)
//   SEC("raw_tp/sys_enter")
//   int prog3(const void *ctx)
//   {
//       if ((bpf_get_current_pid_tgid() >> 32) != test_pid)
//           return 0;
//
//       prog3_called = true;
//       return 0;
//   }
#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn prog3(_ctx: *mut c_void) -> i32 {
    if !from_test() {
        return 0;
    }

    unsafe { prog3_called = true };
    0
}

// HAND: prog4 -- translate the C below (see the file comment)
//   SEC("!raw_tp/sys_enter")
//   int prog4(const void *ctx)
//   {
//       if ((bpf_get_current_pid_tgid() >> 32) != test_pid)
//           return 0;
//
//       prog4_called = true;
//       return 0;
//   }
#[link_section = "!raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn prog4(_ctx: *mut c_void) -> i32 {
    if !from_test() {
        return 0;
    }

    unsafe { prog4_called = true };
    0
}

// HAND: prog5 -- translate the C below (see the file comment)
//   /*
//    * disabled at parse time; its attach target is resolved against module
//    * BTF via bpf_program__set_attach_target() before it is switched to
//    * MANUAL and loaded
//    */
//   SEC("?fentry")
//   int BPF_PROG(prog5, struct file *file, struct kobject *kobj,
//            const struct bin_attribute *bin_attr, char *buf, loff_t off, size_t len)
//   {
//       if ((bpf_get_current_pid_tgid() >> 32) != test_pid)
//           return 0;
//
//       prog5_sz = len;
//       return 0;
//   }
#[link_section = "?fentry"]
#[no_mangle]
extern "C" fn prog5(ctx: *mut u64) -> i32 {
    // size_t len is the sixth argument
    let len = fentry_arg(ctx, 5);

    if !from_test() {
        return 0;
    }

    unsafe { prog5_sz = len as u32 };
    0
}
