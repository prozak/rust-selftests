// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/fmodret_retval.c, translated
// by hand; include!d by the generated progs/fmodret_retval.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_get_current_pid_tgid, bpf_tail_call};

// The C's `if (x) bpf_throw(c); return 0;` is written below as an early
// `return 0` before the throw: same semantics, and it gives clang's block
// layout (the throw falls through into the return). With the C's shape rustc
// lays the throw block out last and jumps back to the return
// (progs/hand/verifier_unwind.rs does the same for its exception callback).

// The skeleton reads skel->bss->pid at offset 0 and ->deny at 4, clang's
// order; rustc would order the two statics by name.
// C_LAYOUT: .bss

const EPERM: i32 = 1;
const EINVAL: i32 = 22;

// HAND: called -- translate the C below (see the file comment)
//   /* What write() to /sys/kernel/bpf_testmod returns tells whether the function was called */
//   SEC("fmod_ret/bpf_testmod_retval_called")
//   __success
//   int BPF_PROG(called, size_t len, int ret)
//   {
//       if (bpf_get_current_pid_tgid() >> 32 != pid)
//           return 0;
//       return deny ? -EINVAL : 0;
//   }
#[link_section = "fmod_ret/bpf_testmod_retval_called"]
#[no_mangle]
extern "C" fn called(_ctx: *mut u64) -> i32 {
    if (bpf_get_current_pid_tgid() >> 32) as i64 != unsafe { pid } as i64 {
        return 0;
    }
    if unsafe { deny } {
        -EINVAL
    } else {
        0
    }
}

// HAND: tagged_ctx -- translate the C below (see the file comment)
//   /* For the extensions of fmodret_retval_ext.c: "called" has a plain ctx */
//   SEC("fmod_ret/bpf_testmod_retval_called")
//   __success
//   int tagged_ctx(unsigned long long *ctx __arg_ctx)
//   {
//       return 0;
//   }
#[link_section = "fmod_ret/bpf_testmod_retval_called"]
#[no_mangle]
extern "C" fn tagged_ctx(_ctx: *mut u64) -> i32 {
    0
}

// HAND: other_error -- translate the C below (see the file comment)
//   SEC("fmod_ret/bpf_testmod_retval_called")
//   __failure __msg("At program exit the register R0 should be 0 or one of -27,-22")
//   int BPF_PROG(other_error, size_t len, int ret)
//   {
//       return -EPERM;
//   }
#[link_section = "fmod_ret/bpf_testmod_retval_called"]
#[no_mangle]
extern "C" fn other_error(_ctx: *mut u64) -> i32 {
    -EPERM
}

// HAND: throws -- translate the C below (see the file comment)
//   /* The default exception callback returns the cookie */
//   SEC("fmod_ret/bpf_testmod_retval_denied")
//   __failure __msg("At program exit the register R1 should be 0 or one of -13")
//   int BPF_PROG(throws, int a, int b, int c, int d, int ret)
//   {
//       if (a)
//           bpf_throw(7);
//       return 0;
//   }
#[link_section = "fmod_ret/bpf_testmod_retval_denied"]
#[no_mangle]
extern "C" fn throws(ctx: *mut u64) -> i32 {
    // BPF_PROG: a is the low 32 bits of ctx[0]
    let a = unsafe { *ctx } as i32;
    if a == 0 {
        return 0;
    }
    unsafe { bpf_throw(7) };
    0
}

// HAND: returns_eperm -- translate the C below (see the file comment)
//   /* An exception callback returns for the program */
//   __noinline int returns_eperm(u64 cookie)
//   {
//       return -EPERM;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn returns_eperm(_cookie: u64) -> i32 {
    -EPERM
}

// HAND: exception_cb -- translate the C below (see the file comment)
//   SEC("fmod_ret/bpf_testmod_retval_called")
//   __exception_cb(returns_eperm)
//   __failure __msg("R0 should be 0 or one of -27,-22")
//   int BPF_PROG(exception_cb, size_t len, int ret)
//   {
//       if (len)
//           bpf_throw(0);
//       return 0;
//   }
#[btf_macros::btf_tag(decl_tag = "exception_callback:returns_eperm")]
#[link_section = "fmod_ret/bpf_testmod_retval_called"]
#[no_mangle]
extern "C" fn exception_cb(ctx: *mut u64) -> i32 {
    let len = unsafe { *ctx };
    if len == 0 {
        return 0;
    }
    unsafe { bpf_throw(0) };
    0
}

// HAND: returns_two_errors -- translate the C below (see the file comment)
//   /* As in two_paths, each path to the exit has an allowed value, their join has not */
//   __noinline int returns_two_errors(u64 cookie)
//   {
//       register int err asm("r0");
//
//       asm volatile (
//       "r0 = -27;"
//       "if %[cookie] == 7 goto 1f;"
//       "r0 = -22;"
//   "1:"
//       : "=r"(err) : [cookie] "r"(cookie));
//       return err;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn returns_two_errors(cookie: u64) -> i32 {
    let err: i32;
    unsafe {
        core::arch::asm!(
            "r0 = -27",
            "if {cookie} == 7 goto 1f",
            "r0 = -22",
            "1:",
            cookie = in(reg) cookie,
            out("r0") err,
            options(nostack)
        );
    }
    err
}

// HAND: exception_cb_two_paths -- translate the C below (see the file comment)
//   SEC("fmod_ret/bpf_testmod_retval_called")
//   __exception_cb(returns_two_errors)
//   __success
//   int BPF_PROG(exception_cb_two_paths, size_t len, int ret)
//   {
//       if (len)
//           bpf_throw(len);
//       return 0;
//   }
#[btf_macros::btf_tag(decl_tag = "exception_callback:returns_two_errors")]
#[link_section = "fmod_ret/bpf_testmod_retval_called"]
#[no_mangle]
extern "C" fn exception_cb_two_paths(ctx: *mut u64) -> i32 {
    let len = unsafe { *ctx };
    if len == 0 {
        return 0;
    }
    unsafe { bpf_throw(len) };
    0
}

// HAND: not_a_target -- translate the C below (see the file comment)
//   SEC("fmod_ret/bpf_testmod_retval_minus_one")
//   __failure __msg("bpf_testmod_retval_minus_one() is not modifiable")
//   int BPF_PROG(not_a_target, int value, int ret)
//   {
//       return 0;
//   }
#[link_section = "fmod_ret/bpf_testmod_retval_minus_one"]
#[no_mangle]
extern "C" fn not_a_target(_ctx: *mut u64) -> i32 {
    0
}

// HAND: tag_in_vmlinux -- translate the C below (see the file comment)
//   SEC("fmod_ret/do_epoll_create")
//   __success
//   int BPF_PROG(tag_in_vmlinux, int flags, int ret)
//   {
//       return 0;
//   }
#[link_section = "fmod_ret/do_epoll_create"]
#[no_mangle]
extern "C" fn tag_in_vmlinux(_ctx: *mut u64) -> i32 {
    0
}

// HAND: tag_of_vmlinux -- translate the C below (see the file comment)
//   /*
//    * The do_epoll_create() of bpf_testmod has the type of the one of vmlinux, so
//    * the two share the FUNC of vmlinux. This one returns only 0.
//    */
//   SEC("fmod_ret/bpf_testmod:do_epoll_create")
//   __failure __msg("do_epoll_create() is not modifiable")
//   int BPF_PROG(tag_of_vmlinux, int flags, int ret)
//   {
//       return 0;
//   }
#[link_section = "fmod_ret/bpf_testmod:do_epoll_create"]
#[no_mangle]
extern "C" fn tag_of_vmlinux(_ctx: *mut u64) -> i32 {
    0
}

// HAND: tail_call -- translate the C below (see the file comment)
//   SEC("fmod_ret/bpf_testmod_retval_called")
//   __failure __msg("tail calls are not allowed in fmod_ret programs with restricted return values")
//   int BPF_PROG(tail_call, size_t len, int ret)
//   {
//       bpf_tail_call(ctx, &jmp_table, 0);
//       return 0;
//   }
#[link_section = "fmod_ret/bpf_testmod_retval_called"]
#[no_mangle]
extern "C" fn tail_call(ctx: *mut u64) -> i32 {
    bpf_tail_call(ctx as *const c_void, &jmp_table, 0);
    0
}
