// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/compute_live_registers.c, translated
// by hand; include!d by the generated progs/compute_live_registers.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: static_two -- translate the C below (see the file comment)
//   static __noinline __used int static_two(int a, int b)
//   {
//       return a;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn static_two(a: i32, b: i32) -> i32 {
    let _ = b;
    a
}

// HAND: global_two -- translate the C below (see the file comment)
//   __noinline __used int global_two(int a, int b)
//   {
//       return a;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn global_two(a: i32, b: i32) -> i32 {
    let _ = b;
    a
}

// HAND: kfunc_implicit_arg -- translate the C below (see the file comment)
//   /* The verifier fills in the implicit argument of the kfunc. The prog does not pass r5. */
//   SEC("syscall")
//   __log_level(2)
//   __msg(": .1234..... (85) call bpf_stream_vprintk")
//   int kfunc_implicit_arg(void *ctx)
//   {
//       bpf_stream_printk(1 /* BPF_STDOUT */, "x");
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn kfunc_implicit_arg(ctx: *mut c_void) -> i32 {
    let _ = ctx;
    // bpf_stream_printk() without varargs: the C's `unsigned long long ___param[0]`,
    // whose stack address is still passed, with sizeof(___param) == 0
    let param = core::mem::MaybeUninit::<[u64; 0]>::uninit();
    unsafe {
        bpf_stream_vprintk(
            1, /* BPF_STDOUT */
            core::ptr::addr_of!(kfunc_implicit_arg____fmt) as *mut c_void,
            param.as_ptr() as *mut c_void,
            0,
        );
    }
    0
}
