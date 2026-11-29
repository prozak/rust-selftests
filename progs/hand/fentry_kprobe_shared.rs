// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/fentry_kprobe_shared.c, translated
// by hand; include!d by the generated progs/fentry_kprobe_shared.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_get_current_pid_tgid;
use bpf_rs_core::progs::fentry_arg;

// BPF_KPROBE's first argument is PT_REGS_PARM1(ctx), ctx->di on x86-64, a
// CO-RE field relocation. The file's pt_regs is the opaque one that the
// program's prototype names; this view is a flavor of it (libbpf drops the
// ___suffix when it looks for the kernel's type).
#[allow(non_camel_case_types)]
#[btf]
struct pt_regs___di {
    di: u64,
}

// static bool from_test(int a)
// {
//     return (bpf_get_current_pid_tgid() >> 32) == pid && a == 1;
// }
#[inline(always)]
fn from_test(a: i32) -> bool {
    (bpf_get_current_pid_tgid() >> 32) == unsafe { pid } as u64 && a == 1
}

// HAND: fentry1 -- translate the C below (see the file comment)
//   SEC("fentry/bpf_fentry_test1")
//   int BPF_PROG(fentry1, int a)
//   {
//       if (from_test(a))
//           fentry1_hits++;
//       return 0;
//   }
#[link_section = "fentry/bpf_fentry_test1"]
#[no_mangle]
extern "C" fn fentry1(ctx: *mut u64) -> i32 {
    let a = fentry_arg(ctx, 0) as i32;

    if from_test(a) {
        unsafe { fentry1_hits += 1 };
    }
    0
}

// HAND: fentry2 -- translate the C below (see the file comment)
//   SEC("fentry/bpf_fentry_test1")
//   int BPF_PROG(fentry2, int a)
//   {
//       if (from_test(a))
//           fentry2_hits++;
//       return 0;
//   }
#[link_section = "fentry/bpf_fentry_test1"]
#[no_mangle]
extern "C" fn fentry2(ctx: *mut u64) -> i32 {
    let a = fentry_arg(ctx, 0) as i32;

    if from_test(a) {
        unsafe { fentry2_hits += 1 };
    }
    0
}

// HAND: fexit1 -- translate the C below (see the file comment)
//   SEC("fexit/bpf_fentry_test1")
//   int BPF_PROG(fexit1, int a, int ret)
//   {
//       if (from_test(a) && ret == 2)
//           fexit_hits++;
//       return 0;
//   }
#[link_section = "fexit/bpf_fentry_test1"]
#[no_mangle]
extern "C" fn fexit1(ctx: *mut u64) -> i32 {
    let a = fentry_arg(ctx, 0) as i32;
    let ret = fentry_arg(ctx, 1) as i32;

    if from_test(a) && ret == 2 {
        unsafe { fexit_hits += 1 };
    }
    0
}

// HAND: kprobe1 -- translate the C below (see the file comment)
//   SEC("kprobe/bpf_fentry_test1")
//   int BPF_KPROBE(kprobe1, int a)
//   {
//       if (from_test(a))
//           kprobe_hits++;
//       return 0;
//   }
#[link_section = "kprobe/bpf_fentry_test1"]
#[no_mangle]
extern "C" fn kprobe1(ctx: *mut pt_regs) -> i32 {
    let a = *unsafe { &*(ctx as *const pt_regs___di) }.di().get().unwrap() as i32;

    if from_test(a) {
        unsafe { kprobe_hits += 1 };
    }
    0
}
