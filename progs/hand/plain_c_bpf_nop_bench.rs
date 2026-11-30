// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_bpf_nop_bench.c, translated
// by hand; include!d by the generated progs/plain_c_bpf_nop_bench.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// The .bss order is the C object's.
// C_LAYOUT: .bss

use core::ptr::{addr_of, addr_of_mut, read_volatile};

use bpf_rs_core::helpers::{bpf_get_smp_processor_id, bpf_ktime_get_ns};

const BENCH_NR_SAMPLES: usize = 4096;
const BENCH_NR_CPUS: usize = 256;
const BENCH_CPU_MASK: u32 = (BENCH_NR_CPUS - 1) as u32;

// static void bench_record_sample(__u64 elapsed_ns)
// {
//     __u32 cpu, idx;
//
//     if (!timing_enabled)
//         return;
//
//     cpu = bpf_get_smp_processor_id() & BENCH_CPU_MASK;
//     idx = timing_idx[cpu];
//
//     if (idx >= BENCH_NR_SAMPLES)
//         return;
//
//     timing_samples[cpu][idx] = elapsed_ns;
//     timing_idx[cpu] = idx + 1;
// }
// `timing_enabled` is the C's `volatile` global: read_volatile.
#[inline(always)]
fn bench_record_sample(elapsed_ns: u64) {
    unsafe {
        if read_volatile(addr_of!(timing_enabled)) == 0 {
            return;
        }
        let cpu = bpf_get_smp_processor_id() & BENCH_CPU_MASK;
        let idx = *addr_of!(timing_idx).cast::<u32>().add(cpu as usize);
        if idx >= BENCH_NR_SAMPLES as u32 {
            return;
        }
        *addr_of_mut!(timing_samples).cast::<u64>().add(cpu as usize * BENCH_NR_SAMPLES + idx as usize) = elapsed_ns;
        *addr_of_mut!(timing_idx).cast::<u32>().add(cpu as usize) = idx + 1;
    }
}

// #define BENCH_BPF_LOOP(body, reset) ({
//     __u64 __bench_start = bpf_ktime_get_ns();
//     __u32 __bench_i;
//     int __bench_result;
//
//     for (__bench_i = 0;
//          __bench_i < batch_iters;
//          __bench_i++) {
//         __bench_result = (body);
//         reset;
//     }
//
//     bench_record_sample(bpf_ktime_get_ns() - __bench_start);
//
//     __bench_result = (body);
//     __bench_result;
// })
// Expanded in bench_nop below, its only user: `body` is 0 and `reset` is
// empty. `batch_iters` is the C's `volatile` global, read once per iteration.

// HAND: bench_nop -- translate the C below (see the file comment)
//   SEC("syscall")
//   __success __retval(0)
//   int bench_nop(void *ctx)
//   {
//       return BENCH_BPF_LOOP(0, ({}));
//   }
#[link_section = "syscall"]
#[no_mangle]
#[allow(unused_assignments)]
extern "C" fn bench_nop(_ctx: *mut c_void) -> i32 {
    /* BENCH_BPF_LOOP(0, ({})) */
    let bench_start = bpf_ktime_get_ns();
    let mut bench_i: u32 = 0;
    let mut bench_result: i32;

    while bench_i < unsafe { read_volatile(addr_of!(batch_iters)) } {
        bench_result = 0;
        bench_i = bench_i.wrapping_add(1);
    }

    bench_record_sample(bpf_ktime_get_ns().wrapping_sub(bench_start));

    bench_result = 0;
    bench_result
}
