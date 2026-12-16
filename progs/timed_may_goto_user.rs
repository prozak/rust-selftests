// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(unused_variables)]

// Direct translation of tools/testing/selftests/bpf/progs/timed_may_goto_user.c
// (bpf-rs-core idiom): the tests of timed_may_goto.c that need help from user
// space. Each program spins in a `while (can_loop);` loop until the
// may_goto time budget of its invocation is spent, and prog_tests/
// timed_may_goto.c checks that the budget is per invocation (async callbacks,
// a timer on top, an extension, tail calls, bpf_throw, user ringbuf drain,
// private stacks).
//
// `can_loop` is bpf_experimental.h's asm goto over a may_goto insn (opcode
// 0xe5, hand-encoded as in arena_list.rs). C's `static __noinline` helpers
// and callbacks are #[no_mangle] (internalized by the keep list, so they
// stay LOCAL under their C names), the helpers #[inline(never)] too (the
// callbacks are out of line by being address-taken); `spin()` is
// #[inline(always)]; the GLOBAL `replaced_global` stays global, the target
// of timed_may_goto_ext's freplace. Callbacks keep the C's prototype (`int`
// returns, drain_cb's `struct bpf_dynptr *`): where a helper binding wants
// another callback type the fn pointer is transmuted (the kernel, not Rust,
// calls it). `.bss` is laid out as the C
// object has it. Every `void *` is C `void *` in BTF; the callbacks' `struct
// bpf_map *` parameters are `void *` as well (static subprogs: the kernel's
// btf_prepare_func_args treats their argument types as advisory).
// BTF_C_VOID: c_void
// C_LAYOUT: .bss
// BTF_WEAK_KFUNC: bpf_wq_init
// BTF_WEAK_KFUNC: bpf_wq_set_callback
// BTF_WEAK_KFUNC: bpf_wq_start
// BTF_WEAK_KFUNC: bpf_task_work_schedule_resume
// BTF_WEAK_KFUNC: bpf_call_rcu
// BTF_WEAK_KFUNC: bpf_call_rcu_tasks_trace
// BTF_WEAK_KFUNC: bpf_throw

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};

use bpf_rs_core::ctx::__sk_buff;
use bpf_rs_core::helpers::{
    bpf_get_current_task_btf, bpf_ktime_get_ns, bpf_loop, bpf_map_lookup_elem, bpf_tail_call,
    bpf_timer_init, bpf_timer_set_callback, bpf_timer_start, bpf_user_ringbuf_drain,
};
use bpf_rs_core::maps::{self, BpfMap};
use bpf_rs_core::{bpf_map, bpf_object};

const TRIES: i32 = 4;
const CLOCK_MONOTONIC: u64 = 1;
const BPF_F_TIMER_CPU_PIN: u64 = 1 << 1;

#[no_mangle]
static mut zero: i32 = 0;

/// bpf_experimental.h's `can_loop`: a may_goto insn (BPF_JMP | BPF_JCOND,
/// opcode 0xe5) that falls through while the loop may go on and jumps to the
/// label when the budget is spent.
#[inline(always)]
unsafe fn can_loop() -> bool {
    let mut ret = true;
    core::arch::asm!(
        "1:",
        ".byte 0xe5",
        ".byte 0",
        ".long (({0} - 1b - 8) / 8) & 0xffff",
        ".short 0",
        label {
            ret = false;
        },
    );
    ret
}

/* Return 1 if the loop went on until the time was up. */
#[inline(always)]
fn spin() -> i32 {
    let t0 = bpf_ktime_get_ns();

    while unsafe { can_loop() } {}
    (bpf_ktime_get_ns().wrapping_sub(t0) > 100 * 1000 * 1000) as i32
}

#[no_mangle]
#[inline(never)]
extern "C" fn spins() -> i32 {
    spin()
}

#[no_mangle]
#[inline(never)]
extern "C" fn counts_to_1000() -> i32 {
    let mut cnt = unsafe { zero };
    let mut i = unsafe { zero };

    while i < 1000 && unsafe { can_loop() } {
        cnt = cnt.wrapping_add(1);
        i += 1;
    }
    cnt
}

/* Nothing special: the loops go on, then the time is up one time. */
#[link_section = "tc"]
#[no_mangle]
extern "C" fn normal_prog(ctx: *mut c_void) -> i32 {
    let mut n: i32 = 0;

    if counts_to_1000() != 1000 {
        return 100;
    }
    let mut i = 0;
    while i < TRIES {
        n = n.wrapping_add(spins());
        i += 1;
    }
    n
}

/*
 * Async callbacks
 */
#[allow(non_camel_case_types)]
#[repr(C, align(8))]
struct bpf_timer {
    __opaque: [u64; 2],
}

#[allow(non_camel_case_types)]
#[repr(C, align(8))]
struct bpf_wq {
    __opaque: [u64; 2],
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct bpf_task_work {
    __opaque: u64,
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct bpf_rcu_head {
    __opaque: [u64; 6],
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct elem {
    timer: bpf_timer,
    wq: bpf_wq,
    tw: bpf_task_work,
    rcu: bpf_rcu_head,
}

#[link_section = ".maps"]
#[no_mangle]
static r#async: BpfMap<i32, elem, { maps::ARRAY }, 2> = BpfMap::new();

#[no_mangle]
static mut timer_cnt: i32 = 0;
#[no_mangle]
static mut wq_cnt: i32 = 0;
#[no_mangle]
static mut tw_cnt: i32 = 0;
#[no_mangle]
static mut rcu_cnt: i32 = 0;
#[no_mangle]
static mut rcu_trace_cnt: i32 = 0;

type WqFn = extern "C" fn(*mut c_void, *mut i32, *mut c_void) -> i32;
type MapCbFn = extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i32;

extern "C" {
    fn bpf_wq_init(wq: *mut bpf_wq, p__map: *mut c_void, flags: u32) -> i32;
    fn bpf_wq_set_callback(wq: *mut bpf_wq, callback_fn: WqFn, flags: u32) -> i32;
    fn bpf_wq_start(wq: *mut bpf_wq, flags: u32) -> i32;
    fn bpf_task_work_schedule_resume(
        task: *mut c_void,
        tw: *mut bpf_task_work,
        map__map: *mut c_void,
        callback: MapCbFn,
    ) -> i32;
    fn bpf_call_rcu(rh: *mut bpf_rcu_head, map__map: *mut c_void, callback: MapCbFn) -> i32;
    fn bpf_call_rcu_tasks_trace(
        rh: *mut bpf_rcu_head,
        map__map: *mut c_void,
        callback: MapCbFn,
    ) -> i32;
    fn bpf_throw(cookie: u64);
}

#[no_mangle]
extern "C" fn timer_cb(map: *mut c_void, key: *mut i32, e: *mut elem) -> i32 {
    unsafe { timer_cnt = counts_to_1000() };
    0
}

#[no_mangle]
extern "C" fn wq_cb(map: *mut c_void, key: *mut i32, val: *mut c_void) -> i32 {
    unsafe { wq_cnt = counts_to_1000() };
    0
}

#[no_mangle]
extern "C" fn tw_cb(map: *mut c_void, key: *mut c_void, val: *mut c_void) -> i32 {
    unsafe { tw_cnt = counts_to_1000() };
    0
}

#[no_mangle]
extern "C" fn rcu_cb(map: *mut c_void, key: *mut c_void, val: *mut c_void) -> i32 {
    unsafe { rcu_cnt = counts_to_1000() };
    0
}

#[no_mangle]
extern "C" fn rcu_trace_cb(map: *mut c_void, key: *mut c_void, val: *mut c_void) -> i32 {
    unsafe { rcu_trace_cnt = counts_to_1000() };
    0
}

type TimerCbC = extern "C" fn(*mut c_void, *mut i32, *mut elem) -> i32;
type TimerCbHelper = extern "C" fn(*mut c_void, *mut i32, *mut elem) -> i64;

/// The C's `int` timer callback as the binding's `long` callback type: same
/// address, the kernel calls it (its R0 is the zero-extended `w0`).
#[inline(always)]
fn timer_callback(f: TimerCbC) -> TimerCbHelper {
    unsafe { core::mem::transmute::<TimerCbC, TimerCbHelper>(f) }
}

#[inline(always)]
fn async_map() -> *mut c_void {
    &r#async as *const _ as *mut c_void
}

/*
 * The time of this prog is up when it starts the callbacks. User space keeps the task on the cpu,
 * so the callbacks find what it has left. Each call of a callback is an invocation of its own.
 */
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn async_after_timeout(ctx: *mut c_void) -> i32 {
    let task: *mut c_void = bpf_get_current_task_btf();
    let key: i32 = 0;
    let key1: i32 = 1;

    let e = bpf_map_lookup_elem(&r#async, &key) as *mut elem;
    let e1 = bpf_map_lookup_elem(&r#async, &key1) as *mut elem;
    if e.is_null() || e1.is_null() {
        return 100;
    }
    unsafe {
        let timer = addr_of_mut!((*e).timer);
        if bpf_timer_init(timer, &r#async, CLOCK_MONOTONIC) != 0
            || bpf_timer_set_callback(timer, timer_callback(timer_cb)) != 0
        {
            return 101;
        }
        let wq = addr_of_mut!((*e).wq);
        if bpf_wq_init(wq, async_map(), 0) != 0 || bpf_wq_set_callback(wq, wq_cb, 0) != 0 {
            return 102;
        }
        if spins() == 0 {
            return 103;
        }
        /* control: the time is up */
        if counts_to_1000() != 0 {
            return 109;
        }
        if bpf_timer_start(timer, 0, BPF_F_TIMER_CPU_PIN) != 0 {
            return 104;
        }
        if bpf_wq_start(wq, 0) != 0 {
            return 105;
        }
        if bpf_task_work_schedule_resume(task, addr_of_mut!((*e).tw), async_map(), tw_cb) != 0 {
            return 106;
        }
        if bpf_call_rcu(addr_of_mut!((*e).rcu), async_map(), rcu_cb) != 0 {
            return 107;
        }
        if bpf_call_rcu_tasks_trace(addr_of_mut!((*e1).rcu), async_map(), rcu_trace_cb) != 0 {
            return 108;
        }
    }
    0
}

#[no_mangle]
static mut ticks: i32 = 0;

#[no_mangle]
extern "C" fn tick_cb(map: *mut c_void, key: *mut i32, e: *mut elem) -> i32 {
    unsafe {
        if counts_to_1000() != 1000 {
            ticks = 1000;
        }
        ticks = ticks.wrapping_add(1);
        if ticks < 100 {
            bpf_timer_start(addr_of_mut!((*e).timer), 20 * 1000 * 1000, BPF_F_TIMER_CPU_PIN);
        }
    }
    0
}

/*
 * A callback of the prog interrupts it, on the same cpu, each 20 ms. It has its own time. That
 * doesn't give more time to the prog. Return how long the loop went on, in ms.
 */
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn spin_under_timer(ctx: *mut c_void) -> i32 {
    let key: i32 = 1;

    let e = bpf_map_lookup_elem(&r#async, &key) as *mut elem;
    if e.is_null() {
        return 0;
    }
    let timer = unsafe { addr_of_mut!((*e).timer) };
    if bpf_timer_init(timer, &r#async, CLOCK_MONOTONIC) != 0
        || bpf_timer_set_callback(timer, timer_callback(tick_cb)) != 0
        || bpf_timer_start(timer, 20 * 1000 * 1000, BPF_F_TIMER_CPU_PIN) != 0
    {
        return 0;
    }
    let t0 = bpf_ktime_get_ns();
    while unsafe { can_loop() } {}
    (bpf_ktime_get_ns().wrapping_sub(t0) / 1000000) as i32
}

/*
 * Extension prog
 */
#[no_mangle]
#[inline(never)]
extern "C" fn replaced_global(i: i32) -> i32 {
    spin().wrapping_add(i)
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn freplace_target(ctx: *mut c_void) -> i32 {
    let mut n: i32 = 0;

    let mut i = 0;
    while i < TRIES {
        n = n.wrapping_add(replaced_global(unsafe { zero }));
        i += 1;
    }
    n
}

/*
 * Tail calls
 */
bpf_map! {
    jmp_table {
        r#type: *const [i32; maps::PROG_ARRAY],
        max_entries: *const [i32; 1],
        key_size: *const [i32; 4],
        value_size: *const [i32; 4],
    }
}

#[no_mangle]
static mut tail_callee_spun: i32 = 0;

#[link_section = "tc"]
#[no_mangle]
extern "C" fn tail_callee(skb: *mut __sk_buff) -> i32 {
    unsafe {
        tail_callee_spun = 0;
        let mut i = 0;
        while i < TRIES {
            tail_callee_spun = tail_callee_spun.wrapping_add(spins());
            i += 1;
        }
    }
    0
}

#[no_mangle]
#[inline(never)]
extern "C" fn tail_calls(skb: *mut __sk_buff) -> i32 {
    bpf_tail_call(skb as *const c_void, &jmp_table, 0);
    unsafe { zero.wrapping_add(100) }
}

/* The target of the tail call is another prog. It returns to this function. */
#[link_section = "tc"]
#[no_mangle]
extern "C" fn tail_call_in_subprog(skb: *mut __sk_buff) -> i32 {
    let mut n = tail_calls(skb);

    if counts_to_1000() != 1000 {
        return 101;
    }
    let mut i = 0;
    while i < TRIES {
        n = n.wrapping_add(spins());
        i += 1;
    }
    n
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn tail_call_after_timeout(skb: *mut __sk_buff) -> i32 {
    spins();
    bpf_tail_call(skb as *const c_void, &jmp_table, 0);
    100
}

#[no_mangle]
#[inline(never)]
extern "C" fn throws() -> i32 {
    spin();
    unsafe { bpf_throw(7) };
    0
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn throw_after_timeout(ctx: *mut c_void) -> i32 {
    throws()
}

/*
 * bpf_user_ringbuf_drain()
 */
bpf_map! {
    user_ringbuf {
        r#type: *const [i32; 31], // BPF_MAP_TYPE_USER_RINGBUF
        max_entries: *const [i32; 4096],
    }
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct bpf_dynptr {
    __opaque: [u64; 2],
}

// C `long`: isize is `long` in BTF (i64 is `long long`).
#[no_mangle]
extern "C" fn drain_cb(dynptr: *mut bpf_dynptr, spun: *mut i32) -> isize {
    // `*spun += spin()`: clang reads *spun after the call
    let s = spin();
    unsafe { *spun = (*spun).wrapping_add(s) };
    0
}

type DrainCbC = extern "C" fn(*mut bpf_dynptr, *mut i32) -> isize;
type DrainCbHelper = extern "C" fn(*mut c_void, *mut i32) -> i64;

#[link_section = "syscall"]
#[no_mangle]
extern "C" fn drain(ctx: *mut c_void) -> i32 {
    let mut spun: i32 = 0;

    // The C's callback type as the binding's (see timer_callback).
    let cb = unsafe { core::mem::transmute::<DrainCbC, DrainCbHelper>(drain_cb) };
    let ret = bpf_user_ringbuf_drain(&user_ringbuf, cb, &mut spun, 0);
    (ret as i32).wrapping_mul(10).wrapping_add(spun)
}

/*
 * A tracing prog with large frames: they are in a private stack.
 */
#[no_mangle]
static mut priv_stack_spun: i32 = 0;
#[no_mangle]
static mut priv_stack_cb_spun: i32 = 0;

// volatile char buf[128] = {};
#[repr(C, align(8))]
struct Frame([i8; 128]);

/// Zero the frame with volatile 8-byte stores (clang's expansion of the
/// initializer), so the whole 128 bytes stay on the stack.
#[inline(always)]
unsafe fn zeroed_frame(buf: &mut MaybeUninit<Frame>) -> *mut i8 {
    let p = buf.as_mut_ptr() as *mut i8;
    let mut off = 0;
    while off < 128 {
        write_volatile(p.add(off) as *mut u64, 0);
        off += 8;
    }
    p
}

/// `buf[zero & 127]`: a volatile `char` load, sign-extended to `int`.
#[inline(always)]
unsafe fn frame_at_zero(p: *mut i8) -> i32 {
    read_volatile(p.add((zero & 127) as usize)) as i32
}

#[no_mangle]
#[inline(never)]
extern "C" fn spins_with_stack() -> i32 {
    let mut buf = MaybeUninit::<Frame>::uninit();
    let p = unsafe { zeroed_frame(&mut buf) };

    spin().wrapping_add(unsafe { frame_at_zero(p) })
}

#[no_mangle]
extern "C" fn priv_stack_cb(i: u64, spun: *mut i32) -> i32 {
    let mut buf = MaybeUninit::<Frame>::uninit();
    let p = unsafe { zeroed_frame(&mut buf) };

    // `*spun += spin() + buf[zero & 127]`: clang reads *spun last
    let s = spin().wrapping_add(unsafe { frame_at_zero(p) });
    unsafe { *spun = (*spun).wrapping_add(s) };
    0
}

type LoopCbC = extern "C" fn(u64, *mut i32) -> i32;
type LoopCbHelper = extern "C" fn(u64, *mut i32) -> i64;

#[link_section = "fentry/bpf_fentry_test1"]
#[no_mangle]
extern "C" fn priv_stack(ctx: *const u64) -> i32 {
    let mut buf = MaybeUninit::<Frame>::uninit();
    let p = unsafe { zeroed_frame(&mut buf) };
    let mut n = unsafe { frame_at_zero(p) };
    let mut spun: i32 = 0;

    let mut i = 0;
    while i < TRIES {
        n = n.wrapping_add(spins_with_stack());
        i += 1;
    }
    // The C's `int` callback as the binding's `long` one (see timer_callback).
    let cb = unsafe { core::mem::transmute::<LoopCbC, LoopCbHelper>(priv_stack_cb) };
    bpf_loop(TRIES as u32, cb, &mut spun, unsafe { zero } as i64 as u64);
    unsafe {
        priv_stack_spun = n;
        priv_stack_cb_spun = spun;
    }
    0
}

bpf_object!("GPL");
