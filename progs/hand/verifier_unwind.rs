// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_unwind.c, translated
// by hand; include!d by the generated progs/verifier_unwind.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_map_lookup_elem, bpf_timer_init, bpf_timer_start};

/// bpf_timer_set_callback (helper 170) with the C's `(void *)async_cb_unwinds`:
/// the callback is a naked `unsigned long (void)` subprogram (bpf-rs-core's
/// binding wants the kernel's three-argument callback type).
#[inline(always)]
fn timer_set_callback(timer: *mut bpf_timer, cb: extern "C" fn() -> u64) -> i64 {
    let f: extern "C" fn(*mut bpf_timer, extern "C" fn() -> u64) -> i64 = unsafe { core::mem::transmute(170usize) };
    f(timer, cb)
}

// HAND: async_callback_unwinds -- translate the C below (see the file comment)
//   /* The kernel calls it. It's the top frame like the main prog: unwind_exit is exit. */
//   SEC("tc")
//   __description("unwind: async callback unwinds")
//   __arch_x86_64
//   __arch_arm64
//   __load_if_JITed()
//   __success __retval(0)
//   int async_callback_unwinds(void *ctx)
//   {
//       struct timer_elem *val;
//       int key = 0;
//
//       val = bpf_map_lookup_elem(&timer_map, &key);
//       if (!val)
//           return 0;
//
//       bpf_timer_init(&val->t, &timer_map, 0);
//       bpf_timer_set_callback(&val->t, (void *)async_cb_unwinds);
//       bpf_timer_start(&val->t, 0, 0);
//       return 0;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn async_callback_unwinds(_ctx: *mut c_void) -> i32 {
    let key: i32 = 0;
    let val = bpf_map_lookup_elem(&timer_map, &key) as *mut timer_elem;
    if val.is_null() {
        return 0;
    }
    unsafe {
        let t = core::ptr::addr_of_mut!((*val).t);
        bpf_timer_init(t, &timer_map, 0);
        timer_set_callback(t, async_cb_unwinds);
        bpf_timer_start(t, 0, 0);
    }
    0
}

// HAND: exception_cb_unwinds -- translate the C below (see the file comment)
//   /* Not naked: the argument has to have a name in BTF */
//   __noinline int exception_cb_unwinds(__u64 cookie)
//   {
//       if (cookie)
//           asm volatile ("r0 = 7;" unwind_exit :: __imm_unwind_exit : "r0");
//       return 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn exception_cb_unwinds(cookie: u64) -> i32 {
    // An early return, not `if cookie != 0 { asm }`: the verifier rejects an
    // insn after unwind_exit that nothing jumps to ("unreachable insn"), so
    // the asm has to fall through into the `return 0` as it does in clang's
    // object. With the C's shape rustc puts the asm block last and ends it
    // with a jump back to the return. options(noreturn) does not help:
    // rust-bpf's add_ksyms.py turns the `unreachable` behind it into a `ret`.
    if cookie == 0 {
        return 0;
    }
    // .8byte 4245 (0x1095): BPF_RAW_INSN(BPF_JMP | BPF_EXIT, 0, BPF_UNWIND_EXIT, 0, 0)
    unsafe { core::arch::asm!("r0 = 7", ".8byte 4245", out("r0") _, options(nostack)) };
    0
}

// HAND: exception_callback_unwinds -- translate the C below (see the file comment)
//   SEC("tc")
//   __description("unwind: exception callback unwinds")
//   __arch_x86_64
//   __arch_arm64
//   __load_if_JITed()
//   __attribute__((btf_decl_tag("exception_callback:exception_cb_unwinds")))
//   __success __retval(7)
//   int exception_callback_unwinds(struct __sk_buff *skb)
//   {
//       bpf_throw(skb->len);
//       return 0;
//   }
#[btf_macros::btf_tag(decl_tag = "exception_callback:exception_cb_unwinds")]
#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_callback_unwinds(skb: *mut __sk_buff) -> i32 {
    unsafe { bpf_throw((*skb).len as u64) };
    0
}
