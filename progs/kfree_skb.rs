// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Direct translation of tools/testing/selftests/bpf/progs/kfree_skb.c,
// bpf-rs-core idiom.
//
// tp_btf/fentry/fexit ctx args are trusted PTR_TO_BTF_ID: the verifier
// types them from the real kernel function/tracepoint prototype regardless
// of how the local Rust side casts the raw ctx slot, so #[btf] field
// chains through struct-typed pointers (dev) can dereference directly
// (`.get()`), exactly like C's `__builtin_preserve_access_index`. Only the
// non-struct `data` pointer needs an explicit bpf_probe_read_kernel to read
// past it, matching the C original's own split between direct CO-RE field
// reads and probe-read calls.
//
// Each field chain is written once, in an #[inline(always)] accessor, so
// every access is a load (or, for `cb` and `__pkt_type_offset`, an address)
// with its CO-RE relocation in the program itself, as in the C object.
//
// The C source's bpf_printk() calls are bpf_trace_printk() with the same
// format strings; the `dev->ifalias->rcuhead.next`/`->func` chase and the
// `__pkt_type_offset`/`pkt_type` probe read that feed them are kept, as in
// the C.

use core::ffi::c_void;

use bpf_rs_core::bpf_map;
use bpf_rs_core::bpf_object;
use bpf_rs_core::helpers::{bpf_probe_read_kernel, bpf_skb_output, bpf_trace_printk};
use bpf_rs_core::progs::fentry_arg;
use btf_macros::btf;

bpf_map! {
    perf_buf_map {
        r#type: *const [i32; 4], // BPF_MAP_TYPE_PERF_EVENT_ARRAY = 4
        key: *const i32,
        value: *const i32,
    }
}

#[btf]
struct callback_head {
    next: *mut callback_head,
    // C: `void (*func)(struct callback_head *)`. Only its VALUE is printed,
    // and a byte-offset relocation just needs pointer compatibility.
    func: *mut u8,
}

#[btf]
struct dev_ifalias {
    rcuhead: callback_head,
}

#[btf]
struct net_device {
    ifindex: i32,
    ifalias: *mut dev_ifalias,
}

#[btf]
struct atomic_local {
    counter: i32,
}

#[btf]
struct refcount_local {
    refs: atomic_local,
}

#[btf]
struct sk_buff {
    len: u32,
    dev: *mut net_device,
    users: refcount_local,
    data: *mut u8,
    cb: [u8; 48],
    queue_mapping: u16,
    // Zero-length marker the C source takes the ADDRESS of to reach the
    // bitfield byte holding pkt_type; CO-RE resolves it by name like any
    // other member.
    __pkt_type_offset: [u8; 0],
}

#[repr(C)]
struct Meta {
    ifindex: i32,
    cb32_0: u32,
    cb8_0: u8,
    // C's `struct meta meta = {}` zeroes the tail padding too, and all 12
    // bytes go to bpf_skb_output().
    _pad: [u8; 3],
}

#[inline(always)]
fn htons(x: u16) -> u16 {
    x.to_be()
}

const BPF_F_CURRENT_CPU: u64 = 0xffffffff;

#[inline(always)]
fn skb_len(skb: *const sk_buff) -> u32 {
    *unsafe { &*skb }.len().get().unwrap()
}

#[inline(always)]
fn skb_users(skb: *const sk_buff) -> i32 {
    *unsafe { &*skb }.users().refs().counter().get().unwrap()
}

#[inline(always)]
fn skb_data(skb: *const sk_buff) -> *mut u8 {
    *unsafe { &*skb }.data().get().unwrap()
}

#[inline(always)]
fn skb_dev(skb: *const sk_buff) -> *mut net_device {
    *unsafe { &*skb }.dev().get().unwrap()
}

#[inline(always)]
fn skb_cb_ptr(skb: *const sk_buff) -> *const u8 {
    unsafe { &*skb }.cb().as_ptr() as *const u8
}

#[inline(always)]
fn skb_queue_mapping(skb: *const sk_buff) -> u16 {
    *unsafe { &*skb }.queue_mapping().get().unwrap()
}

#[inline(always)]
fn skb_pkt_type_offset(skb: *const sk_buff) -> *const c_void {
    unsafe { &*skb }.__pkt_type_offset().as_ptr() as *const c_void
}

#[inline(always)]
fn dev_ifalias_ptr(dev: *const net_device) -> *mut dev_ifalias {
    *unsafe { &*dev }.ifalias().get().unwrap()
}

#[inline(always)]
fn ifalias_rcuhead_next(ifalias: *const dev_ifalias) -> *mut callback_head {
    *unsafe { &*ifalias }.rcuhead().next().get().unwrap()
}

#[inline(always)]
fn cbhead_func(ptr: *const callback_head) -> *mut u8 {
    *unsafe { &*ptr }.func().get().unwrap()
}

#[inline(always)]
fn dev_ifindex(dev: *const net_device) -> i32 {
    *unsafe { &*dev }.ifindex().get().unwrap()
}

#[link_section = "tp_btf/kfree_skb"]
#[no_mangle]
extern "C" fn trace_kfree_skb(ctx: *const u64) -> i32 {
    let skb = fentry_arg(ctx, 0) as *const sk_buff;

    let users = skb_users(skb);
    let data = skb_data(skb);
    let dev = skb_dev(skb);
    let ifindex = dev_ifindex(dev);
    let cb8: *const u8 = skb_cb_ptr(skb);
    let cb32: *const u32 = cb8 as *const u32;
    let ptr = ifalias_rcuhead_next(dev_ifalias_ptr(dev));
    let func = cbhead_func(ptr);

    let meta = Meta {
        ifindex,
        // C's `cb32[2]`: one u32 load (skb->cb is 8-byte aligned).
        cb32_0: unsafe { *cb32.add(2) },
        cb8_0: unsafe { *cb8.add(8) },
        _pad: [0; 3],
    };

    let mut pkt_type: u8 = 0;
    bpf_probe_read_kernel(
        &mut pkt_type,
        core::mem::size_of::<u8>() as u32,
        skb_pkt_type_offset(skb),
    );
    pkt_type &= 7;

    // read eth proto
    let mut pkt_data: u16 = 0;
    bpf_probe_read_kernel(
        &mut pkt_data,
        core::mem::size_of::<u16>() as u32,
        unsafe { data.add(12) } as *const c_void,
    );

    {
        static F1: &[u8] = b"rcuhead.next %llx func %llx\n\0";
        bpf_trace_printk(
            F1.as_ptr() as *const c_void,
            F1.len() as u32,
            ptr as u64,
            func as u64,
            0,
        );
        static F2: &[u8] = b"skb->len %d users %d pkt_type %x\n\0";
        bpf_trace_printk(
            F2.as_ptr() as *const c_void,
            F2.len() as u32,
            skb_len(skb) as u64,
            users as u64,
            pkt_type as u64,
        );
        static F3: &[u8] = b"skb->queue_mapping %d\n\0";
        bpf_trace_printk(
            F3.as_ptr() as *const c_void,
            F3.len() as u32,
            skb_queue_mapping(skb) as u64,
            0,
            0,
        );
        static F4: &[u8] = b"dev->ifindex %d data %llx pkt_data %x\n\0";
        bpf_trace_printk(
            F4.as_ptr() as *const c_void,
            F4.len() as u32,
            meta.ifindex as u64,
            data as u64,
            pkt_data as u64,
        );
        static F5: &[u8] = b"cb8_0:%x cb32_0:%x\n\0";
        bpf_trace_printk(
            F5.as_ptr() as *const c_void,
            F5.len() as u32,
            meta.cb8_0 as u64,
            meta.cb32_0 as u64,
            0,
        );
    }

    if users != 1 || pkt_data != htons(0x86dd) || meta.ifindex != 1 {
        // raw tp ignores return value
        return 0;
    }

    bpf_skb_output(
        skb as *const c_void,
        &perf_buf_map,
        (72u64 << 32) | BPF_F_CURRENT_CPU,
        &meta,
        core::mem::size_of::<Meta>() as u64,
    );
    0
}

// The C original names its bss global `result` (an anonymous struct of the
// two bools); the internalize keep-list is derived from the C object's
// global symbol names, so the symbol must be called `result` here too, or
// the whole .bss DATASEC gets internalized away (nothing in this object
// ever reads it back, so an internalized-linkage global's writes are dead
// stores) and the regenerated skeleton loses its `bss` map entirely. A
// *named* Rust struct type here makes bpftool's skeleton generator emit an
// unresolved forward declaration (it assumes a named struct's definition
// exists in a header the userspace TU already includes -- see
// named-struct-bss-member-must-match-uapi-name); a fixed-size array of a
// primitive avoids that entirely and matches the anonymous struct's raw
// 2-byte layout the userspace test reads via bpf_map_lookup_elem.
#[no_mangle]
static mut result: [bool; 2] = [false, false];

#[link_section = "fentry/eth_type_trans"]
#[no_mangle]
extern "C" fn fentry_eth_type_trans(ctx: *const u64) -> i32 {
    let skb = fentry_arg(ctx, 0) as *const sk_buff;
    let dev = fentry_arg(ctx, 1) as *const net_device;

    let len = skb_len(skb);
    let ifindex = dev_ifindex(dev);

    // fentry sees full packet including L2 header
    if len != 74 || ifindex != 1 {
        return 0;
    }
    unsafe {
        (*core::ptr::addr_of_mut!(result))[0] = true;
    }
    0
}

#[link_section = "fexit/eth_type_trans"]
#[no_mangle]
extern "C" fn fexit_eth_type_trans(ctx: *const u64) -> i32 {
    let skb = fentry_arg(ctx, 0) as *const sk_buff;
    let dev = fentry_arg(ctx, 1) as *const net_device;
    let protocol = fentry_arg(ctx, 2) as u16;

    let len = skb_len(skb);
    let ifindex = dev_ifindex(dev);

    // fexit sees packet without L2 header that eth_type_trans should have
    // consumed.
    if len != 60 || protocol != htons(0x86dd) || ifindex != 1 {
        return 0;
    }
    unsafe {
        (*core::ptr::addr_of_mut!(result))[1] = true;
    }
    0
}

bpf_object!("GPL");
