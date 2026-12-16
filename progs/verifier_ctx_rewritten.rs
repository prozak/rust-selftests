// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(link_llvm_intrinsics)]
#![allow(internal_features)]

// Direct translation of
// tools/testing/selftests/bpf/progs/verifier_ctx_rewritten.c
// (bpf-rs-core idiom). Every program reads its context through plain
// fixed-offset loads, which the verifier rewrites (convert_ctx_accesses);
// no CO-RE, no helper calls.

// The C object's program order (and with it its section order).
// BPF_PROGRAM_ORDER: skb_socket sockops_args_reply sk_msg_data sockopt_optval skb_narrow_field skb_merge_loads

use bpf_rs_core::ctx::__sk_buff;
use bpf_rs_core::{bpf_object, test_tags};

// clang's `__attribute__((preserve_static_offset))` (vmlinux.h puts it on
// the ctx structs) wraps the base pointer of each member access in this
// intrinsic; the BPF backend's BPFPreserveStaticOffset pass then keeps
// every load off it a separate fixed-offset load, which the verifier
// requires of a ctx access (it rejects a load through a ctx pointer the
// program has moved).
extern "C" {
    #[link_name = "llvm.preserve.static.offset"]
    fn preserve_static_offset(p: *mut __sk_buff) -> *mut __sk_buff;
}

/// UAPI struct bpf_sock (linux/bpf.h). `dst_port` is __be16 followed by an
/// unnamed 16-bit zero pad; only `family` is read here.
#[allow(non_camel_case_types)]
#[repr(C)]
pub struct bpf_sock {
    pub bound_dev_if: u32,
    pub family: u32,
    pub r#type: u32,
    pub protocol: u32,
    pub mark: u32,
    pub priority: u32,
    pub src_ip4: u32,
    pub src_ip6: [u32; 4],
    pub src_port: u32,
    pub dst_port: u16,
    pub _pad: u16,
    pub dst_ip4: u32,
    pub dst_ip6: [u32; 4],
    pub state: u32,
    pub rx_queue_mapping: i32,
}

/// The anonymous `args`/`reply`/`replylong` union at offset 4 of
/// struct bpf_sock_ops (Rust has no anonymous unions, so it is named).
#[allow(non_camel_case_types)]
#[repr(C)]
pub union bpf_sock_ops_reply {
    pub args: [u32; 4],
    pub reply: u32,
    pub replylong: [u32; 4],
}

/// UAPI struct bpf_sock_ops (linux/bpf.h), full layout through
/// skb_hwtstamp. sk/skb_data/skb_data_end are __bpf_md_ptr unions
/// (pointer overlaid with u64), represented as u64.
#[allow(non_camel_case_types)]
#[repr(C)]
pub struct bpf_sock_ops {
    pub op: u32,
    pub u: bpf_sock_ops_reply,
    pub family: u32,
    pub remote_ip4: u32,
    pub local_ip4: u32,
    pub remote_ip6: [u32; 4],
    pub local_ip6: [u32; 4],
    pub remote_port: u32,
    pub local_port: u32,
    pub is_fullsock: u32,
    pub snd_cwnd: u32,
    pub srtt_us: u32,
    pub bpf_sock_ops_cb_flags: u32,
    pub state: u32,
    pub rtt_min: u32,
    pub snd_ssthresh: u32,
    pub rcv_nxt: u32,
    pub snd_nxt: u32,
    pub snd_una: u32,
    pub mss_cache: u32,
    pub ecn_flags: u32,
    pub rate_delivered: u32,
    pub rate_interval_us: u32,
    pub packets_out: u32,
    pub retrans_out: u32,
    pub total_retrans: u32,
    pub segs_in: u32,
    pub data_segs_in: u32,
    pub segs_out: u32,
    pub data_segs_out: u32,
    pub lost_out: u32,
    pub sacked_out: u32,
    pub sk_txhash: u32,
    pub bytes_received: u64,
    pub bytes_acked: u64,
    pub sk: u64,
    pub skb_data: u64,
    pub skb_data_end: u64,
    pub skb_len: u32,
    pub skb_tcp_flags: u32,
    pub skb_hwtstamp: u64,
}

/// UAPI struct sk_msg_md (linux/bpf.h). data/data_end/sk are
/// __bpf_md_ptr unions, represented as u64.
#[allow(non_camel_case_types)]
#[repr(C)]
pub struct sk_msg_md {
    pub data: u64,
    pub data_end: u64,
    pub family: u32,
    pub remote_ip4: u32,
    pub local_ip4: u32,
    pub remote_ip6: [u32; 4],
    pub local_ip6: [u32; 4],
    pub remote_port: u32,
    pub local_port: u32,
    pub size: u32,
    pub sk: u64,
}

/// UAPI struct bpf_sockopt (linux/bpf.h). sk/optval/optval_end are
/// __bpf_md_ptr unions, represented as u64.
#[allow(non_camel_case_types)]
#[repr(C)]
pub struct bpf_sockopt {
    pub sk: u64,
    pub optval: u64,
    pub optval_end: u64,
    pub level: i32,
    pub optname: i32,
    pub optlen: i32,
    pub retval: i32,
}

test_tags! {
    skb_socket: __success;
    sockops_args_reply: __success;
    sk_msg_data: __success;
    sockopt_optval: __success;
    skb_narrow_field: __success;
    skb_merge_loads: __success;
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn skb_socket(skb: *mut __sk_buff) -> i32 {
    let sk = unsafe { (*skb).sk } as *const bpf_sock;

    if sk.is_null() {
        0
    } else {
        unsafe { (*sk).family as i32 }
    }
}

#[link_section = "sockops"]
#[no_mangle]
extern "C" fn sockops_args_reply(skops: *mut bpf_sock_ops) -> i32 {
    unsafe {
        (*skops).u.reply = (*skops).u.args[1];
    }
    0
}

#[link_section = "sk_msg"]
#[no_mangle]
extern "C" fn sk_msg_data(msg: *mut sk_msg_md) -> i32 {
    unsafe { ((*msg).data < (*msg).data_end) as i32 }
}

#[link_section = "cgroup/getsockopt"]
#[no_mangle]
extern "C" fn sockopt_optval(ctx: *mut bpf_sockopt) -> i32 {
    unsafe { ((*ctx).optval < (*ctx).optval_end) as i32 }
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn skb_narrow_field(skb: *mut __sk_buff) -> i32 {
    // Byte 1 of skb->mark: a 1-byte ctx load at offset 9.
    unsafe { *(core::ptr::addr_of!((*skb).mark) as *const u8).add(1) as i32 }
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn skb_merge_loads(skb: *mut __sk_buff) -> i32 {
    // Without preserve_static_offset LLVM sinks the two branch loads into
    // one load from a selected address (r1 += r2; w0 = *(u32 *)(r1 + 0)),
    // which the verifier rejects for a ctx pointer.
    let skb = unsafe { preserve_static_offset(skb) };
    let value: u32 = if unsafe { (*skb).len } != 0 {
        unsafe { (*skb).pkt_type }
    } else {
        unsafe { (*skb).mark }
    };
    value as i32
}

bpf_object!("GPL");
