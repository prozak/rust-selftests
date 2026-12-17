// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![cfg_attr(verus_keep_ghost, feature(sized_hierarchy, proc_macro_hygiene))]

// Verus copy of progs/skb_pkt_end.rs (docs/verus-feasibility.md):
// `make verus-skb_pkt_end` proves it and checks that its BPF build has the
// same instructions as bld/skb_pkt_end.bpf.o. Repair the translation in
// progs/ first, then carry the change over here.
//
// Direct translation of tools/testing/selftests/bpf/progs/skb_pkt_end.c
// (bpf-rs-core idiom).

use bpf_rs_core::bpf_object;
use bpf_rs_core::ctx::__sk_buff;
use bpf_rs_core::helpers::bpf_skb_store_bytes;
use bpf_rs_core::vload;
use core::ffi::c_void;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
include!("specs.rs");

// VERUS: property (issue #123) = `data + 54` cannot overflow, and every
// header read (ip->protocol, tcp->dest, tcp->urg_ptr) lies inside
// [data, data_end).
// Proved = get_iphdr's `data + ETH_IPV4_TCP_SIZE` does not overflow
// GIVEN the trusted bound on skb_data (data <= usize::MAX - 54, an
// assumption about the kernel, see Trusted), get_iphdr returns either
// null or data + 14 with data + 54 <= data_end, and the three field reads
// at ip + 9 (1 byte), tcp + 2 and tcp + 18 (2 bytes each, tcp = ip + 20)
// each satisfy `data <= addr && addr + size <= data_end` -- the `requires`
// of the read wrappers, discharged at their 3 call sites from the one
// `data + 54 > data_end` check, whatever the packet holds. Also proved:
// ETH_IPV4_TCP_SIZE == 54 and the stored offset == 23.
// Trusted = the 7 VERUS_TRUSTED wrappers below (2 ctx field loads, the
// usize-to-pointer cast, the 3 header field reads, the bpf_skb_store_bytes
// call with its raw borrow of `proto`; their bodies are not checked, the
// read wrappers' requires are), the struct layouts (rustc-checked) and
// specs.rs (is_null, <*const T>::add, usize width, opaque __sk_buff).
// Assumed about the kernel: skb_data's ensures, data <= usize::MAX - 54
// (no packet starts within 54 bytes of the top of the address space).
// The source reads __sk_buff's u32 `data` field, but the verifier
// rewrites that ctx load into a 64-bit load of skb->data, a kernel
// pointer, and the object adds 54 to it in 64 bits: the u32 type bounds
// nothing at run time, so the wrappers return the 64-bit usize value.
// Verus: 7 verified, 0 errors, ~0.9 s wall clock (4 threads).
// Broken variants rejected: the length check `data + 53 > data_end`
// (`postcondition not satisfied` at get_iphdr's ensures); the check and
// that ensures both lowered to 53 (`precondition not satisfied` at the
// tcp_urg_ptr call); skb_data without its ensures (`precondition not
// satisfied` at the get_iphdr call, failing `data <= usize::MAX - 54`);
// get_iphdr without that requires (`possible arithmetic
// underflow/overflow` at `data + ETH_IPV4_TCP_SIZE`).

#[cfg_attr(verus_keep_ghost, verus_verify)]
const IPPROTO_TCP: u8 = 6;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const BPF_F_RECOMPUTE_CSUM: u64 = 1 << 0;

// struct ethhdr (linux/if_ether.h): full layout, only used for its size.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[repr(C)]
struct EthHdr {
    h_dest: [u8; 6],
    h_source: [u8; 6],
    h_proto: u16,
}

// struct iphdr (linux/ip.h): only `protocol` is read; the rest is kept as
// raw fields so the struct's size (and thus `protocol`'s offset, and the
// following tcphdr's offset) matches the real header exactly.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[repr(C)]
struct IpHdr {
    ihl_version: u8,
    tos: u8,
    tot_len: u16,
    id: u16,
    frag_off: u16,
    ttl: u8,
    protocol: u8,
    check: u16,
    saddr: u32,
    daddr: u32,
}

// offsetof(struct iphdr, protocol)
#[cfg_attr(verus_keep_ghost, verus_verify)]
const IPHDR_PROTOCOL_OFFSET: u32 = 1 + 1 + 2 + 2 + 2 + 1;

// struct tcphdr (linux/tcp.h): only dest/urg_ptr are read; the rest is kept
// as raw fields for the correct struct size.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[repr(C)]
struct TcpHdr {
    source: u16,
    dest: u16,
    seq: u32,
    ack_seq: u32,
    flags: u16,
    window: u16,
    check: u16,
    urg_ptr: u16,
}

// Verus: the header sizes the pointer arithmetic below moves by (checked
// by rustc at compile time, not assumed).
#[cfg(verus_keep_ghost)]
verus! {
global layout EthHdr is size == 14, align == 2;
global layout IpHdr is size == 20, align == 4;
global layout TcpHdr is size == 20, align == 4;
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ensures ETH_IPV4_TCP_SIZE == 54))]
const ETH_IPV4_TCP_SIZE: usize =
    14 + core::mem::size_of::<IpHdr>() + core::mem::size_of::<TcpHdr>();

// sizeof(struct ethhdr) + offsetof(struct iphdr, protocol)
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ensures PROTO_STORE_OFFSET == 23))]
const PROTO_STORE_OFFSET: u32 = core::mem::size_of::<EthHdr>() as u32 + IPHDR_PROTOCOL_OFFSET;

// Trusted accessors: Verus cannot dereference a raw pointer, take the raw
// borrows behind vload!, turn an integer into a pointer, or call a helper
// through its function-pointer thunk.
// VERUS_TRUSTED: u32 ctx load the kernel rewrites to a 64-bit load of skb->data; the ensures is assumed about the kernel, not proved
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r <= usize::MAX - 54))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn skb_data(skb: *const __sk_buff) -> usize {
    vload!((*skb).data) as usize
}

// VERUS_TRUSTED: u32 ctx load the kernel rewrites to a 64-bit load of skb->data_end (no bound assumed)
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn skb_data_end(skb: *const __sk_buff) -> usize {
    vload!((*skb).data_end) as usize
}

// VERUS_TRUSTED: integer-to-pointer cast; the ensures states the identity
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r@.addr == addr))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn pkt_ptr(addr: usize) -> *const EthHdr {
    addr as *const EthHdr
}

// The read wrappers take `data`/`data_end` only for their `requires`
// (the byte read lies in [data, data_end)); the BPF code never uses them.
// VERUS_TRUSTED: raw read of ip->protocol (1 byte at ip + 9); the requires is the claim checked at each call
#[cfg_attr(verus_keep_ghost, verus_spec(requires
    _data <= ip@.addr + 9,
    ip@.addr + 9 + 1 <= _data_end))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn ip_protocol(ip: *const IpHdr, _data: usize, _data_end: usize) -> u8 {
    unsafe { (*ip).protocol }
}

// VERUS_TRUSTED: raw read of tcp->dest (2 bytes at tcp + 2); the requires is the claim checked at each call
#[cfg_attr(verus_keep_ghost, verus_spec(requires
    _data <= tcp@.addr + 2,
    tcp@.addr + 2 + 2 <= _data_end))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn tcp_dest(tcp: *const TcpHdr, _data: usize, _data_end: usize) -> u16 {
    unsafe { (*tcp).dest }
}

// VERUS_TRUSTED: raw read of tcp->urg_ptr (2 bytes at tcp + 18); the requires is the claim checked at each call
#[cfg_attr(verus_keep_ghost, verus_spec(requires
    _data <= tcp@.addr + 18,
    tcp@.addr + 18 + 2 <= _data_end))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn tcp_urg_ptr(tcp: *const TcpHdr, _data: usize, _data_end: usize) -> u16 {
    unsafe { (*tcp).urg_ptr }
}

// VERUS_TRUSTED: raw borrow of proto + helper call (the kernel bounds the store)
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn store_proto(skb: *const __sk_buff, offset: u32, proto: &u8) {
    bpf_skb_store_bytes(
        skb as *const c_void,
        offset,
        proto as *const u8 as *const c_void,
        core::mem::size_of::<u8>() as u32,
        BPF_F_RECOMPUTE_CSUM,
    );
}

// `data`/`data_end` must each be loaded exactly once and the value reused
// for both the bounds check and the pointer arithmetic below: the verifier
// ties a packet pointer's checked range to the specific register produced
// by its load instruction, not to the ctx field it came from. C's
// non-volatile `skb->data` reads get CSE'd by clang into a single load
// here for the same reason; `vload!` would force two independent loads
// and drop the range on the second one.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => requires
        data <= usize::MAX - 54,
    ensures
        r@.addr != 0 ==> (r@.addr == data + 14 && data + 54 <= data_end)))]
#[inline(always)]
fn get_iphdr(data: usize, data_end: usize) -> *const IpHdr {
    if data + ETH_IPV4_TCP_SIZE > data_end {
        return core::ptr::null();
    }

    let eth = pkt_ptr(data);
    unsafe { eth.add(1) as *const IpHdr }
}

#[cfg_attr(verus_keep_ghost, verus_verify, verifier::assume_unsupported_attributes)]
#[link_section = "tc"]
#[no_mangle]
extern "C" fn main_prog(skb: *const __sk_buff) -> i32 {
    let data = skb_data(skb);
    let data_end = skb_data_end(skb);

    let ip = get_iphdr(data, data_end);
    if ip.is_null() {
        return -1;
    }

    let mut proto = ip_protocol(ip, data, data_end);
    if proto != IPPROTO_TCP {
        return -1;
    }

    let tcp = unsafe { ip.add(1) as *const TcpHdr };
    if tcp_dest(tcp, data, data_end) != 0 {
        return -1;
    }

    let urg_ptr = tcp_urg_ptr(tcp, data, data_end) as i32;

    // Checksum validation part
    proto = proto.wrapping_add(1);
    let offset = PROTO_STORE_OFFSET;
    store_proto(skb, offset, &proto);

    urg_ptr
}

#[cfg(not(verus_keep_ghost))]
bpf_object!("GPL");
