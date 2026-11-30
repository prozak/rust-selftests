// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_xdp_lb_bench.c, translated
// by hand; include!d by the generated progs/plain_c_xdp_lb_bench.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).
//
// The bodies are those of progs/xdp_lb_bench.rs (the twin) with the plain C
// file's changes: BENCH_BPF_LOOP is a plain `__u32` counter loop against the
// volatile `batch_iters` (no may_goto), and the helpers that lost
// `__always_inline` are what clang made of them for this object: encap_v4,
// encap_v6 (6 arguments, the last on the stack), connection_table_lookup,
// get_packet_dst (7 arguments, two on the stack) and
// update_vip_lru_miss_stats are .text subprograms next to process_packet,
// everything else (the jhash helpers too, this time) is inlined.
//
// The volatile globals (`flow_mask`, `cold_lru`, `batch_iters`,
// `timing_enabled`) are read through read_volatile at every C read site.
// Every fixed-size copy (MAC addresses, in6_addr words, the saved ethhdr)
// is a volatile element loop and every zero-init an explicit store: an
// aggregate copy or memset becomes a `bpf_arena_memcpy`/`memset` kfunc
// call, which a plain XDP program cannot use.

// The .bss order is the C object's.
// C_LAYOUT: .bss

use core::ptr::{addr_of, addr_of_mut, null_mut, read_volatile, write_volatile};

use bpf_rs_core::helpers::{
    bpf_get_prandom_u32, bpf_get_smp_processor_id, bpf_ktime_get_ns, bpf_map_lookup_elem,
    bpf_map_update_elem, bpf_xdp_adjust_head,
};
use bpf_rs_core::vload;

const XDP_DROP: i32 = 1;
const XDP_PASS: i32 = 2;
const XDP_TX: i32 = 3;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;

const IPPROTO_IPIP: u8 = 4;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_IPV6: u8 = 41;
const IPPROTO_FRAGMENT: u8 = 44;

// xdp_lb_bench_common.h
const F_IPV6: u8 = 1 << 0;
const F_LRU_BYPASS: u32 = 1 << 1;

const CH_RING_SIZE: u32 = 65537;
const MAX_VIPS: u32 = 16;
const ONE_SEC: u64 = 1000000000;
const MAX_CONN_RATE: u64 = 100000000;
const LRU_UDP_TIMEOUT: u64 = 30000000000;
const PCKT_FRAGMENTED: u16 = 0x3FFF;
const KNUTH_HASH_MULT: u32 = 2654435761;
const IPIP_V4_PREFIX: u32 = 4268;
const IPIP_V6_PREFIX1: u32 = 1;
const IPIP_V6_PREFIX2: u32 = 0;
const IPIP_V6_PREFIX3: u32 = 0;

const STATS_LRU: u32 = MAX_VIPS + 0;
const STATS_XDP_TX: u32 = MAX_VIPS + 1;
const STATS_XDP_PASS: u32 = MAX_VIPS + 2;
const STATS_XDP_DROP: u32 = MAX_VIPS + 3;
const STATS_NEW_CONN: u32 = MAX_VIPS + 4;
const STATS_LRU_MISS: u32 = MAX_VIPS + 5;

// #define BENCH_NR_SAMPLES 4096, BENCH_NR_CPUS 256, BENCH_CPU_MASK
const BENCH_NR_SAMPLES: usize = 4096;
const BENCH_NR_CPUS: usize = 256;
const BENCH_CPU_MASK: u32 = (BENCH_NR_CPUS - 1) as u32;

const JHASH_INITVAL: u32 = 0xdeadbeef;

// ---- UAPI header views ------------------------------------------------

// struct ethhdr (linux/if_ether.h).
#[allow(non_camel_case_types)]
#[repr(C)]
struct ethhdr {
    h_dest: [u8; 6],
    h_source: [u8; 6],
    h_proto: u16,
}

// struct iphdr (linux/ip.h); ihl low nibble, version high nibble.
#[allow(non_camel_case_types)]
#[repr(C)]
struct iphdr {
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

// struct ipv6hdr (linux/ipv6.h); priority low nibble, version high nibble.
#[allow(non_camel_case_types)]
#[repr(C)]
struct ipv6hdr {
    priority_version: u8,
    flow_lbl: [u8; 3],
    payload_len: u16,
    nexthdr: u8,
    hop_limit: u8,
    saddr: [u32; 4],
    daddr: [u32; 4],
}

// struct udphdr (linux/udp.h).
#[allow(non_camel_case_types)]
#[repr(C)]
struct udphdr {
    source: u16,
    dest: u16,
    len: u16,
    check: u16,
}

// struct tcphdr (linux/tcp.h); byte 13 is cwr,ece,urg,ack,psh,rst,syn,fin
// from MSB to LSB.
#[allow(non_camel_case_types)]
#[repr(C)]
struct tcphdr {
    source: u16,
    dest: u16,
    seq: u32,
    ack_seq: u32,
    doff_res1: u8,
    flags: u8,
    window: u16,
    check: u16,
    urg_ptr: u16,
}

const TCPF_SYN: u8 = 1 << 1;
const TCPF_RST: u8 = 1 << 2;

// ---- the inlined bench_bpf_timing.bpf.h -----------------------------------

// static void bench_record_sample(__u64 elapsed_ns)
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
        *addr_of_mut!(timing_samples)
            .cast::<u64>()
            .add(cpu as usize * BENCH_NR_SAMPLES + idx as usize) = elapsed_ns;
        *addr_of_mut!(timing_idx).cast::<u32>().add(cpu as usize) = idx + 1;
    }
}

// ---- byte helpers --------------------------------------------------------

#[inline(always)]
fn byte_add(p: *mut u8, n: usize) -> *mut u8 {
    unsafe { p.add(n) }
}

#[inline(always)]
unsafe fn vcopy8(dst: *mut u8, src: *const u8, len: usize) {
    let mut i = 0usize;
    while i < len {
        write_volatile(dst.add(i), read_volatile(src.add(i)));
        i += 1;
    }
}

#[inline(always)]
unsafe fn vcopy32(dst: *mut u32, src: *const u32, words: usize) {
    let mut i = 0usize;
    while i < words {
        write_volatile(dst.add(i), read_volatile(src.add(i)));
        i += 1;
    }
}

// 4-byte stores: the key structs are 4-aligned on the stack, and the
// verifier rejects a misaligned 8-byte stack store.
#[inline(always)]
unsafe fn vzero32(dst: *mut u32, words: usize) {
    let mut i = 0usize;
    while i < words {
        write_volatile(dst.add(i), 0);
        i += 1;
    }
}

// ---- jhash ---------------------------------------------------------------

// static inline __u32 rol32(__u32 word, unsigned int shift)
#[inline(always)]
fn rol32(word: u32, shift: u32) -> u32 {
    word.rotate_left(shift)
}

// #define __jhash_mix(a, b, c)
#[inline(always)]
fn jhash_mix(a: &mut u32, b: &mut u32, c: &mut u32) {
    *a = a.wrapping_sub(*c);
    *a ^= rol32(*c, 4);
    *c = c.wrapping_add(*b);
    *b = b.wrapping_sub(*a);
    *b ^= rol32(*a, 6);
    *a = a.wrapping_add(*c);
    *c = c.wrapping_sub(*b);
    *c ^= rol32(*b, 8);
    *b = b.wrapping_add(*a);
    *a = a.wrapping_sub(*c);
    *a ^= rol32(*c, 16);
    *c = c.wrapping_add(*b);
    *b = b.wrapping_sub(*a);
    *b ^= rol32(*a, 19);
    *a = a.wrapping_add(*c);
    *c = c.wrapping_sub(*b);
    *c ^= rol32(*b, 4);
    *b = b.wrapping_add(*a);
}

// #define __jhash_final(a, b, c)
#[inline(always)]
fn jhash_final(a: &mut u32, b: &mut u32, c: &mut u32) {
    *c ^= *b;
    *c = c.wrapping_sub(rol32(*b, 14));
    *a ^= *c;
    *a = a.wrapping_sub(rol32(*c, 11));
    *b ^= *a;
    *b = b.wrapping_sub(rol32(*a, 25));
    *c ^= *b;
    *c = c.wrapping_sub(rol32(*b, 16));
    *a ^= *c;
    *a = a.wrapping_sub(rol32(*c, 4));
    *b ^= *a;
    *b = b.wrapping_sub(rol32(*a, 14));
    *c ^= *b;
    *c = c.wrapping_sub(rol32(*b, 24));
}

// static inline __u32 __jhash_nwords(__u32 a, __u32 b, __u32 c, __u32 initval)
#[inline(always)]
fn __jhash_nwords(a: u32, b: u32, c: u32, initval: u32) -> u32 {
    let mut a = a.wrapping_add(initval);
    let mut b = b.wrapping_add(initval);
    let mut c = c.wrapping_add(initval);
    jhash_final(&mut a, &mut b, &mut c);
    c
}

// static inline __u32 jhash_2words(__u32 a, __u32 b, __u32 initval)
#[inline(always)]
fn jhash_2words(a: u32, b: u32, initval: u32) -> u32 {
    __jhash_nwords(a, b, 0, initval.wrapping_add(JHASH_INITVAL).wrapping_add(2 << 2))
}

// static inline __u32 jhash2_4words(const __u32 *k, __u32 initval)
#[inline(always)]
fn jhash2_4words(k: *const u32, initval: u32) -> u32 {
    let mut a = JHASH_INITVAL.wrapping_add(4 << 2).wrapping_add(initval);
    let mut b = a;
    let mut c = a;

    unsafe {
        a = a.wrapping_add(*k);
        b = b.wrapping_add(*k.add(1));
        c = c.wrapping_add(*k.add(2));
    }
    jhash_mix(&mut a, &mut b, &mut c);

    a = a.wrapping_add(unsafe { *k.add(3) });
    jhash_final(&mut a, &mut b, &mut c);

    c
}

// ---- the helpers clang inlined ---------------------------------------------

// static void ipv4_csum(struct iphdr *iph), its loop __pragma_loop_unroll_full
#[inline(always)]
fn ipv4_csum(iph: *mut iphdr) {
    let next_iph = iph as *const u16;
    let mut csum: u32 = 0;

    let mut i = 0usize;
    while i < core::mem::size_of::<iphdr>() >> 1 {
        csum = csum.wrapping_add(unsafe { *next_iph.add(i) } as u32);
        i += 1;
    }

    csum = (csum & 0xffff) + (csum >> 16);
    csum = (csum & 0xffff) + (csum >> 16);
    unsafe { (*iph).check = !csum as u16 };
}

// xdp_lb_bench_common.h: static __always_inline __be32 create_encap_ipv4_src(__u16 port, __be32 src)
#[inline(always)]
fn create_encap_ipv4_src(port: u16, src: u32) -> u32 {
    let mut ip_suffix: u32 = port.to_be() as u32;

    ip_suffix <<= 16;
    ip_suffix ^= src;
    (0xFFFF0000 & ip_suffix) | IPIP_V4_PREFIX
}

// xdp_lb_bench_common.h: static __always_inline void create_encap_ipv6_src(__u16 port, __be32 src, __be32 *saddr)
#[inline(always)]
fn create_encap_ipv6_src(port: u16, src: u32, saddr: &mut [u32; 4]) {
    saddr[0] = IPIP_V6_PREFIX1;
    saddr[1] = IPIP_V6_PREFIX2;
    saddr[2] = IPIP_V6_PREFIX3;
    saddr[3] = src ^ port as u32;
}

// static void update_stats(void *map, __u32 key, __u16 bytes)
#[inline(always)]
fn update_stats<M>(map: *const M, key: u32, bytes: u16) {
    let st = bpf_map_lookup_elem(map, &key) as *mut lb_stats;

    if !st.is_null() {
        unsafe {
            (*st).v1 = (*st).v1.wrapping_add(1);
            (*st).v2 = (*st).v2.wrapping_add(bytes as u64);
        }
    }
}

// static void count_action(int action)
#[inline(always)]
fn count_action(action: i32) {
    let key: u32 = if action == XDP_TX {
        STATS_XDP_TX
    } else if action == XDP_PASS {
        STATS_XDP_PASS
    } else {
        STATS_XDP_DROP
    };

    let st = bpf_map_lookup_elem(&stats, &key) as *mut lb_stats;
    if !st.is_null() {
        unsafe { (*st).v1 = (*st).v1.wrapping_add(1) };
    }
}

// static bool is_under_flood(void)
#[inline(always)]
fn is_under_flood() -> bool {
    let key: u32 = STATS_NEW_CONN;
    let conn_st = bpf_map_lookup_elem(&stats, &key) as *mut lb_stats;

    if conn_st.is_null() {
        return true;
    }

    let cur_time = bpf_ktime_get_ns();
    unsafe {
        if cur_time.wrapping_sub((*conn_st).v2) > ONE_SEC {
            (*conn_st).v1 = 1;
            (*conn_st).v2 = cur_time;
        } else {
            (*conn_st).v1 = (*conn_st).v1.wrapping_add(1);
            if (*conn_st).v1 > MAX_CONN_RATE {
                return true;
            }
        }
    }
    false
}

// static int strip_encap(struct xdp_md *xdp, const struct ethhdr *saved_eth)
#[inline(always)]
fn strip_encap(xdp: *mut xdp_md, saved_eth: *const u8) -> i32 {
    let data = vload!((*xdp).data) as usize as *mut u8;
    let data_end = vload!((*xdp).data_end) as usize as *mut u8;
    let eth = data as *mut ethhdr;

    if byte_add(eth as *mut u8, core::mem::size_of::<ethhdr>()) > data_end {
        return -1;
    }

    let hdr_sz: i32 = if unsafe { (*eth).h_proto } == ETH_P_IPV6.to_be() {
        core::mem::size_of::<ipv6hdr>() as i32
    } else {
        core::mem::size_of::<iphdr>() as i32
    };

    if bpf_xdp_adjust_head(xdp, hdr_sz) != 0 {
        return -1;
    }

    let data = vload!((*xdp).data) as usize as *mut u8;
    let data_end = vload!((*xdp).data_end) as usize as *mut u8;
    let eth = data as *mut ethhdr;

    if byte_add(eth as *mut u8, core::mem::size_of::<ethhdr>()) > data_end {
        return -1;
    }

    unsafe { vcopy8(eth as *mut u8, saved_eth, core::mem::size_of::<ethhdr>()) };
    0
}

// static void randomize_src(struct xdp_md *xdp, int saddr_off, __u32 *rand_state)
#[inline(always)]
fn randomize_src(xdp: *mut xdp_md, saddr_off: i32, rand_state: &mut u32) {
    let data = vload!((*xdp).data) as usize as *mut u8;
    let data_end = vload!((*xdp).data_end) as usize as *mut u8;
    let saddr = byte_add(data, saddr_off as usize) as *mut u32;

    *rand_state ^= *rand_state << 13;
    *rand_state ^= *rand_state >> 17;
    *rand_state ^= *rand_state << 5;

    if byte_add(saddr as *mut u8, 4) <= data_end {
        unsafe { *saddr = *rand_state & read_volatile(addr_of!(flow_mask)) };
    }
}

// HAND: encap_v4 -- translate the C below (see the file comment)
//   /*
//    * old_eth MUST be read BEFORE writing the outer header because
//    * bpf_xdp_adjust_head makes them overlap.
//    */
//   static int encap_v4(struct xdp_md *xdp, __be32 saddr, __be32 daddr,
//               __u16 payload_len, const __u8 *dst_mac)
//   {
//       struct ethhdr *new_eth, *old_eth;
//       void *data, *data_end;
//       struct iphdr *iph;
//
//       if (bpf_xdp_adjust_head(xdp, -(int)sizeof(struct iphdr)))
//           return -1;
//
//       data     = (void *)(long)xdp->data;
//       data_end = (void *)(long)xdp->data_end;
//
//       new_eth = data;
//       iph     = data + sizeof(struct ethhdr);
//       old_eth = data + sizeof(struct iphdr);
//
//       if (new_eth + 1 > data_end || old_eth + 1 > data_end || iph + 1 > data_end)
//           return -1;
//
//       __builtin_memcpy(new_eth->h_source, old_eth->h_dest, sizeof(new_eth->h_source));
//       __builtin_memcpy(new_eth->h_dest, dst_mac, sizeof(new_eth->h_dest));
//       new_eth->h_proto = bpf_htons(ETH_P_IP);
//
//       __builtin_memset(iph, 0, sizeof(*iph));
//       iph->version  = 4;
//       iph->ihl      = sizeof(*iph) >> 2;
//       iph->protocol = IPPROTO_IPIP;
//       iph->tot_len  = bpf_htons(payload_len + sizeof(*iph));
//       iph->ttl      = 64;
//       iph->saddr    = saddr;
//       iph->daddr    = daddr;
//       ipv4_csum(iph);
//
//       return 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn encap_v4(xdp: *mut xdp_md, saddr: u32, daddr: u32, payload_len: u16, dst_mac: *mut u8) -> i32 {
    if bpf_xdp_adjust_head(xdp, -(core::mem::size_of::<iphdr>() as i32)) != 0 {
        return -1;
    }

    let data = vload!((*xdp).data) as usize as *mut u8;
    let data_end = vload!((*xdp).data_end) as usize as *mut u8;

    let new_eth = data as *mut ethhdr;
    let iph = byte_add(data, core::mem::size_of::<ethhdr>()) as *mut iphdr;
    let old_eth = byte_add(data, core::mem::size_of::<iphdr>()) as *mut ethhdr;

    if byte_add(new_eth as *mut u8, core::mem::size_of::<ethhdr>()) > data_end
        || byte_add(old_eth as *mut u8, core::mem::size_of::<ethhdr>()) > data_end
        || byte_add(iph as *mut u8, core::mem::size_of::<iphdr>()) > data_end
    {
        return -1;
    }

    unsafe {
        vcopy8((*new_eth).h_source.as_mut_ptr(), (*old_eth).h_dest.as_ptr(), 6);
        vcopy8((*new_eth).h_dest.as_mut_ptr(), dst_mac, 6);
        (*new_eth).h_proto = ETH_P_IP.to_be();

        // __builtin_memset(iph, 0, sizeof(*iph)) followed by the field
        // stores: every byte of the header is written below.
        (*iph).ihl_version = (4 << 4) | (core::mem::size_of::<iphdr>() >> 2) as u8;
        (*iph).tos = 0;
        (*iph).tot_len = (payload_len.wrapping_add(core::mem::size_of::<iphdr>() as u16)).to_be();
        (*iph).id = 0;
        (*iph).frag_off = 0;
        (*iph).ttl = 64;
        (*iph).protocol = IPPROTO_IPIP;
        (*iph).check = 0;
        (*iph).saddr = saddr;
        (*iph).daddr = daddr;
    }
    ipv4_csum(iph);

    0
}

// HAND: encap_v6 -- translate the C below (see the file comment)
//   static int encap_v6(struct xdp_md *xdp, const __be32 saddr[4],
//               const __be32 daddr[4], __u8 nexthdr, __u16 payload_len,
//               const __u8 *dst_mac)
//   {
//       struct ethhdr *new_eth, *old_eth;
//       void *data, *data_end;
//       struct ipv6hdr *ip6h;
//
//       if (bpf_xdp_adjust_head(xdp, -(int)sizeof(struct ipv6hdr)))
//           return -1;
//
//       data     = (void *)(long)xdp->data;
//       data_end = (void *)(long)xdp->data_end;
//
//       new_eth = data;
//       ip6h    = data + sizeof(struct ethhdr);
//       old_eth = data + sizeof(struct ipv6hdr);
//
//       if (new_eth + 1 > data_end || old_eth + 1 > data_end || ip6h + 1 > data_end)
//           return -1;
//
//       __builtin_memcpy(new_eth->h_source, old_eth->h_dest, sizeof(new_eth->h_source));
//       __builtin_memcpy(new_eth->h_dest, dst_mac, sizeof(new_eth->h_dest));
//       new_eth->h_proto = bpf_htons(ETH_P_IPV6);
//
//       __builtin_memset(ip6h, 0, sizeof(*ip6h));
//       ip6h->version     = 6;
//       ip6h->nexthdr     = nexthdr;
//       ip6h->payload_len = bpf_htons(payload_len);
//       ip6h->hop_limit   = 64;
//       __builtin_memcpy(&ip6h->saddr, saddr, sizeof(ip6h->saddr));
//       __builtin_memcpy(&ip6h->daddr, daddr, sizeof(ip6h->daddr));
//
//       return 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn encap_v6(xdp: *mut xdp_md, saddr: *mut u32, daddr: *mut u32, nexthdr: u8, payload_len: u16, dst_mac: *mut u8) -> i32 {
    if bpf_xdp_adjust_head(xdp, -(core::mem::size_of::<ipv6hdr>() as i32)) != 0 {
        return -1;
    }

    let data = vload!((*xdp).data) as usize as *mut u8;
    let data_end = vload!((*xdp).data_end) as usize as *mut u8;

    let new_eth = data as *mut ethhdr;
    let ip6h = byte_add(data, core::mem::size_of::<ethhdr>()) as *mut ipv6hdr;
    let old_eth = byte_add(data, core::mem::size_of::<ipv6hdr>()) as *mut ethhdr;

    if byte_add(new_eth as *mut u8, core::mem::size_of::<ethhdr>()) > data_end
        || byte_add(old_eth as *mut u8, core::mem::size_of::<ethhdr>()) > data_end
        || byte_add(ip6h as *mut u8, core::mem::size_of::<ipv6hdr>()) > data_end
    {
        return -1;
    }

    unsafe {
        vcopy8((*new_eth).h_source.as_mut_ptr(), (*old_eth).h_dest.as_ptr(), 6);
        vcopy8((*new_eth).h_dest.as_mut_ptr(), dst_mac, 6);
        (*new_eth).h_proto = ETH_P_IPV6.to_be();

        // __builtin_memset(ip6h, 0, sizeof(*ip6h)) followed by the field
        // stores: every byte of the header is written below.
        (*ip6h).priority_version = 6 << 4;
        (*ip6h).flow_lbl = [0; 3];
        (*ip6h).nexthdr = nexthdr;
        (*ip6h).payload_len = payload_len.to_be();
        (*ip6h).hop_limit = 64;
        vcopy32((*ip6h).saddr.as_mut_ptr(), saddr, 4);
        vcopy32((*ip6h).daddr.as_mut_ptr(), daddr, 4);
    }

    0
}

// HAND: connection_table_lookup -- translate the C below (see the file comment)
//   static struct real_definition *connection_table_lookup(void *lru_map,
//                                  struct flow_key *flow,
//                                  __u32 *out_pos)
//   {
//       struct real_pos_lru *dst_lru;
//       struct real_definition *real;
//       __u32 key;
//
//       dst_lru = bpf_map_lookup_elem(lru_map, flow);
//       if (!dst_lru)
//           return NULL;
//
//       /* UDP connections use atime-based timeout instead of FIN/RST */
//       if (flow->proto == IPPROTO_UDP) {
//           __u64 cur_time = bpf_ktime_get_ns();
//
//           if (cur_time - dst_lru->atime > LRU_UDP_TIMEOUT)
//               return NULL;
//           dst_lru->atime = cur_time;
//       }
//
//       key = dst_lru->pos;
//       *out_pos = key;
//       real = bpf_map_lookup_elem(&reals, &key);
//       return real;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn connection_table_lookup(lru_map: *mut c_void, flow: *mut flow_key, out_pos: *mut u32) -> *mut real_definition {
    let dst_lru = bpf_map_lookup_elem(lru_map as *const c_void, unsafe { &*flow }) as *mut real_pos_lru;
    if dst_lru.is_null() {
        return null_mut();
    }

    /* UDP connections use atime-based timeout instead of FIN/RST */
    if unsafe { (*flow).proto } == IPPROTO_UDP {
        let cur_time = bpf_ktime_get_ns();

        if cur_time.wrapping_sub(unsafe { (*dst_lru).atime }) > LRU_UDP_TIMEOUT {
            return null_mut();
        }
        unsafe { (*dst_lru).atime = cur_time };
    }

    let key: u32 = unsafe { (*dst_lru).pos };
    unsafe { *out_pos = key };
    bpf_map_lookup_elem(&reals, &key) as *mut real_definition
}

// HAND: get_packet_dst -- translate the C below (see the file comment)
//   static bool get_packet_dst(struct real_definition **real, struct flow_key *flow,
//                  struct vip_meta *vip_info, bool is_v6, void *lru_map,
//                  bool is_rst, __u32 *out_pos)
//   {
//       bool under_flood;
//       __u32 hash, ch_key;
//       __u32 *ch_val;
//       __u32 real_pos;
//
//       under_flood = is_under_flood();
//
//       if (is_v6) {
//           __u32 src_hash = jhash2_4words((__u32 *)flow->srcv6, MAX_VIPS);
//
//           hash = jhash_2words(src_hash, flow->ports, CH_RING_SIZE);
//       } else {
//           hash = jhash_2words(flow->src, flow->ports, CH_RING_SIZE);
//       }
//
//       ch_key = CH_RING_SIZE * vip_info->vip_num + hash % CH_RING_SIZE;
//       ch_val = bpf_map_lookup_elem(&ch_rings, &ch_key);
//       if (!ch_val)
//           return false;
//       real_pos = *ch_val;
//
//       *real = bpf_map_lookup_elem(&reals, &real_pos);
//       if (!(*real))
//           return false;
//
//       if (!(vip_info->flags & F_LRU_BYPASS) && !under_flood && !is_rst) {
//           struct real_pos_lru new_lru = { .pos = real_pos };
//
//           if (flow->proto == IPPROTO_UDP)
//               new_lru.atime = bpf_ktime_get_ns();
//           bpf_map_update_elem(lru_map, flow, &new_lru, BPF_ANY);
//       }
//
//       *out_pos = real_pos;
//       return true;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn get_packet_dst(real: *mut *mut real_definition, flow: *mut flow_key, vip_info: *mut vip_meta, is_v6: bool, lru_map: *mut c_void, is_rst: bool, out_pos: *mut u32) -> bool {
    let under_flood = is_under_flood();

    let hash: u32 = if is_v6 {
        let src_hash = jhash2_4words(unsafe { (*flow).__anon0.srcv6.as_ptr() }, MAX_VIPS);

        jhash_2words(src_hash, unsafe { (*flow).__anon2.ports }, CH_RING_SIZE)
    } else {
        jhash_2words(unsafe { (*flow).__anon0.src }, unsafe { (*flow).__anon2.ports }, CH_RING_SIZE)
    };

    let ch_key: u32 = CH_RING_SIZE
        .wrapping_mul(unsafe { (*vip_info).vip_num })
        .wrapping_add(hash % CH_RING_SIZE);
    let ch_val = bpf_map_lookup_elem(&ch_rings, &ch_key) as *mut u32;
    if ch_val.is_null() {
        return false;
    }
    let real_pos: u32 = unsafe { *ch_val };

    unsafe {
        *real = bpf_map_lookup_elem(&reals, &real_pos) as *mut real_definition;
        if (*real).is_null() {
            return false;
        }
    }

    if unsafe { (*vip_info).flags } & F_LRU_BYPASS == 0 && !under_flood && !is_rst {
        // struct real_pos_lru new_lru = { .pos = real_pos }; clang zeroes
        // the 4-byte hole after `pos` with the rest, so it is stored here.
        let mut new_lru = real_pos_lru { pos: real_pos, atime: 0 };
        unsafe { write_volatile((addr_of_mut!(new_lru) as *mut u32).add(1), 0) };

        if unsafe { (*flow).proto } == IPPROTO_UDP {
            new_lru.atime = bpf_ktime_get_ns();
        }
        bpf_map_update_elem(lru_map as *const c_void, unsafe { &*flow }, &new_lru, 0);
    }

    unsafe { *out_pos = real_pos };
    true
}

// HAND: update_vip_lru_miss_stats -- translate the C below (see the file comment)
//   static void update_vip_lru_miss_stats(struct vip_definition *vip, bool is_v6,
//                         __u32 real_idx)
//   {
//       struct vip_definition *miss_vip;
//       __u32 key = 0;
//       __u32 *cnt;
//
//       miss_vip = bpf_map_lookup_elem(&vip_miss_stats, &key);
//       if (!miss_vip)
//           return;
//
//       if (is_v6) {
//           if (miss_vip->vipv6[0] != vip->vipv6[0] || miss_vip->vipv6[1] != vip->vipv6[1] ||
//               miss_vip->vipv6[2] != vip->vipv6[2] || miss_vip->vipv6[3] != vip->vipv6[3])
//               return;
//       } else {
//           if (miss_vip->vip != vip->vip)
//               return;
//       }
//
//       if (miss_vip->port != vip->port || miss_vip->proto != vip->proto)
//           return;
//
//       cnt = bpf_map_lookup_elem(&lru_miss_stats, &real_idx);
//       if (cnt)
//           *cnt += 1;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn update_vip_lru_miss_stats(vip: *mut vip_definition, is_v6: bool, real_idx: u32) {
    let key: u32 = 0;

    let miss_vip = bpf_map_lookup_elem(&vip_miss_stats, &key) as *mut vip_definition;
    if miss_vip.is_null() {
        return;
    }

    unsafe {
        if is_v6 {
            if (*miss_vip).__anon0.vipv6[0] != (*vip).__anon0.vipv6[0]
                || (*miss_vip).__anon0.vipv6[1] != (*vip).__anon0.vipv6[1]
                || (*miss_vip).__anon0.vipv6[2] != (*vip).__anon0.vipv6[2]
                || (*miss_vip).__anon0.vipv6[3] != (*vip).__anon0.vipv6[3]
            {
                return;
            }
        } else {
            if (*miss_vip).__anon0.vip != (*vip).__anon0.vip {
                return;
            }
        }

        if (*miss_vip).port != (*vip).port || (*miss_vip).proto != (*vip).proto {
            return;
        }
    }

    let cnt = bpf_map_lookup_elem(&lru_miss_stats, &real_idx) as *mut u32;
    if !cnt.is_null() {
        unsafe { *cnt = (*cnt).wrapping_add(1) };
    }
}

// HAND: process_packet -- translate the C below (see the file comment)
//   static __noinline int process_packet(struct xdp_md *xdp)
//   {
//       void *data     = (void *)(long)xdp->data;
//       void *data_end = (void *)(long)xdp->data_end;
//       struct ethhdr *eth = data;
//       struct real_definition *dst = NULL;
//       struct vip_definition vip_def = {};
//       struct ctl_value *cval;
//       struct flow_key flow = {};
//       struct vip_meta *vip_info;
//       struct lb_stats *data_stats;
//       struct udphdr *uh;
//       __be32 tnl_src[4];
//       void *lru_map;
//       void *l4;
//       __u16 payload_len;
//       __u32 real_pos = 0, cpu_num, key;
//       __u8 proto;
//       int action = XDP_DROP;
//       bool is_v6, is_syn = false, is_rst = false;
//
//       if (eth + 1 > data_end)
//           goto out;
//
//       if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
//           is_v6 = true;
//       } else if (eth->h_proto == bpf_htons(ETH_P_IP)) {
//           is_v6 = false;
//       } else {
//           action = XDP_PASS;
//           goto out;
//       }
//
//       if (is_v6) {
//           struct ipv6hdr *ip6h = (void *)(eth + 1);
//
//           if (ip6h + 1 > data_end)
//               goto out;
//           if (ip6h->nexthdr == IPPROTO_FRAGMENT)
//               goto out;
//
//           payload_len = sizeof(struct ipv6hdr) + bpf_ntohs(ip6h->payload_len);
//           proto = ip6h->nexthdr;
//
//           __builtin_memcpy(flow.srcv6, &ip6h->saddr, sizeof(flow.srcv6));
//           __builtin_memcpy(flow.dstv6, &ip6h->daddr, sizeof(flow.dstv6));
//           __builtin_memcpy(vip_def.vipv6, &ip6h->daddr, sizeof(vip_def.vipv6));
//           l4 = (void *)(ip6h + 1);
//       } else {
//           struct iphdr *iph = (void *)(eth + 1);
//
//           if (iph + 1 > data_end)
//               goto out;
//           if (iph->ihl != 5)
//               goto out;
//           if (iph->frag_off & bpf_htons(PCKT_FRAGMENTED))
//               goto out;
//
//           payload_len = bpf_ntohs(iph->tot_len);
//           proto = iph->protocol;
//
//           flow.src    = iph->saddr;
//           flow.dst    = iph->daddr;
//           vip_def.vip = iph->daddr;
//           l4 = (void *)(iph + 1);
//       }
//
//       /* TCP and UDP share the same port layout at offset 0 */
//       if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) {
//           action = XDP_PASS;
//           goto out;
//       }
//
//       uh = l4;
//       if ((void *)(uh + 1) > data_end)
//           goto out;
//       flow.port16[0] = uh->source;
//       flow.port16[1] = uh->dest;
//
//       if (proto == IPPROTO_TCP) {
//           struct tcphdr *th = l4;
//
//           if ((void *)(th + 1) > data_end)
//               goto out;
//           is_syn = th->syn;
//           is_rst = th->rst;
//       }
//
//       flow.proto    = proto;
//       vip_def.port  = flow.port16[1];
//       vip_def.proto = proto;
//
//       vip_info = bpf_map_lookup_elem(&vip_map, &vip_def);
//       if (!vip_info) {
//           action = XDP_PASS;
//           goto out;
//       }
//
//       key = STATS_LRU;
//       data_stats = bpf_map_lookup_elem(&stats, &key);
//       if (!data_stats)
//           goto out;
//       data_stats->v1 += 1;
//
//       cpu_num = bpf_get_smp_processor_id();
//       lru_map = bpf_map_lookup_elem(&lru_mapping, &cpu_num);
//       if (!lru_map)
//           goto out;
//
//       if (!(vip_info->flags & F_LRU_BYPASS) && !is_syn)
//           dst = connection_table_lookup(lru_map, &flow, &real_pos);
//
//       if (!dst) {
//           if (flow.proto == IPPROTO_TCP) {
//               struct lb_stats *miss_st;
//
//               key = STATS_LRU_MISS;
//               miss_st = bpf_map_lookup_elem(&stats, &key);
//               if (miss_st)
//                   miss_st->v1 += 1;
//           }
//
//           if (!get_packet_dst(&dst, &flow, vip_info, is_v6, lru_map, is_rst, &real_pos))
//               goto out;
//
//           update_vip_lru_miss_stats(&vip_def, is_v6, real_pos);
//           data_stats->v2 += 1;
//       }
//
//       key = 0;
//       cval = bpf_map_lookup_elem(&ctl_array, &key);
//       if (!cval)
//           goto out;
//
//       update_stats(&stats, vip_info->vip_num, payload_len);
//       update_stats(&reals_stats, real_pos, payload_len);
//
//       if (is_v6) {
//           create_encap_ipv6_src(flow.port16[0], flow.srcv6[0], tnl_src);
//           if (encap_v6(xdp, tnl_src, dst->dstv6, IPPROTO_IPV6, payload_len, cval->mac))
//               goto out;
//       } else if (dst->flags & F_IPV6) {
//           create_encap_ipv6_src(flow.port16[0], flow.src, tnl_src);
//           if (encap_v6(xdp, tnl_src, dst->dstv6, IPPROTO_IPIP, payload_len, cval->mac))
//               goto out;
//       } else {
//           if (encap_v4(xdp, create_encap_ipv4_src(flow.port16[0], flow.src), dst->dst,
//                    payload_len, cval->mac))
//               goto out;
//       }
//
//       action = XDP_TX;
//
//   out:
//       count_action(action);
//       return action;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn process_packet(xdp: *mut xdp_md) -> i32 {
    let data = vload!((*xdp).data) as usize as *mut u8;
    let data_end = vload!((*xdp).data_end) as usize as *mut u8;
    let eth = data as *mut ethhdr;
    let mut dst: *mut real_definition = null_mut();
    // struct vip_definition vip_def = {}; struct flow_key flow = {};
    let mut vip_def: vip_definition = unsafe { core::mem::zeroed() };
    let mut flow: flow_key = unsafe { core::mem::zeroed() };
    unsafe {
        vzero32(&mut flow as *mut flow_key as *mut u32, 10);
        vzero32(&mut vip_def as *mut vip_definition as *mut u32, 5);
    }
    let mut tnl_src: [u32; 4] = [0; 4];
    let l4: *mut u8;
    let payload_len: u16;
    let mut real_pos: u32 = 0;
    let proto: u8;
    let mut action: i32 = XDP_DROP;
    let is_v6: bool;
    let mut is_syn = false;
    let mut is_rst = false;

    'out: {
        if byte_add(eth as *mut u8, core::mem::size_of::<ethhdr>()) > data_end {
            break 'out;
        }

        let h_proto = unsafe { (*eth).h_proto };
        if h_proto == ETH_P_IPV6.to_be() {
            is_v6 = true;
        } else if h_proto == ETH_P_IP.to_be() {
            is_v6 = false;
        } else {
            action = XDP_PASS;
            break 'out;
        }

        if is_v6 {
            let ip6h = byte_add(eth as *mut u8, core::mem::size_of::<ethhdr>()) as *mut ipv6hdr;

            if byte_add(ip6h as *mut u8, core::mem::size_of::<ipv6hdr>()) > data_end {
                break 'out;
            }
            if unsafe { (*ip6h).nexthdr } == IPPROTO_FRAGMENT {
                break 'out;
            }

            payload_len = (core::mem::size_of::<ipv6hdr>() as u16)
                .wrapping_add(u16::from_be(unsafe { (*ip6h).payload_len }));
            proto = unsafe { (*ip6h).nexthdr };

            unsafe {
                vcopy32(flow.__anon0.srcv6.as_mut_ptr(), (*ip6h).saddr.as_ptr(), 4);
                vcopy32(flow.__anon1.dstv6.as_mut_ptr(), (*ip6h).daddr.as_ptr(), 4);
                vcopy32(vip_def.__anon0.vipv6.as_mut_ptr(), (*ip6h).daddr.as_ptr(), 4);
            }
            l4 = byte_add(ip6h as *mut u8, core::mem::size_of::<ipv6hdr>());
        } else {
            let iph = byte_add(eth as *mut u8, core::mem::size_of::<ethhdr>()) as *mut iphdr;

            if byte_add(iph as *mut u8, core::mem::size_of::<iphdr>()) > data_end {
                break 'out;
            }
            if unsafe { (*iph).ihl_version } & 0x0f != 5 {
                break 'out;
            }
            if unsafe { (*iph).frag_off } & PCKT_FRAGMENTED.to_be() != 0 {
                break 'out;
            }

            payload_len = u16::from_be(unsafe { (*iph).tot_len });
            proto = unsafe { (*iph).protocol };

            unsafe {
                flow.__anon0.src = (*iph).saddr;
                flow.__anon1.dst = (*iph).daddr;
                vip_def.__anon0.vip = (*iph).daddr;
            }
            l4 = byte_add(iph as *mut u8, core::mem::size_of::<iphdr>());
        }

        /* TCP and UDP share the same port layout at offset 0 */
        if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
            action = XDP_PASS;
            break 'out;
        }

        let uh = l4 as *mut udphdr;
        if byte_add(uh as *mut u8, core::mem::size_of::<udphdr>()) > data_end {
            break 'out;
        }
        unsafe {
            flow.__anon2.port16[0] = (*uh).source;
            flow.__anon2.port16[1] = (*uh).dest;
        }

        if proto == IPPROTO_TCP {
            let th = l4 as *mut tcphdr;

            if byte_add(th as *mut u8, core::mem::size_of::<tcphdr>()) > data_end {
                break 'out;
            }
            let flags = unsafe { (*th).flags };
            is_syn = flags & TCPF_SYN != 0;
            is_rst = flags & TCPF_RST != 0;
        }

        flow.proto = proto;
        vip_def.port = unsafe { flow.__anon2.port16[1] };
        vip_def.proto = proto;

        let vip_info = bpf_map_lookup_elem(&vip_map, &vip_def) as *mut vip_meta;
        if vip_info.is_null() {
            action = XDP_PASS;
            break 'out;
        }

        let key: u32 = STATS_LRU;
        let data_stats = bpf_map_lookup_elem(&stats, &key) as *mut lb_stats;
        if data_stats.is_null() {
            break 'out;
        }
        unsafe { (*data_stats).v1 = (*data_stats).v1.wrapping_add(1) };

        let cpu_num: u32 = bpf_get_smp_processor_id();
        let lru_map = bpf_map_lookup_elem(&lru_mapping, &cpu_num);
        if lru_map.is_null() {
            break 'out;
        }

        if unsafe { (*vip_info).flags } & F_LRU_BYPASS == 0 && !is_syn {
            dst = connection_table_lookup(lru_map, &mut flow, &mut real_pos);
        }

        if dst.is_null() {
            if flow.proto == IPPROTO_TCP {
                let key: u32 = STATS_LRU_MISS;
                let miss_st = bpf_map_lookup_elem(&stats, &key) as *mut lb_stats;
                if !miss_st.is_null() {
                    unsafe { (*miss_st).v1 = (*miss_st).v1.wrapping_add(1) };
                }
            }

            if !get_packet_dst(&mut dst, &mut flow, vip_info, is_v6, lru_map, is_rst, &mut real_pos) {
                break 'out;
            }

            update_vip_lru_miss_stats(&mut vip_def, is_v6, real_pos);
            unsafe { (*data_stats).v2 = (*data_stats).v2.wrapping_add(1) };
        }

        let key: u32 = 0;
        let cval = bpf_map_lookup_elem(&ctl_array, &key) as *mut ctl_value;
        if cval.is_null() {
            break 'out;
        }

        update_stats(&stats, unsafe { (*vip_info).vip_num }, payload_len);
        update_stats(&reals_stats, real_pos, payload_len);

        let mac = unsafe { (*cval).mac.as_mut_ptr() };
        if is_v6 {
            create_encap_ipv6_src(unsafe { flow.__anon2.port16[0] }, unsafe { flow.__anon0.srcv6[0] }, &mut tnl_src);
            if encap_v6(
                xdp,
                tnl_src.as_mut_ptr(),
                unsafe { (*dst).dstv6.as_mut_ptr() },
                IPPROTO_IPV6,
                payload_len,
                mac,
            ) != 0
            {
                break 'out;
            }
        } else if unsafe { (*dst).flags } & F_IPV6 != 0 {
            create_encap_ipv6_src(unsafe { flow.__anon2.port16[0] }, unsafe { flow.__anon0.src }, &mut tnl_src);
            if encap_v6(
                xdp,
                tnl_src.as_mut_ptr(),
                unsafe { (*dst).dstv6.as_mut_ptr() },
                IPPROTO_IPIP,
                payload_len,
                mac,
            ) != 0
            {
                break 'out;
            }
        } else {
            if encap_v4(
                xdp,
                create_encap_ipv4_src(unsafe { flow.__anon2.port16[0] }, unsafe { flow.__anon0.src }),
                unsafe { (*dst).dst },
                payload_len,
                mac,
            ) != 0
            {
                break 'out;
            }
        }

        action = XDP_TX;
    }

    count_action(action);
    action
}

// HAND: xdp_lb_bench -- translate the C below (see the file comment)
//   SEC("xdp")
//   __success
//   int xdp_lb_bench(struct xdp_md *xdp)
//   {
//       void *data     = (void *)(long)xdp->data;
//       void *data_end = (void *)(long)xdp->data_end;
//       struct ethhdr *eth = data;
//       struct ethhdr saved_eth;
//       __u32 rand_state = 0;
//       __u32 batch_hash = 0;
//       int saddr_off = 0;
//       bool is_v6;
//
//       if (eth + 1 > data_end)
//           return XDP_DROP;
//
//       __builtin_memcpy(&saved_eth, eth, sizeof(saved_eth));
//
//       is_v6 = (saved_eth.h_proto == bpf_htons(ETH_P_IPV6));
//
//       saddr_off = sizeof(struct ethhdr) + (is_v6 ? offsetof(struct ipv6hdr, saddr) :
//                            offsetof(struct iphdr, saddr));
//
//       if (flow_mask)
//           rand_state = bpf_get_prandom_u32() | 1;
//
//       if (cold_lru) {
//           __u32 *saddr = data + saddr_off;
//
//           batch_gen++;
//           batch_hash = (batch_gen + bpf_get_smp_processor_id()) * KNUTH_HASH_MULT;
//           if ((void *)(saddr + 1) <= data_end)
//               *saddr ^= batch_hash;
//       }
//
//       return BENCH_BPF_LOOP(
//           process_packet(xdp),
//           ({
//               if (__bench_result == XDP_TX) {
//                   if (strip_encap(xdp, &saved_eth))
//                       return XDP_DROP;
//                   if (rand_state)
//                       randomize_src(xdp, saddr_off, &rand_state);
//               }
//               if (cold_lru) {
//                   void *d = (void *)(long)xdp->data;
//                   void *de = (void *)(long)xdp->data_end;
//                   __u32 *__sa = d + saddr_off;
//
//                   if ((void *)(__sa + 1) <= de)
//                       *__sa ^= batch_hash;
//               }
//           })
//       );
//   }
#[link_section = "xdp"]
#[no_mangle]
extern "C" fn xdp_lb_bench(xdp: *mut xdp_md) -> i32 {
    let data = vload!((*xdp).data) as usize as *mut u8;
    let data_end = vload!((*xdp).data_end) as usize as *mut u8;
    let eth = data as *mut ethhdr;
    let mut saved_eth: [u8; 14] = [0; 14];
    let mut rand_state: u32 = 0;
    let mut batch_hash: u32 = 0;
    let saddr_off: i32;
    let is_v6: bool;

    if byte_add(eth as *mut u8, core::mem::size_of::<ethhdr>()) > data_end {
        return XDP_DROP;
    }

    unsafe { vcopy8(saved_eth.as_mut_ptr(), eth as *const u8, core::mem::size_of::<ethhdr>()) };

    is_v6 = unsafe { (*eth).h_proto } == ETH_P_IPV6.to_be();

    saddr_off = (core::mem::size_of::<ethhdr>()
        + if is_v6 { core::mem::offset_of!(ipv6hdr, saddr) } else { core::mem::offset_of!(iphdr, saddr) })
        as i32;

    if unsafe { read_volatile(addr_of!(flow_mask)) } != 0 {
        rand_state = bpf_get_prandom_u32() | 1;
    }

    if unsafe { read_volatile(addr_of!(cold_lru)) } != 0 {
        let saddr = byte_add(data, saddr_off as usize) as *mut u32;

        unsafe {
            batch_gen = batch_gen.wrapping_add(1);
            batch_hash = batch_gen.wrapping_add(bpf_get_smp_processor_id()).wrapping_mul(KNUTH_HASH_MULT);
        }
        if byte_add(saddr as *mut u8, 4) <= data_end {
            unsafe { *saddr ^= batch_hash };
        }
    }

    /*
     * BENCH_BPF_LOOP(process_packet(xdp), ({ ... })): the plain file's
     * `for (__bench_i = 0; __bench_i < batch_iters; __bench_i++)`, a __u32
     * counter against the volatile global, read at every iteration.
     */
    let bench_start = bpf_ktime_get_ns();
    let mut bench_i: u32 = 0;

    while bench_i < unsafe { read_volatile(addr_of!(batch_iters)) } {
        let bench_result = process_packet(xdp);

        if bench_result == XDP_TX {
            if strip_encap(xdp, saved_eth.as_ptr()) != 0 {
                return XDP_DROP;
            }
            if rand_state != 0 {
                randomize_src(xdp, saddr_off, &mut rand_state);
            }
        }
        if unsafe { read_volatile(addr_of!(cold_lru)) } != 0 {
            let d = vload!((*xdp).data) as usize as *mut u8;
            let de = vload!((*xdp).data_end) as usize as *mut u8;
            let sa = byte_add(d, saddr_off as usize) as *mut u32;

            if byte_add(sa as *mut u8, 4) <= de {
                unsafe { *sa ^= batch_hash };
            }
        }
        bench_i = bench_i.wrapping_add(1);
    }

    bench_record_sample(bpf_ktime_get_ns().wrapping_sub(bench_start));

    process_packet(xdp)
}
