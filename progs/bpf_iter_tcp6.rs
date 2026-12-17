// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Direct translation of tools/testing/selftests/bpf/progs/bpf_iter_tcp6.c
// (bpf-rs-core idiom), reusing every technique verified for
// progs/bpf_iter_tcp4.rs (see that file's header + memory note
// [[bpf_iter_tcp4]] for the full rationale). Highlights specific to the v6
// variant:
//
// `struct tcp6_sock { struct tcp_sock tcp; struct ipv6_pinfo inet6; };` --
// `tcp` is the first member, so a `*mut tcp_sock` obtained by reinterpreting
// `bpf_skc_to_tcp6_sock`'s return is byte-identical to `&tp->tcp`, and the
// whole offset-0 chain tcp4 already relies on (`tcp_sock` -> `inet_conn`
// (`inet_connection_sock`) -> `icsk_inet` (`inet_sock`) -> `sk` (`sock`) ->
// `__sk_common` (`sock_common`)) applies unchanged one level deeper. Per the
// same CO-RE reasoning tcp4 documents, `btf_struct_walk` validates purely by
// (root_type, byte_offset) against the helper's real fixed return type
// (`tcp6_sock`), independent of our local type's name -- offsets computed
// against local `tcp_sock` land on the identical bytes since the embedding
// is at offset 0.
//
// `struct sock_common` additionally carries the real (non-macro) fields
// `skc_v6_daddr`/`skc_v6_rcv_saddr` (`struct in6_addr`) used here via the
// `sk_v6_daddr`/`tw_v6_daddr`/`ir_v6_*` macros in bpf_tracing_net.h, all of
// which just spell out `__sk_common`/`__tw_common`/`__req_common` field
// access -- so `dump_tw_sock`/`dump_req_sock` reach v6 addresses the same
// way tcp4 reaches v4 ones: casting the timewait/request pointer directly to
// `*mut sock_common` (offset-0 embedding, unchanged from tcp4).
//
// `struct in6_addr { union { u8 u6_addr8[16]; ... u32 u6_addr32[4]; }
// in6_u; }`: `in6_u` is a *named* union member (must be declared and
// traversed explicitly, see [[btf-named-union-member-no-auto-flatten]],
// already used in bpf_iter_ipv6_route.rs). Declaring only the `u6_addr32`
// member (matching `s6_addr32`'s macro target) is enough -- CO-RE resolves
// a union member purely by name at the target offset (0 for every member
// here), so the other union members don't need to exist locally.
//
// All non-address logic (jiffies helpers, the `icsk_ack.ato` /
// `request_sock.num_timeout` bitfield-sibling-byte workaround, the
// branch-merge-safe `#[inline(never)]` readers, `sock_i_ino`, the
// `CONFIG_HZ` __kconfig extern) is copied verbatim from bpf_iter_tcp4.rs --
// none of it is v4-specific.

use bpf_rs_core::bpf_object;
use bpf_rs_core::helpers::{
    bpf_jiffies64, bpf_probe_read_kernel, bpf_seq_printf, bpf_skc_to_tcp6_sock,
    bpf_skc_to_tcp_request_sock, bpf_skc_to_tcp_timewait_sock,
};
use btf_macros::btf;
use core::ffi::c_void;
use core::mem::size_of_val;

const AF_INET6: u16 = 10;
const TCP_SYN_RECV: u32 = 3;
const TCP_LISTEN: u32 = 10;
const TCP_INFINITE_SSTHRESH: u32 = 0x7fffffff;
const TCP_PINGPONG_THRESH: u8 = 3;
const ICSK_TIME_RETRANS: u8 = 1;
const ICSK_TIME_PROBE0: u8 = 3;
const ICSK_TIME_LOSS_PROBE: u8 = 5;
const ICSK_TIME_REO_TIMEOUT: u8 = 6;

// BTF_KCONFIG: CONFIG_HZ
extern "C" {
    static CONFIG_HZ: u32;
}
const USER_HZ: u32 = 100;
const NSEC_PER_SEC: u64 = 1_000_000_000;

// ------------------------------------------------------------------ ctx --

#[repr(C)]
struct bpf_iter_meta {
    seq: *mut c_void,
    session_id: u64,
    seq_num: u64,
}

// The context type the kernel hands in; never built from a literal here or
// in the C. The C type has the same 4 unnamed bytes after `uid`, and a
// `_pad` member would add a field the C struct's BTF does not have.
// translint: allow(padding)
#[repr(C)]
struct bpf_iter__tcp {
    meta: *mut bpf_iter_meta,
    sk_common: *mut sock_common,
    uid: u32,
}

// -------------------------------------------------------- kernel structs --

#[btf]
struct atomic_t {
    counter: i32,
}

#[btf]
struct refcount_t {
    refs: atomic_t,
}

#[btf]
struct hlist_node {
    pprev: *mut hlist_node,
}

#[btf]
struct timer_list {
    entry: hlist_node,
    expires: u64,
}

#[btf]
struct in6_u {
    u6_addr32: [u32; 4],
}

#[btf]
struct in6_addr {
    in6_u: in6_u,
}

#[btf]
struct sock_common {
    skc_dport: u16,
    skc_num: u16,
    skc_family: u16,
    skc_state: u8,
    skc_refcnt: refcount_t,
    skc_v6_daddr: in6_addr,
    skc_v6_rcv_saddr: in6_addr,
}

#[btf]
struct socket {}

#[btf]
struct inode {
    i_ino: u64,
}

#[btf]
struct socket_alloc {
    vfs_inode: inode,
}

#[btf]
struct sock {
    tcp_retransmit_timer: timer_list,
    sk_ack_backlog: u32,
    sk_socket: *mut socket,
}

#[btf]
struct inet_sock {
    inet_sport: u16,
}

#[btf]
struct fastopen_queue {
    max_qlen: i32,
}

#[btf]
struct request_sock_queue {
    fastopenq: fastopen_queue,
}

#[btf]
struct icsk_ack_t {
    quick: u8,
    pingpong: u8,
}

#[btf]
struct inet_connection_sock {
    icsk_accept_queue: request_sock_queue,
    icsk_keepalive_timer: timer_list,
    icsk_rto: u32,
    icsk_retransmits: u8,
    icsk_pending: u8,
    icsk_probes_out: u8,
    icsk_ack: icsk_ack_t,
}

#[btf]
struct tcp_sock {
    write_seq: u32,
    snd_una: u32,
    rcv_nxt: u32,
    copied_seq: u32,
    snd_cwnd: u32,
    snd_ssthresh: u32,
}

#[btf]
struct inet_timewait_sock {
    tw_substate: u8,
    tw_sport: u16,
    tw_timer: timer_list,
}

#[btf]
struct request_sock {
    num_retrans: u8,
    rsk_timer: timer_list,
}

// -------------------------------------------------------------- jiffies --

fn jiffies_to_clock_t(x: u64) -> u64 {
    // C: `extern unsigned CONFIG_HZ __kconfig;` read once per use site
    // like the C's (clang reloads the .kconfig value each time).
    let tick_nsec = (NSEC_PER_SEC + (unsafe { CONFIG_HZ } / 2) as u64) / unsafe { CONFIG_HZ } as u64;
    let user_hz_nsec = NSEC_PER_SEC / USER_HZ as u64;
    if tick_nsec % user_hz_nsec == 0 {
        if unsafe { CONFIG_HZ } < USER_HZ {
            x * (USER_HZ / unsafe { CONFIG_HZ }) as u64
        } else {
            x / (unsafe { CONFIG_HZ } / USER_HZ) as u64
        }
    } else {
        x * tick_nsec / user_hz_nsec
    }
}

fn jiffies_delta_to_clock_t(delta: i64) -> u64 {
    if delta <= 0 {
        0
    } else {
        jiffies_to_clock_t(delta as u64)
    }
}

// ---------------------------------------------- branch-merge-safe readers --

#[inline(never)]
fn read_retransmit_expires(sp: *mut sock) -> u64 {
    let r = unsafe { &*sp };
    unsafe { *r.tcp_retransmit_timer().expires().as_ptr() }
}

#[inline(never)]
fn read_keepalive_expires(icsk: *mut inet_connection_sock) -> u64 {
    let r = unsafe { &*icsk };
    unsafe { *r.icsk_keepalive_timer().expires().as_ptr() }
}

#[inline(never)]
fn keepalive_timer_pending(icsk: *mut inet_connection_sock) -> bool {
    let r = unsafe { &*icsk };
    let pprev = unsafe { *r.icsk_keepalive_timer().entry().pprev().as_ptr() };
    !pprev.is_null()
}

#[inline(never)]
fn read_sk_ack_backlog(sp: *mut sock) -> i32 {
    let r = unsafe { &*sp };
    unsafe { *r.sk_ack_backlog().as_ptr() as i32 }
}

#[inline(never)]
fn read_rcv_copied_diff(tp: *mut tcp_sock) -> i32 {
    let r = unsafe { &*tp };
    let rcv_nxt = unsafe { *r.rcv_nxt().as_ptr() };
    let copied_seq = unsafe { *r.copied_seq().as_ptr() };
    rcv_nxt.wrapping_sub(copied_seq) as i32
}

#[inline(never)]
fn read_fastopen_max_qlen(icsk: *mut inet_connection_sock) -> i32 {
    let r = unsafe { &*icsk };
    unsafe { *r.icsk_accept_queue().fastopenq().max_qlen().as_ptr() }
}

#[inline(never)]
fn read_snd_ssthresh(tp: *mut tcp_sock) -> u32 {
    let r = unsafe { &*tp };
    unsafe { *r.snd_ssthresh().as_ptr() }
}

#[inline(never)]
fn is_initial_slowstart(tp: *mut tcp_sock) -> bool {
    read_snd_ssthresh(tp) >= TCP_INFINITE_SSTHRESH
}

// ------------------------------------------------------------- dumpers --

fn dump_tcp6_sock(seq: *mut c_void, tp: *mut tcp_sock, uid: u32, seq_num: u32) -> i32 {
    let icsk = tp as *mut inet_connection_sock;
    let inet = tp as *mut inet_sock;
    let sp = tp as *mut sock;
    let skc_ref = unsafe { &*(tp as *mut sock_common) };
    let icsk_ref = unsafe { &*icsk };
    let inet_ref = unsafe { &*inet };
    let tp_ref = unsafe { &*tp };

    let dest_ptr = skc_ref.skc_v6_daddr().in6_u().u6_addr32().as_ptr() as *const u32;
    let src_ptr = skc_ref.skc_v6_rcv_saddr().in6_u().u6_addr32().as_ptr() as *const u32;
    let (src0, src1, src2, src3) = unsafe {
        (
            *src_ptr,
            *src_ptr.add(1),
            *src_ptr.add(2),
            *src_ptr.add(3),
        )
    };
    let (dest0, dest1, dest2, dest3) = unsafe {
        (
            *dest_ptr,
            *dest_ptr.add(1),
            *dest_ptr.add(2),
            *dest_ptr.add(3),
        )
    };
    let destp = (unsafe { *skc_ref.skc_dport().as_ptr() }).swap_bytes();
    let srcp = (unsafe { *inet_ref.inet_sport().as_ptr() }).swap_bytes();

    let icsk_pending = unsafe { *icsk_ref.icsk_pending().as_ptr() };
    let (timer_active, timer_expires): (i32, u64) = if icsk_pending == ICSK_TIME_RETRANS
        || icsk_pending == ICSK_TIME_REO_TIMEOUT
        || icsk_pending == ICSK_TIME_LOSS_PROBE
    {
        (1, read_retransmit_expires(sp))
    } else if icsk_pending == ICSK_TIME_PROBE0 {
        (4, read_retransmit_expires(sp))
    } else if keepalive_timer_pending(icsk) {
        (2, read_keepalive_expires(icsk))
    } else {
        (0, bpf_jiffies64())
    };

    let state = unsafe { *skc_ref.skc_state().as_ptr() };
    let rx_queue: i32 = if state as u32 == TCP_LISTEN {
        read_sk_ack_backlog(sp)
    } else {
        let d = read_rcv_copied_diff(tp);
        if d < 0 { 0 } else { d }
    };

    static FMT_ADDR: [u8; 50] = *b"%4d: %08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X \0";
    let params_addr: [u64; 11] = [
        seq_num as u64,
        src0 as u64,
        src1 as u64,
        src2 as u64,
        src3 as u64,
        srcp as u64,
        dest0 as u64,
        dest1 as u64,
        dest2 as u64,
        dest3 as u64,
        destp as u64,
    ];
    bpf_seq_printf(
        seq,
        FMT_ADDR.as_ptr() as *const c_void,
        FMT_ADDR.len() as u32,
        params_addr.as_ptr() as *const c_void,
        size_of_val(&params_addr) as u32,
    );

    let write_seq = unsafe { *tp_ref.write_seq().as_ptr() };
    let snd_una = unsafe { *tp_ref.snd_una().as_ptr() };
    let icsk_retransmits = unsafe { *icsk_ref.icsk_retransmits().as_ptr() };
    let icsk_probes_out = unsafe { *icsk_ref.icsk_probes_out().as_ptr() };
    let refcnt = unsafe { *skc_ref.skc_refcnt().refs().counter().as_ptr() } as i64 as u64;

    let sp_ref = unsafe { &*sp };
    let sk_socket = unsafe { *sp_ref.sk_socket().as_ptr() };
    let mut ino: u64 = 0;
    if !sk_socket.is_null() {
        let salloc = sk_socket as *mut socket_alloc;
        let ino_addr = unsafe { &*salloc }.vfs_inode().i_ino().as_ptr();
        bpf_probe_read_kernel(&mut ino, 8, ino_addr as *const c_void);
    }

    static FMT_TCP2: [u8; 47] = *b"%02X %08X:%08X %02X:%08lX %08X %5u %8d %lu %d \0";
    let params_tcp2: [u64; 10] = [
        state as u64,
        (write_seq.wrapping_sub(snd_una)) as u64,
        (rx_queue as i64) as u64,
        (timer_active as i64) as u64,
        jiffies_delta_to_clock_t((timer_expires.wrapping_sub(bpf_jiffies64())) as i64),
        icsk_retransmits as u64,
        uid as u64,
        icsk_probes_out as u64,
        ino,
        refcnt,
    ];
    bpf_seq_printf(
        seq,
        FMT_TCP2.as_ptr() as *const c_void,
        FMT_TCP2.len() as u32,
        params_tcp2.as_ptr() as *const c_void,
        size_of_val(&params_tcp2) as u32,
    );

    let icsk_rto = unsafe { *icsk_ref.icsk_rto().as_ptr() };
    let quick = unsafe { *icsk_ref.icsk_ack().quick().as_ptr() };
    let pingpong_ptr = icsk_ref.icsk_ack().pingpong().as_ptr();
    let pingpong = unsafe { *pingpong_ptr };
    // `ato` is a bitfield two bytes after the plain `pingpong` byte (see
    // file header comment for why it isn't read as a #[btf] field directly).
    let ato = unsafe { *pingpong_ptr.add(2) };
    let pingpong_mode = (pingpong >= TCP_PINGPONG_THRESH) as u32;
    let snd_cwnd = unsafe { *tp_ref.snd_cwnd().as_ptr() };

    let last_field: i64 = if state as u32 == TCP_LISTEN {
        read_fastopen_max_qlen(icsk) as i64
    } else if is_initial_slowstart(tp) {
        -1
    } else {
        read_snd_ssthresh(tp) as i64
    };

    static FMT_TCP3: [u8; 20] = *b"0 %lu %lu %u %u %d\n\0";
    let params_tcp3: [u64; 5] = [
        jiffies_to_clock_t(icsk_rto as u64),
        jiffies_to_clock_t(ato as u64),
        (((quick as u32) << 1) | pingpong_mode) as u64,
        snd_cwnd as u64,
        last_field as u64,
    ];
    bpf_seq_printf(
        seq,
        FMT_TCP3.as_ptr() as *const c_void,
        FMT_TCP3.len() as u32,
        params_tcp3.as_ptr() as *const c_void,
        size_of_val(&params_tcp3) as u32,
    );

    0
}

fn dump_tw_sock(seq: *mut c_void, tw: *mut inet_timewait_sock, uid: u32, seq_num: u32) -> i32 {
    let _ = uid;
    let skc_ref = unsafe { &*(tw as *mut sock_common) };
    let tw_ref = unsafe { &*tw };

    let delta =
        (unsafe { *tw_ref.tw_timer().expires().as_ptr() }).wrapping_sub(bpf_jiffies64()) as i64;

    let dest_ptr = skc_ref.skc_v6_daddr().in6_u().u6_addr32().as_ptr() as *const u32;
    let src_ptr = skc_ref.skc_v6_rcv_saddr().in6_u().u6_addr32().as_ptr() as *const u32;
    let (src0, src1, src2, src3) = unsafe {
        (
            *src_ptr,
            *src_ptr.add(1),
            *src_ptr.add(2),
            *src_ptr.add(3),
        )
    };
    let (dest0, dest1, dest2, dest3) = unsafe {
        (
            *dest_ptr,
            *dest_ptr.add(1),
            *dest_ptr.add(2),
            *dest_ptr.add(3),
        )
    };
    let destp = (unsafe { *skc_ref.skc_dport().as_ptr() }).swap_bytes();
    let srcp = (unsafe { *tw_ref.tw_sport().as_ptr() }).swap_bytes();

    static FMT_ADDR: [u8; 50] = *b"%4d: %08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X \0";
    let params_addr: [u64; 11] = [
        seq_num as u64,
        src0 as u64,
        src1 as u64,
        src2 as u64,
        src3 as u64,
        srcp as u64,
        dest0 as u64,
        dest1 as u64,
        dest2 as u64,
        dest3 as u64,
        destp as u64,
    ];
    bpf_seq_printf(
        seq,
        FMT_ADDR.as_ptr() as *const c_void,
        FMT_ADDR.len() as u32,
        params_addr.as_ptr() as *const c_void,
        size_of_val(&params_addr) as u32,
    );

    let tw_substate = unsafe { *tw_ref.tw_substate().as_ptr() };
    let refcnt = unsafe { *skc_ref.skc_refcnt().refs().counter().as_ptr() } as i64 as u64;

    static FMT_TWREQ2: [u8; 48] = *b"%02X %08X:%08X %02X:%08lX %08X %5d %8d %d %d 0\n\0";
    let params_twreq2: [u64; 10] = [
        tw_substate as u64,
        0,
        0,
        3,
        jiffies_delta_to_clock_t(delta),
        0,
        0,
        0,
        0,
        refcnt,
    ];
    bpf_seq_printf(
        seq,
        FMT_TWREQ2.as_ptr() as *const c_void,
        FMT_TWREQ2.len() as u32,
        params_twreq2.as_ptr() as *const c_void,
        size_of_val(&params_twreq2) as u32,
    );

    0
}

fn dump_req_sock(seq: *mut c_void, req: *mut request_sock, uid: u32, seq_num: u32) -> i32 {
    let skc_ref = unsafe { &*(req as *mut sock_common) };
    let req_ref = unsafe { &*req };

    let mut ttd =
        (unsafe { *req_ref.rsk_timer().expires().as_ptr() }).wrapping_sub(bpf_jiffies64()) as i64;
    if ttd < 0 {
        ttd = 0;
    }

    // C names these `src`/`dest` from `ir_v6_loc_addr`/`ir_v6_rmt_addr`.
    let src_ptr = skc_ref.skc_v6_rcv_saddr().in6_u().u6_addr32().as_ptr() as *const u32;
    let dest_ptr = skc_ref.skc_v6_daddr().in6_u().u6_addr32().as_ptr() as *const u32;
    let (src0, src1, src2, src3) = unsafe {
        (
            *src_ptr,
            *src_ptr.add(1),
            *src_ptr.add(2),
            *src_ptr.add(3),
        )
    };
    let (dest0, dest1, dest2, dest3) = unsafe {
        (
            *dest_ptr,
            *dest_ptr.add(1),
            *dest_ptr.add(2),
            *dest_ptr.add(3),
        )
    };
    let ir_num = unsafe { *skc_ref.skc_num().as_ptr() };
    let ir_rmt_port = (unsafe { *skc_ref.skc_dport().as_ptr() }).swap_bytes();

    static FMT_ADDR: [u8; 50] = *b"%4d: %08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X \0";
    let params_addr: [u64; 11] = [
        seq_num as u64,
        src0 as u64,
        src1 as u64,
        src2 as u64,
        src3 as u64,
        ir_num as u64,
        dest0 as u64,
        dest1 as u64,
        dest2 as u64,
        dest3 as u64,
        ir_rmt_port as u64,
    ];
    bpf_seq_printf(
        seq,
        FMT_ADDR.as_ptr() as *const c_void,
        FMT_ADDR.len() as u32,
        params_addr.as_ptr() as *const c_void,
        size_of_val(&params_addr) as u32,
    );

    // `syncookie`/`num_timeout` share the byte immediately after the plain
    // `num_retrans` byte (see bpf_iter_tcp4.rs for why `num_timeout` isn't
    // read as a #[btf] field directly).
    let num_retrans_ptr = req_ref.num_retrans().as_ptr();
    let syncookie_timeout_byte = unsafe { *num_retrans_ptr.add(1) };
    let num_timeout = (syncookie_timeout_byte >> 1) & 0x7F;

    static FMT_TWREQ2: [u8; 48] = *b"%02X %08X:%08X %02X:%08lX %08X %5d %8d %d %d 0\n\0";
    let params_twreq2: [u64; 10] = [
        TCP_SYN_RECV as u64,
        0,
        0,
        1,
        jiffies_to_clock_t(ttd as u64),
        num_timeout as u64,
        uid as u64,
        0,
        0,
        0,
    ];
    bpf_seq_printf(
        seq,
        FMT_TWREQ2.as_ptr() as *const c_void,
        FMT_TWREQ2.len() as u32,
        params_twreq2.as_ptr() as *const c_void,
        size_of_val(&params_twreq2) as u32,
    );

    0
}

// ------------------------------------------------------------- programs --

#[link_section = "iter/tcp"]
#[no_mangle]
extern "C" fn dump_tcp6(ctx: *const bpf_iter__tcp) -> i32 {
    let ctx = unsafe { &*ctx };
    let sk_common = ctx.sk_common;
    if sk_common.is_null() {
        return 0;
    }
    let meta = unsafe { &*ctx.meta };
    let uid = ctx.uid;
    let seq_num = meta.seq_num as u32;

    if seq_num == 0 {
        static FMT0: [u8; 146] = *b"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\0";
        bpf_seq_printf(
            meta.seq,
            FMT0.as_ptr() as *const c_void,
            FMT0.len() as u32,
            core::ptr::null(),
            0,
        );
    }

    let skc_ref = unsafe { &*sk_common };
    let family = unsafe { *skc_ref.skc_family().as_ptr() };
    if family != AF_INET6 {
        return 0;
    }

    let tp = bpf_skc_to_tcp6_sock(sk_common as *mut c_void) as *mut tcp_sock;
    if !tp.is_null() {
        return dump_tcp6_sock(meta.seq, tp, uid, seq_num);
    }

    let tw = bpf_skc_to_tcp_timewait_sock(sk_common as *mut c_void) as *mut inet_timewait_sock;
    if !tw.is_null() {
        return dump_tw_sock(meta.seq, tw, uid, seq_num);
    }

    let req = bpf_skc_to_tcp_request_sock(sk_common as *mut c_void) as *mut request_sock;
    if !req.is_null() {
        return dump_req_sock(meta.seq, req, uid, seq_num);
    }

    0
}

bpf_object!("GPL");
