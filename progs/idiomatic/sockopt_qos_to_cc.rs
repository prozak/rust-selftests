// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Idiomatic variant of progs/sockopt_qos_to_cc.rs (TRANSLATING.md
// "Idiomatic variants"), same C program:
// tools/testing/selftests/bpf/progs/sockopt_qos_to_cc.c.
//
// What replaced what:
// - The C's uninitialised `char buf[TCP_CA_NAME_MAX]` (the first version's
//   zero-filled `[0u8; TCP_CA_NAME_MAX]`) is a `HelperBuf<16>`, a
//   `MaybeUninit<[u8; 16]>` that is never written by the program. The only
//   way to its bytes is `HelperBuf::getsockopt()`, which runs
//   bpf_getsockopt() on the buffer and hands out `Option<&[u8; 16]>`: `Some`
//   only when the helper returned 0. The `unsafe` that turns the buffer into
//   initialised bytes (`assume_init_ref`) lives in that one method.
// - Exits: getsockopt failure is `let ... else { return 0 }` on the `Option`;
//   strncmp is a plain `if` on its result, reading the borrowed `&[u8; 16]`.
// - `cc_cubic` / `cc_reno` are passed by `.as_ptr()` on the immutable
//   statics instead of `addr_of!`.
//
// What stayed C-shaped, and why:
// - The ctx is the UAPI `struct bpf_sockopt` behind a raw pointer, the
//   optval bounds check is pointer arithmetic against optval_end, and the
//   `*optval` load is a raw deref after it: the verifier's packet-style
//   range check on the sockopt buffer is what the C tests, and a slice over
//   [optval, optval_end) would hide that comparison behind a length.
// - `page_size` is a `static mut` because the consumer writes it through the
//   skeleton's .bss before attaching.
// - `HelperBuf::getsockopt` takes the socket, level and option name rather
//   than an arbitrary "fill" closure: a safe method that accepted any
//   closure returning 0 would let a closure that writes nothing reach
//   `assume_init_ref`, so the method names the one helper whose contract
//   the SAFETY comment relies on.
//
// What the original tested that the variant does differently:
// - The first version zeroes the 16 stack bytes (two 8-byte stores) before
//   bpf_getsockopt; the variant, like the C, has no stores to the buffer,
//   so the verifier again sees an uninitialised stack region handed to the
//   helper's ARG_PTR_TO_UNINIT_MEM argument (bpf_sk_getsockopt_proto,
//   net/core/filter.c:5973) and must mark it initialised itself before the
//   strncmp reads it.
// - None otherwise: same program, section, globals and control flow.

use bpf_rs_core::bpf_object;
use bpf_rs_core::helpers::{bpf_getsockopt, bpf_setsockopt, bpf_strncmp};
use core::ffi::c_void;
use core::mem::MaybeUninit;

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

const SOL_IPV6: i32 = 41;
const IPV6_TCLASS: i32 = 67;
const SOL_TCP: i32 = 6;
const TCP_CONGESTION: i32 = 13;
const TCP_CA_NAME_MAX: usize = 16;

#[no_mangle]
static mut page_size: i32 = 0;

const fn cc_name(s: &[u8]) -> [u8; TCP_CA_NAME_MAX] {
    let mut out = [0u8; TCP_CA_NAME_MAX];
    let mut i = 0;
    while i < s.len() {
        out[i] = s[i];
        i += 1;
    }
    out
}

#[no_mangle]
static cc_reno: [u8; TCP_CA_NAME_MAX] = cc_name(b"reno");
#[no_mangle]
static cc_cubic: [u8; TCP_CA_NAME_MAX] = cc_name(b"cubic");

/// A stack buffer a helper fills; its bytes are reachable only through a
/// successful fill.
struct HelperBuf<const N: usize>(MaybeUninit<[u8; N]>);

impl<const N: usize> HelperBuf<N> {
    /// Reserve the bytes without writing them (the C's `char buf[N];`).
    #[inline(always)]
    const fn uninit() -> Self {
        Self(MaybeUninit::uninit())
    }

    /// `bpf_getsockopt(sk, level, optname, buf, N)`; the bytes if it
    /// returned 0.
    #[inline(always)]
    fn getsockopt(&mut self, sk: *mut c_void, level: i32, optname: i32) -> Option<&[u8; N]> {
        let optval = self.0.as_mut_ptr() as *mut c_void;
        if bpf_getsockopt(sk, level, optname, optval, N as i32) != 0 {
            return None;
        }
        // SAFETY: bpf_getsockopt's optval is ARG_PTR_TO_UNINIT_MEM of size
        // N (net/core/filter.c:5973), and the kernel writes all N bytes on
        // every path: __bpf_getsockopt() zeroes [optlen, N) after the option
        // handler, and the whole buffer when it fails
        // (net/core/filter.c:5927-5931). For TCP_CONGESTION on success,
        // sol_tcp_sockopt_congestion() stores the NUL at optval[N-1]
        // (net/core/filter.c:5705) and do_tcp_getsockopt() copies N-1 bytes
        // of the zero-padded ca_name (net/ipv4/tcp.c:4594-4608).
        Some(unsafe { self.0.assume_init_ref() })
    }
}

#[link_section = "cgroup/setsockopt"]
#[no_mangle]
extern "C" fn sockopt_qos_to_cc(ctx: *mut bpf_sockopt) -> i32 {
    // SAFETY: the kernel passes a valid bpf_sockopt ctx.
    let ctx_ref = unsafe { &mut *ctx };

    let optval_end = ctx_ref.optval_end as usize;
    let optval = ctx_ref.optval as *mut i32;

    if ctx_ref.level != SOL_IPV6 || ctx_ref.optname != IPV6_TCLASS {
        /* optval larger than PAGE_SIZE use kernel's buffer. */
        // SAFETY: single-threaded read of a .bss global the consumer sets.
        if ctx_ref.optlen > unsafe { page_size } {
            ctx_ref.optlen = 0;
        }
        return 1;
    }

    if (optval as usize).wrapping_add(4) > optval_end {
        return 0; /* EPERM, bounds check */
    }

    let mut buf = HelperBuf::<TCP_CA_NAME_MAX>::uninit();
    let Some(cc) = buf.getsockopt(ctx_ref.sk as *mut c_void, SOL_TCP, TCP_CONGESTION) else {
        return 0;
    };

    if bpf_strncmp(
        cc.as_ptr() as *const c_void,
        TCP_CA_NAME_MAX as u32,
        cc_cubic.as_ptr() as *const c_void,
    ) != 0
    {
        return 0;
    }

    // SAFETY: optval + 4 <= optval_end was checked above.
    if unsafe { *optval } == 0x2d
        && bpf_setsockopt(
            ctx_ref.sk as *mut c_void,
            SOL_TCP,
            TCP_CONGESTION,
            cc_reno.as_ptr() as *mut c_void,
            TCP_CA_NAME_MAX as i32,
        ) != 0
    {
        return 0;
    }

    1
}

bpf_object!("GPL");
