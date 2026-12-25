// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Idiomatic variant of progs/bind4_prog.rs (TRANSLATING.md "Idiomatic
// variants"), same C program:
// tools/testing/selftests/bpf/progs/bind4_prog.c.
//
// What replaced what:
// - The raw `bpf_setsockopt`/`bpf_getsockopt` calls with their
//   `addr_of_mut!(x) as *mut c_void, size_of::<i32>() as i32` arguments are
//   methods on a `SockOpts` handle (a copyable wrapper around the ctx
//   pointer): `set(opt, &value)` for any buffer, `set_int(opt, v)`, and
//   `get_int(opt) -> Result<i32, _>`, which returns the value read instead
//   of writing an out-parameter.
// - Every `if (helper(...) [|| check]) return 1;` step of bind_to_device,
//   bind_reuseport and misc_opts is one `?` line: the helpers' nonzero
//   return becomes `Err(Failure::Helper(ret))`, a value check after a get
//   becomes `ensure(cond)?` (`Err(Failure::Unexpected)`), and the three
//   functions return `Result<(), Failure>` instead of 0/1.
// - The `!= -ENODEV` step (a set that must fail, and with ENODEV) is a
//   `match` on the returned `Result`.
// - The entry program's three `if (f(ctx)) return 0;` checks are one
//   `sockopt_checks(...)` chain whose `Result` the program maps to the C's
//   0 (any failure) or falls through to the rewrite and 1 (success).
// - The interface names are built by `ifname()`, which returns the array,
//   with a zip over the source bytes instead of an index loop.
//
// What stayed C-shaped, and why:
// - `ifname()` still writes each byte with `write_volatile`: a plain copy
//   of a byte-string constant lets LLVM pass a pointer into a constant
//   global instead of a stack buffer, adding a `.rodata` section the Rust
//   objects do not have (the C object's `.rodata.str1.1` holds the
//   initializers it memcpy's from; the setsockopt buffer is on the stack in
//   all three objects). Lowering note: because `ifname()` returns the
//   array, the volatile byte stores land in a temporary that is then
//   copied out, and LLVM folds that copy to plain u64 immediate stores
//   into the real buffers; the 45 volatile byte stores remain, into dead
//   stack slots (the first version stores the bytes into the buffers).
// - The guard checks at the top of bind_v4_prog (sk, family, type, address,
//   the u8/u16 narrow ctx loads) are early `return 0`s as in the C and the
//   first version: they are not fallible calls but ctx-access checks, and
//   the narrow loads must stay separate volatile loads of the right width
//   (the verifier rewrites each narrow ctx load individually).
// - `bpf_sock_addr`/`bpf_sock` and the ctx access through a raw pointer
//   (`unsafe`) are the first version's.
//
// What the original tests that this variant no longer does: no helper call
// and no check, as far as can be told from the source. The same helper
// calls are made in the same order with the same arguments (level, optname,
// buffer contents and size) and every failing step still makes bind_v4_prog
// return 0. Two details differ without being observable to the consumer:
// bind_reuseport passes a fresh stack slot to each call instead of reusing
// one `val`, and the getsockopt out-buffers start at 0 (the C's
// `old`/`tmp`/`*_idx` are uninitialized; the first version also zeroes
// them).
//
// What the object no longer has: the subprogram split. The C object (and
// the first version) keeps bind_to_device, misc_opts and bind_reuseport as
// three static subprograms in .text, each called from bind_v4_prog. Here
// LLVM inlines all three into sockopt_checks, so this object has a single
// static subprogram (285 instructions, misc_opts' body emitted twice, once
// per call) and bind_v4_prog makes one bpf-to-bpf call instead of four.
// The verifier therefore no longer sees three separate subprogram frames.
// No test depends on the split: sock_addr loads only bind_v4_prog and
// bind_v4_deny_prog, and fexit_bpf2bpf (fentry_to_cgroup_bpf) attaches to
// bind_v4_prog by name.

use bpf_rs_core::bpf_object;
use bpf_rs_core::helpers::{bpf_getsockopt, bpf_setsockopt};
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::addr_of;

const AF_INET: u32 = 2;
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;

const SOL_SOCKET: i32 = 1;
const SO_PRIORITY: i32 = 12;
const SO_REUSEPORT: i32 = 15;
const SO_BINDTODEVICE: i32 = 25;
const SO_MARK: i32 = 36;
const SO_BINDTOIFINDEX: i32 = 62;

const ENODEV: i64 = 19;

const SERV4_IP: u32 = 0xc0a801fe; /* 192.168.1.254 */
const SERV4_PORT: u16 = 4040;
const SERV4_REWRITE_IP: u32 = 0x7f000001; /* 127.0.0.1 */
const SERV4_REWRITE_PORT: u16 = 4444;

const IFNAMSIZ: usize = 16;

/// UAPI struct bpf_sock_addr (linux/bpf.h). sk is a __bpf_md_ptr union,
/// represented as u64 (this TU doesn't define __KERNEL__/__VMLINUX_H__, so
/// the real C object's field is also a plain __u64).
#[allow(non_camel_case_types)]
#[repr(C)]
pub struct bpf_sock_addr {
    pub user_family: u32,
    pub user_ip4: u32,
    pub user_ip6: [u32; 4],
    pub user_port: u32,
    pub family: u32,
    pub r#type: u32,
    pub protocol: u32,
    pub msg_src_ip4: u32,
    pub msg_src_ip6: [u32; 4],
    pub sk: u64,
}

/// UAPI struct bpf_sock (linux/bpf.h), truncated to the fields this
/// translation reads (`family` at its real byte offset).
#[allow(non_camel_case_types)]
#[repr(C)]
struct bpf_sock {
    bound_dev_if: u32,
    family: u32,
}

/// Why a step of the socket-option checks failed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The helper returned this nonzero value (a negative errno).
    Helper(i64),
    /// A value read back was not the one expected.
    Unexpected,
}

/// A helper's 0-or-negative-errno return as a `Result`.
#[inline(always)]
fn check(ret: i64) -> Result<(), Failure> {
    if ret == 0 {
        Ok(())
    } else {
        Err(Failure::Helper(ret))
    }
}

/// `Err(Failure::Unexpected)` unless `cond` holds.
#[inline(always)]
fn ensure(cond: bool) -> Result<(), Failure> {
    if cond {
        Ok(())
    } else {
        Err(Failure::Unexpected)
    }
}

/// SOL_SOCKET options of the socket behind a cgroup/bind4 context.
#[derive(Clone, Copy)]
struct SockOpts(*mut bpf_sock_addr);

impl SockOpts {
    #[inline(always)]
    fn set<T>(self, opt: i32, val: &T) -> Result<(), Failure> {
        check(bpf_setsockopt(
            self.0,
            SOL_SOCKET,
            opt,
            val as *const T as *const c_void,
            size_of::<T>() as i32,
        ))
    }

    #[inline(always)]
    fn set_int(self, opt: i32, val: i32) -> Result<(), Failure> {
        self.set(opt, &val)
    }

    #[inline(always)]
    fn get_int(self, opt: i32) -> Result<i32, Failure> {
        let mut val: i32 = 0;
        check(bpf_getsockopt(
            self.0,
            SOL_SOCKET,
            opt,
            &mut val as *mut i32 as *mut c_void,
            size_of::<i32>() as i32,
        ))?;
        Ok(val)
    }
}

/// A NUL-padded interface name in a stack buffer.
fn ifname(name: &[u8]) -> [u8; IFNAMSIZ] {
    let mut buf = [0u8; IFNAMSIZ];
    for (dst, &src) in buf.iter_mut().zip(name) {
        // SAFETY: `dst` is a valid `&mut u8` into `buf`.
        unsafe { core::ptr::write_volatile(dst, src) };
    }
    buf
}

fn bind_to_device(s: SockOpts) -> Result<(), Failure> {
    let veth1 = ifname(b"test_sock_addr1");
    let veth2 = ifname(b"test_sock_addr2");
    let missing = ifname(b"nonexistent_dev");
    let del_bind = [0u8; IFNAMSIZ];

    s.set(SO_BINDTODEVICE, &veth1)?;
    let veth1_idx = s.get_int(SO_BINDTOIFINDEX)?;
    ensure(veth1_idx != 0)?;
    s.set(SO_BINDTODEVICE, &veth2)?;
    let veth2_idx = s.get_int(SO_BINDTOIFINDEX)?;
    ensure(veth2_idx != 0 && veth1_idx != veth2_idx)?;
    match s.set(SO_BINDTODEVICE, &missing) {
        Err(Failure::Helper(ret)) if ret == -ENODEV => {}
        _ => return Err(Failure::Unexpected),
    }
    s.set_int(SO_BINDTOIFINDEX, veth1_idx)?;
    s.set(SO_BINDTODEVICE, &del_bind)
}

fn bind_reuseport(s: SockOpts) -> Result<(), Failure> {
    s.set_int(SO_REUSEPORT, 1)?;
    ensure(s.get_int(SO_REUSEPORT)? != 0)?;
    s.set_int(SO_REUSEPORT, 0)?;
    ensure(s.get_int(SO_REUSEPORT)? == 0)
}

fn misc_opts(s: SockOpts, opt: i32) -> Result<(), Failure> {
    const NEW: i32 = 0xeb9f;

    /* Socket in test case has guarantee that old never equals to new. */
    let old = s.get_int(opt)?;
    ensure(old != NEW)?;
    s.set_int(opt, NEW)?;
    ensure(s.get_int(opt)? == NEW)?;
    s.set_int(opt, old)
}

fn sockopt_checks(s: SockOpts) -> Result<(), Failure> {
    /* Bind to device and unbind it. */
    bind_to_device(s)?;

    /* Test for misc socket options. */
    misc_opts(s, SO_MARK)?;
    misc_opts(s, SO_PRIORITY)?;

    /* Set reuseport and unset */
    bind_reuseport(s)
}

#[link_section = "cgroup/bind4"]
#[no_mangle]
extern "C" fn bind_v4_prog(ctx: *mut bpf_sock_addr) -> i32 {
    // SAFETY: the kernel passes a valid cgroup/bind4 context.
    let c = unsafe { &mut *ctx };

    let sk = c.sk as *const bpf_sock;
    if sk.is_null() {
        return 0;
    }

    // SAFETY: `sk` is the context's non-null socket pointer.
    if unsafe { (*sk).family } != AF_INET {
        return 0;
    }

    if c.r#type != SOCK_STREAM && c.r#type != SOCK_DGRAM {
        return 0;
    }

    if c.user_ip4 != SERV4_IP.to_be() || c.user_port != SERV4_PORT.to_be() as u32 {
        return 0;
    }

    // u8 narrow loads:
    let ip4_bytes = addr_of!(c.user_ip4) as *const u8;
    let mut user_ip4: u32 = 0;
    user_ip4 |= (unsafe { core::ptr::read_volatile(ip4_bytes) } as u32) << 0;
    user_ip4 |= (unsafe { core::ptr::read_volatile(ip4_bytes.add(1)) } as u32) << 8;
    user_ip4 |= (unsafe { core::ptr::read_volatile(ip4_bytes.add(2)) } as u32) << 16;
    user_ip4 |= (unsafe { core::ptr::read_volatile(ip4_bytes.add(3)) } as u32) << 24;
    if c.user_ip4 != user_ip4 {
        return 0;
    }

    let port_bytes = addr_of!(c.user_port) as *const u8;
    let mut user_port: u32 = 0;
    user_port |= (unsafe { core::ptr::read_volatile(port_bytes) } as u32) << 0;
    user_port |= (unsafe { core::ptr::read_volatile(port_bytes.add(1)) } as u32) << 8;
    if c.user_port != user_port {
        return 0;
    }

    // u16 narrow loads:
    let ip4_words = addr_of!(c.user_ip4) as *const u16;
    let mut user_ip4_w: u32 = 0;
    user_ip4_w |= (unsafe { core::ptr::read_volatile(ip4_words) } as u32) << 0;
    user_ip4_w |= (unsafe { core::ptr::read_volatile(ip4_words.add(1)) } as u32) << 16;
    if c.user_ip4 != user_ip4_w {
        return 0;
    }

    if sockopt_checks(SockOpts(ctx)).is_err() {
        return 0;
    }

    c.user_ip4 = SERV4_REWRITE_IP.to_be();
    c.user_port = SERV4_REWRITE_PORT.to_be() as u32;

    1
}

#[link_section = "cgroup/bind4"]
#[no_mangle]
extern "C" fn bind_v4_deny_prog(_ctx: *mut bpf_sock_addr) -> i32 {
    0
}

bpf_object!("GPL");
