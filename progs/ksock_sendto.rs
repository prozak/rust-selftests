// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/ksock_sendto.c: a UDP
// kernel socket sends one datagram with bpf_ksock_sendto(), with and without
// a destination address, on a socket that is connected or not, and then one
// with bpf_ksock_send(). The kfuncs, the opaque bpf_ksock and the kptr map of
// ksock_common.h are in common/ksock.rs, as for the other ksock_* objects.

#[path = "common/ksock.rs"]
mod ksock;
use bpf_rs_core::btf_type_tags;
use core::{ffi::c_void, ptr::addr_of};
use ksock::*;

const AF_INET: u16 = 2;
const SOCK_DGRAM: u8 = 2;
const IPPROTO_UDP: u8 = 17;

// A C string literal as the C's char array.
const fn chars<const N: usize>(s: &[u8; N]) -> [i8; N] {
    let mut out = [0i8; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i] as i8;
        i += 1;
    }
    out
}

#[no_mangle]
static mut sendto_data: [i8; 22] = chars(b"hello from bpf sendto\0");
#[no_mangle]
static mut send_data: [i8; 20] = chars(b"hello from bpf send\0");

// __be16
#[no_mangle]
static mut connected_port: u16 = 0;
#[no_mangle]
static mut sendto_port: u16 = 0;
// The C's two `bool` globals, declared u8 (translint bool-global): the C
// object tests each of them against 1, and so do the two sites below.
#[no_mangle]
static mut connected: u8 = 0;
#[no_mangle]
static mut use_sendto_addr: u8 = 0;
#[no_mangle]
static mut sendto_ret: i32 = -1;
#[no_mangle]
static mut send_ret: i32 = -1;

// union bpf_ksock_addr: sockaddr_in6 determines its size (28 bytes), the
// program fills the sockaddr_in members and the rest stays zero.
#[repr(C)]
struct SockAddr {
    family: u16,
    port: u16,
    addr: u32,
    rest: [u32; 5],
}

#[no_mangle]
#[link_section = "syscall"]
extern "C" fn test_sendto(_ctx: *const c_void) -> i32 {
    let opts = bpf_ksock_create_opts { family: AF_INET as u8, r#type: SOCK_DGRAM, protocol: IPPROTO_UDP, reserved: 0 };
    let mut addr = SockAddr { family: 0, port: 0, addr: 0, rest: [0; 5] };
    let mut err: i32 = 0;

    unsafe {
        let ks = bpf_ksock_create(&opts, 4, &mut err);
        if ks.is_null() {
            return err;
        }

        addr.family = AF_INET;
        // bpf_htonl(0x7f000001)
        addr.addr = 0x7f000001u32.to_be();
        if connected == 1 {
            addr.port = connected_port;
            err = bpf_ksock_connect(ks, (&addr as *const SockAddr).cast(), 28);
            if err != 0 {
                bpf_ksock_release(ks);
                return err;
            }
        }

        addr.port = sendto_port;
        if use_sendto_addr == 1 {
            sendto_ret = bpf_ksock_sendto(ks, addr_of!(sendto_data).cast(), 22, (&addr as *const SockAddr).cast(), 28);
        } else {
            sendto_ret = bpf_ksock_sendto(ks, addr_of!(sendto_data).cast(), 22, core::ptr::null(), 0);
        }

        // sendto() must neither connect the socket nor change its default peer.
        send_ret = bpf_ksock_send(ks, addr_of!(send_data).cast(), 20);
        bpf_ksock_release(ks);
    }
    err
}

btf_type_tags! { __ksock_ctx_value.ctx: kptr; }
#[no_mangle]
#[link_section = "license"]
static __license: [u8; 4] = *b"GPL\0";
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
