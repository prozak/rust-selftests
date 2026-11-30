// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Direct translation of tools/testing/selftests/bpf/progs/test_wakeup_source.c
// (bpf-rs-core idiom).
//
// As the C: the list walk reads `pos->next` with bpf_probe_read_kernel
// (bpf_core_read) at the CO-RE offset of list_head::next, and
// `ws = bpf_core_cast(pos - bpf_core_field_offset(struct wakeup_source,
// entry), struct wakeup_source)` is one bpf_rdonly_cast() with the kernel
// type id (`// BTF_TYPE_ID:` below, scripts/type_id.py) of an address
// computed from the CO-RE offset of `entry`; every `ws->field` after it is a
// direct load through the `#[btf]` view (the cast gives an untrusted BTF
// pointer, whose loads the verifier turns into probe reads).
//
// The one difference from the C is the two bitfields. `active` and
// `autosleep_enabled` are read in C with BPF_CORE_READ_BITFIELD, whose
// byte_sz/lshift_u64/rshift_u64 relocations nothing in this toolchain emits
// from Rust (#42), and a `#[btf]` member cannot name a bitfield (libbpf
// poisons the byte_off relocation of a plain local field that matches a
// target bitfield, see bpf_iter_tcp4.rs). They are the two low bits of the
// byte right after the pointer `dev` (the C object's BTF: 'dev'
// bits_offset=2176, 'active' bits_offset=2240 bitfield_size=1,
// 'autosleep_enabled' bits_offset=2241 bitfield_size=1), so that byte is
// loaded directly through the cast pointer at the CO-RE address of `dev`
// plus 8, the anchor idiom of bpf_dctcp.rs and test_tc_tunnel.rs: right as
// long as the running kernel keeps the two bits there.

// BTF_TYPE_ID: tid_wakeup_source struct wakeup_source

use core::ffi::c_void;
use core::mem::MaybeUninit;

use bpf_rs_core::bpf_map;
use bpf_rs_core::bpf_object;
use bpf_rs_core::helpers::{
    bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_kernel_str, bpf_ringbuf_reserve,
    bpf_ringbuf_submit,
};
use bpf_rs_core::maps;
use bpf_rs_core::test_tags;
use btf_macros::btf;

const MAX_LOOP_ITER: i32 = 1000;
const RB_SIZE: usize = 16384 * 4;
const WAKEUP_NAME_LEN: usize = 128;

bpf_map! {
    rb {
        r#type: *const [i32; maps::RINGBUF],
        max_entries: *const [i32; RB_SIZE],
    }
}

#[repr(C)]
struct WakeupEventT {
    active_count: u64,
    active_time_ns: i64,
    event_count: u64,
    expire_count: u64,
    last_time_ns: i64,
    max_time_ns: i64,
    prevent_sleep_time_ns: i64,
    total_time_ns: i64,
    wakeup_count: u64,
    name: [u8; WAKEUP_NAME_LEN],
}

// `entry` has to be a STRUCT in the local BTF for its byte_off relocation to
// match the kernel's `struct list_head entry` (mptcp_subflow.rs), and the
// list walk reads `next` at its CO-RE offset.
#[btf]
struct list_head {
    next: *mut list_head,
}

// Minimal local BTF view of `struct wakeup_source` (include/linux/pm_wakeup.h):
// only the fields this program reads, and `dev` as the anchor of the two
// bitfields. CO-RE field-byte-offset relocation matches these by name
// against the target kernel's real struct.
#[btf]
struct wakeup_source {
    entry: list_head,
    name: *const u8,
    dev: *const u8,
    total_time: i64,
    max_time: i64,
    last_time: i64,
    start_prevent_time: i64,
    prevent_sleep_time: i64,
    event_count: u64,
    active_count: u64,
    expire_count: u64,
    wakeup_count: u64,
}

#[repr(C)]
struct bpf_ws_lock {
    _priv: [u8; 0],
}

extern "C" {
    fn bpf_wakeup_sources_read_lock() -> *mut bpf_ws_lock;
    fn bpf_wakeup_sources_read_unlock(lock: *mut bpf_ws_lock);
    fn bpf_wakeup_sources_get_head() -> *mut c_void;
    fn bpf_rdonly_cast(obj: *const c_void, btf_id: u32) -> *mut c_void;
    fn tid_wakeup_source() -> u64;
}

#[repr(C, align(8))]
struct bpf_iter_num {
    __opaque: [u64; 1],
}

extern "C" {
    fn bpf_iter_num_new(it: *mut bpf_iter_num, start: i32, end: i32) -> i32;
    fn bpf_iter_num_next(it: *mut bpf_iter_num) -> *mut i32;
    fn bpf_iter_num_destroy(it: *mut bpf_iter_num);
}

/// bpf_for(i, start, end): the iterator's `next` plus the header's
/// `(i) >= (start) && (i) < (end)` bounds test. A plain `break` falls
/// through to the destroy below, as the C cleanup attribute runs on leaving
/// the loop (dynptr_success.rs has the same macro).
macro_rules! bpf_for {
    ($it:ident, $i:ident, $start:expr, $end:expr, $body:block) => {
        let mut $it = MaybeUninit::<bpf_iter_num>::uninit();
        unsafe {
            bpf_iter_num_new($it.as_mut_ptr(), $start, ($end) as i32);
        }
        loop {
            let t = unsafe { bpf_iter_num_next($it.as_mut_ptr()) };
            if t.is_null() {
                break;
            }
            let $i: i32 = unsafe { *t };
            if !($i >= $start && ($i as u32) < ($end) as u32) {
                break;
            }
            $body
        }
        unsafe {
            bpf_iter_num_destroy($it.as_mut_ptr());
        }
    };
}

test_tags! {
    iterate_wakeupsources: __success, __retval(0);
}

#[link_section = "syscall"]
#[no_mangle]
extern "C" fn iterate_wakeupsources(_ctx: *const c_void) -> i32 {
    let head = unsafe { bpf_wakeup_sources_get_head() } as *const list_head;
    let mut pos = head;

    let lock = unsafe { bpf_wakeup_sources_read_lock() };
    if lock.is_null() {
        return 0;
    }

    bpf_for!(it, _i, 0, MAX_LOOP_ITER, {
        // bpf_core_read(&pos, sizeof(pos), &pos->next)
        let next = unsafe { &*pos }.next().as_ptr();
        if bpf_probe_read_kernel(&mut pos, 8, next as *const c_void) != 0
            || pos.is_null()
            || pos == head
        {
            break;
        }

        let e = bpf_ringbuf_reserve(
            &rb,
            core::mem::size_of::<WakeupEventT>() as u64,
            0,
        ) as *mut WakeupEventT;
        if e.is_null() {
            break;
        }

        // bpf_core_cast(pos - bpf_core_field_offset(struct wakeup_source,
        // entry), struct wakeup_source): the offset is the CO-RE address of
        // `entry` in a view based at `pos`, less `pos` (the view is a
        // zero-sized type, so nothing is read through it).
        let view = unsafe { &*(pos as *const wakeup_source) };
        let entry_offset = view.entry().field.as_ptr() as usize - pos as usize;
        let ws = unsafe {
            &*(bpf_rdonly_cast(
                (pos as *const u8).wrapping_sub(entry_offset).cast(),
                tid_wakeup_source() as u32,
            ) as *const wakeup_source)
        };

        let mut active_time: i64 = 0;
        // C: BPF_CORE_READ_BITFIELD(ws, active) and (ws, autosleep_enabled).
        // No bitfield relocations here, so one direct load of the byte that
        // holds both, right after `dev` (see the file comment).
        let bitfield_byte = unsafe { *(ws.dev().as_ptr() as *const u8).add(8) };
        let active = bitfield_byte & 0x1 != 0;
        let autosleep_enable = bitfield_byte & 0x2 != 0;
        let last_time = unsafe { *ws.last_time().as_ptr() };
        let mut max_time = unsafe { *ws.max_time().as_ptr() };
        let mut prevent_sleep_time = unsafe { *ws.prevent_sleep_time().as_ptr() };
        let mut total_time = unsafe { *ws.total_time().as_ptr() };

        if active {
            let curr_time = bpf_ktime_get_ns() as i64;
            let prevent_time = unsafe { *ws.start_prevent_time().as_ptr() };

            if curr_time > last_time {
                active_time = curr_time - last_time;
            }

            total_time += active_time;
            if active_time > max_time {
                max_time = active_time;
            }
            if autosleep_enable && curr_time > prevent_time {
                prevent_sleep_time += curr_time - prevent_time;
            }
        }

        unsafe {
            (*e).active_count = *ws.active_count().as_ptr();
            (*e).active_time_ns = active_time;
            (*e).event_count = *ws.event_count().as_ptr();
            (*e).expire_count = *ws.expire_count().as_ptr();
            (*e).last_time_ns = last_time;
            (*e).max_time_ns = max_time;
            (*e).prevent_sleep_time_ns = prevent_sleep_time;
            (*e).total_time_ns = total_time;
            (*e).wakeup_count = *ws.wakeup_count().as_ptr();

            if bpf_probe_read_kernel_str(
                (*e).name.as_mut_ptr() as *mut c_void,
                WAKEUP_NAME_LEN as u32,
                *ws.name().as_ptr() as *const c_void,
            ) < 0
            {
                (*e).name[0] = 0;
            }

            bpf_ringbuf_submit(e as *mut c_void, 0);
        }
    });

    unsafe { bpf_wakeup_sources_read_unlock(lock) };
    0
}

bpf_object!("GPL");
