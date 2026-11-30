// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_test_wakeup_source.c, translated
// by hand; include!d by the generated progs/plain_c_test_wakeup_source.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).
//
// The body is the twin's (progs/test_wakeup_source.rs) with the plain C's
// loop: `for (i = 0; i < MAX_LOOP_ITER; i++)` in place of bpf_for(), so no
// bpf_iter_num. As the C: the list walk reads `pos->next` with
// bpf_probe_read_kernel at the CO-RE offset of list_head::next, bpf_core_cast()
// is one bpf_rdonly_cast() with the kernel type id of `struct wakeup_source`,
// and every `ws->field` after it is a direct load through the `#[btf]` view.
// The one difference is the two bitfields: the C reads `active` and
// `autosleep_enabled` with BPF_CORE_READ_BITFIELD, this file loads the byte
// that holds both, right after `dev` (see the twin's file comment for the
// reasons, #42 for the bitfield relocations).
// BTF_TYPE_ID: tid_wakeup_source struct wakeup_source

use bpf_rs_core::helpers::{
    bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_kernel_str, bpf_ringbuf_reserve,
    bpf_ringbuf_submit,
};
use btf_macros::btf;

extern "C" {
    fn tid_wakeup_source() -> u64;
}

const MAX_LOOP_ITER: i32 = 1000;
const WAKEUP_NAME_LEN: usize = 128;

// wakeup_source.h's struct wakeup_event_t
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

// HAND: iterate_wakeupsources -- translate the C below (see the file comment)
//   SEC("syscall")
//   __success __retval(0)
//   int iterate_wakeupsources(void *ctx)
//   {
//       struct list_head *head = bpf_wakeup_sources_get_head();
//       struct list_head *pos = head;
//       struct bpf_ws_lock *lock;
//       int i;
//
//       lock = bpf_wakeup_sources_read_lock();
//       if (!lock)
//           return 0;
//
//       for (i = 0; i < MAX_LOOP_ITER; i++) {
//           if (bpf_core_read(&pos, sizeof(pos), &pos->next) || !pos || pos == head)
//               break;
//
//           struct wakeup_event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
//
//           if (!e)
//               break;
//
//           struct wakeup_source *ws = bpf_core_cast(
//                   (void *)pos - bpf_core_field_offset(struct wakeup_source, entry),
//                   struct wakeup_source);
//           s64 active_time = 0;
//           bool active = BPF_CORE_READ_BITFIELD(ws, active);
//           bool autosleep_enable = BPF_CORE_READ_BITFIELD(ws, autosleep_enabled);
//           s64 last_time = ws->last_time;
//           s64 max_time = ws->max_time;
//           s64 prevent_sleep_time = ws->prevent_sleep_time;
//           s64 total_time = ws->total_time;
//
//           if (active) {
//               s64 curr_time = bpf_ktime_get_ns();
//               s64 prevent_time = ws->start_prevent_time;
//
//               if (curr_time > last_time)
//                   active_time = curr_time - last_time;
//
//               total_time += active_time;
//               if (active_time > max_time)
//                   max_time = active_time;
//               if (autosleep_enable && curr_time > prevent_time)
//                   prevent_sleep_time += curr_time - prevent_time;
//           }
//
//           e->active_count = ws->active_count;
//           e->active_time_ns = active_time;
//           e->event_count = ws->event_count;
//           e->expire_count = ws->expire_count;
//           e->last_time_ns = last_time;
//           e->max_time_ns = max_time;
//           e->prevent_sleep_time_ns = prevent_sleep_time;
//           e->total_time_ns = total_time;
//           e->wakeup_count = ws->wakeup_count;
//
//           if (bpf_probe_read_kernel_str(
//                   e->name, WAKEUP_NAME_LEN, ws->name) < 0)
//               e->name[0] = '\0';
//
//           bpf_ringbuf_submit(e, 0);
//       }
//
//       bpf_wakeup_sources_read_unlock(lock);
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn iterate_wakeupsources(_ctx: *mut c_void) -> i32 {
    let head = unsafe { bpf_wakeup_sources_get_head() } as *const list_head;
    let mut pos = head;

    let lock = unsafe { bpf_wakeup_sources_read_lock() };
    if lock.is_null() {
        return 0;
    }

    // C: for (i = 0; i < MAX_LOOP_ITER; i++)
    let mut i: i32 = 0;
    while i < MAX_LOOP_ITER {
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
                (pos as *const u8).wrapping_sub(entry_offset) as *mut c_void,
                tid_wakeup_source() as u32,
            ) as *const wakeup_source)
        };

        let mut active_time: i64 = 0;
        // C: BPF_CORE_READ_BITFIELD(ws, active) and (ws, autosleep_enabled).
        // No bitfield relocations here, so one direct load of the byte that
        // holds both, right after `dev` (see the twin's file comment).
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

        i += 1;
    }

    unsafe { bpf_wakeup_sources_read_unlock(lock) };
    0
}
