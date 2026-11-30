// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_test_wakeup_source.c, translated
// by hand; include!d by the generated progs/plain_c_test_wakeup_source.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).
//
// The body is the twin's (progs/test_wakeup_source.rs) with the plain C's
// loop: `for (i = 0; i < MAX_LOOP_ITER; i++)` in place of bpf_for(), so no
// bpf_iter_num. Everything else is as the twin has it, which is not what the
// C does field by field: the C casts `pos - offsetof(entry)` with
// bpf_core_cast() (bpf_rdonly_cast) and loads `ws->field` directly, with
// BPF_CORE_READ_BITFIELD for `active`/`autosleep_enabled`; the twin (and this
// file) never makes `ws` a BTF pointer: a `#[btf] struct wakeup_source` gives
// the CO-RE-relocated byte offsets and every field is read with
// bpf_probe_read_kernel, the two bitfields from the byte after `dev` (see the
// twin's file comment for the reasons, #42 for the bitfield relocations).
// The generated file's `bpf_rdonly_cast` declaration is therefore unused.

use bpf_rs_core::helpers::{
    bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_kernel_str, bpf_ringbuf_reserve,
    bpf_ringbuf_submit,
};
use btf::{BtfType, Field};
use btf_macros::btf;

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

// Opaque stand-in for `struct list_head entry`: only its address (i.e. its
// CO-RE byte offset within `wakeup_source`) is needed, never its contents.
// Same manual-BtfType shortcut as test_d_path's `path_opaque`.
#[repr(C)]
struct list_head_opaque {
    _priv: [u8; 0],
}

impl BtfType for list_head_opaque {
    type Carrier = Self;
    type View<'a, Root, Path, Mode>
        = Field<'a, Root, Self, Path, Mode>
    where
        Self: 'a,
        Root: BtfType + 'a;

    #[inline(always)]
    fn __btf_view<'a, Root, Path, Mode>(
        field: Field<'a, Root, Self, Path, Mode>,
    ) -> Self::View<'a, Root, Path, Mode>
    where
        Self: 'a,
        Root: BtfType + 'a,
    {
        field
    }
}

// Minimal local BTF view of `struct wakeup_source` (kernel/power/wakeup.c):
// only the fields this program reads. CO-RE field-byte-offset relocation
// matches these by name against the target kernel's real struct.
#[btf]
struct wakeup_source {
    entry: list_head_opaque,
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

#[inline(always)]
fn read_i64(addr: usize) -> i64 {
    let mut v: i64 = 0;
    bpf_probe_read_kernel(&mut v, 8, addr as *const c_void);
    v
}

#[inline(always)]
fn read_u64(addr: usize) -> u64 {
    let mut v: u64 = 0;
    bpf_probe_read_kernel(&mut v, 8, addr as *const c_void);
    v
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
    let head = unsafe { bpf_wakeup_sources_get_head() } as usize;
    let mut pos = head;

    let lock = unsafe { bpf_wakeup_sources_read_lock() };
    if lock.is_null() {
        return 0;
    }

    // C: for (i = 0; i < MAX_LOOP_ITER; i++)
    let mut i: i32 = 0;
    while i < MAX_LOOP_ITER {
        let mut next: usize = 0;
        let ret = bpf_probe_read_kernel(&mut next, 8, pos as *const c_void);
        if ret != 0 || next == 0 || next == head {
            break;
        }
        pos = next;

        // ws = pos - offsetof(wakeup_source, entry); isolate the pure
        // relocated offset by using `pos` itself as the CO-RE base (its
        // relocated `entry` address minus `pos` leaves only the offset),
        // matching `bpf_core_field_offset`'s null-pointer trick without a
        // null reference. `wakeup_source` is a macro-generated ZST, so
        // reinterpreting any non-null address as `&wakeup_source` never
        // touches memory by itself.
        let ws_ref: &wakeup_source = unsafe { &*(pos as *const wakeup_source) };
        let entry_offset = ws_ref.entry().as_ptr() as usize - pos;
        let ws_addr = pos - entry_offset;
        let ws_ref: &wakeup_source = unsafe { &*(ws_addr as *const wakeup_source) };

        let e = bpf_ringbuf_reserve(
            &rb,
            core::mem::size_of::<WakeupEventT>() as u64,
            0,
        ) as *mut WakeupEventT;
        if e.is_null() {
            break;
        }

        let dev_addr = ws_ref.dev().as_ptr() as usize;
        // `active`/`autosleep_enabled` immediately follow `dev` (a pointer
        // field) with no padding on this ABI — see module doc comment.
        let mut bitfield_byte: u8 = 0;
        bpf_probe_read_kernel(&mut bitfield_byte, 1, (dev_addr + 8) as *const c_void);
        let active = bitfield_byte & 0x1 != 0;
        let autosleep_enable = bitfield_byte & 0x2 != 0;

        let last_time = read_i64(ws_ref.last_time().as_ptr() as usize);
        let mut max_time = read_i64(ws_ref.max_time().as_ptr() as usize);
        let mut prevent_sleep_time = read_i64(ws_ref.prevent_sleep_time().as_ptr() as usize);
        let mut total_time = read_i64(ws_ref.total_time().as_ptr() as usize);
        let mut active_time: i64 = 0;

        if active {
            let curr_time = bpf_ktime_get_ns() as i64;
            let prevent_time = read_i64(ws_ref.start_prevent_time().as_ptr() as usize);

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
            (*e).active_count = read_u64(ws_ref.active_count().as_ptr() as usize);
            (*e).active_time_ns = active_time;
            (*e).event_count = read_u64(ws_ref.event_count().as_ptr() as usize);
            (*e).expire_count = read_u64(ws_ref.expire_count().as_ptr() as usize);
            (*e).last_time_ns = last_time;
            (*e).max_time_ns = max_time;
            (*e).prevent_sleep_time_ns = prevent_sleep_time;
            (*e).total_time_ns = total_time;
            (*e).wakeup_count = read_u64(ws_ref.wakeup_count().as_ptr() as usize);

            let name_ptr = ws_ref.name().as_ptr() as usize;
            let mut namep: usize = 0;
            bpf_probe_read_kernel(&mut namep, 8, name_ptr as *const c_void);
            if bpf_probe_read_kernel_str(
                (*e).name.as_mut_ptr() as *mut c_void,
                WAKEUP_NAME_LEN as u32,
                namep as *const c_void,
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
