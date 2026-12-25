// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
#![no_std]
#![no_main]

// Direct translation of
// tools/testing/selftests/bpf/progs/strobemeta_subprogs.c (strobemeta.h
// with NO_UNROLL and SUBPROGS, no USE_BPF_LOOP), bpf-rs-core idiom. Same
// constants as strobemeta_nounroll1.c, of which this file is a copy with
// only the SUBPROGS changes.
//
// SUBPROGS makes calc_location, read_int_var and read_strobe_meta
// __noinline: here they are #[inline(never)] extern "C" fns exported under
// the C's symbol names, which the build's internalize step makes LOCAL
// .text functions (static BTF FUNC linkage), as in the C object.
// read_str_var and read_map_var stay always-inlined, as in the C, so
// calc_location is called from read_int_var, read_str_var and read_map_var.
//
// read_strobe_meta has the header's three plain counted loops (ints, strs,
// maps) with payload_off threaded through read_str_var/read_map_var and
// returned as &data->payload[payload_off], so on_event's sample_size is the
// C's. Rust has no loop pragma, so the C's __pragma_loop_no_unroll cannot be
// expressed; in both objects the 2-iteration ints loop ends up unrolled
// into two read_int_var call sites (the C's despite its pragma).
//
// The only consumer is bpf_verif_scale.c's
// test_verif_scale_strobemeta_subprogs: scale_test() just loads the object
// as BPF_PROG_TYPE_RAW_TRACEPOINT.

use core::ffi::c_void;
use core::mem::MaybeUninit;

use bpf_rs_core::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task, bpf_get_stackid,
    bpf_ktime_get_ns, bpf_map_lookup_elem, bpf_perf_event_output, bpf_probe_read_user,
    bpf_probe_read_user_str,
};
use bpf_rs_core::maps::{self, BpfMap};
use bpf_rs_core::{bpf_map, bpf_object};

const STROBE_MAX_INTS: usize = 2;
const STROBE_MAX_STRS: usize = 25;
const STROBE_MAX_MAPS: usize = 13;
const STROBE_MAX_MAP_ENTRIES: usize = 20;
const STROBE_MAX_STR_LEN: usize = 1;
const STROBE_MAX_CFGS: usize = 32;
const READ_MAP_VAR_PAYLOAD_CAP: usize = (1 + STROBE_MAX_MAP_ENTRIES * 2) * STROBE_MAX_STR_LEN;
const STROBE_MAX_PAYLOAD: usize =
    STROBE_MAX_STRS * STROBE_MAX_STR_LEN + STROBE_MAX_MAPS * READ_MAP_VAR_PAYLOAD_CAP;

const TASK_COMM_LEN: usize = 16;
const PERF_MAX_STACK_DEPTH: usize = 127;
const STACK_TABLE_EPOCH_SHIFT: u64 = 20;
const BPF_F_USER_STACK: u64 = 1 << 8;

const TLS_LOCAL_EXEC: i64 = 0;

#[repr(C)]
struct StrobeValueHeader {
    len: u16,
    _reserved: [u8; 6],
}

#[repr(C)]
union ValueUnion {
    val: i64,
    ptr: *const c_void,
}

#[repr(C)]
struct StrobeValueGeneric {
    header: StrobeValueHeader,
    u: ValueUnion,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct StrobeMapEntry {
    key: *const u8,
    val: *const u8,
}

#[repr(C)]
struct StrobeMapRaw {
    id: i64,
    cnt: i64,
    tag: *const u8,
    entries: [StrobeMapEntry; STROBE_MAX_MAP_ENTRIES],
}

#[repr(C)]
struct StrobeValueLoc {
    tls_mode: i64,
    offset: i64,
}

#[repr(C)]
struct StrobemetaCfg {
    req_meta_idx: i64,
    int_locs: [StrobeValueLoc; STROBE_MAX_INTS],
    str_locs: [StrobeValueLoc; STROBE_MAX_STRS],
    map_locs: [StrobeValueLoc; STROBE_MAX_MAPS],
}

#[repr(C)]
struct StrobeMapDescr {
    id: u64,
    tag_len: i16,
    cnt: i16,
    key_lens: [u16; STROBE_MAX_MAP_ENTRIES],
    val_lens: [u16; STROBE_MAX_MAP_ENTRIES],
}

#[repr(C)]
struct StrobemetaPayload {
    req_id: i64,
    req_meta_valid: u8,
    int_vals_set_mask: u64,
    int_vals: [i64; STROBE_MAX_INTS],
    str_lens: [u16; STROBE_MAX_STRS],
    map_descrs: [StrobeMapDescr; STROBE_MAX_MAPS],
    payload: [u8; STROBE_MAX_PAYLOAD],
}

#[repr(C)]
struct StrobelightBpfSample {
    ktime: u64,
    comm: [u8; TASK_COMM_LEN],
    pid: u32,
    user_stack_id: i32,
    kernel_stack_id: i32,
    has_meta: i32,
    metadata: StrobemetaPayload,
    dummy_safeguard: u8,
}

#[repr(C)]
struct TlsIndex {
    module: u64,
    offset: u64,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct DtvPointer {
    val: *mut c_void,
    is_static: bool,
}

#[repr(C)]
union DtvT {
    counter: usize,
    pointer: DtvPointer,
}

#[repr(C)]
struct TcbHead {
    tcb: *mut c_void,
    dtv: *mut DtvT,
}

#[link_section = ".maps"]
#[no_mangle]
static sample_heap: BpfMap<u32, StrobelightBpfSample, { maps::PERCPU_ARRAY }, 1> = BpfMap::new();

#[link_section = ".maps"]
#[no_mangle]
static strobemeta_cfgs: BpfMap<u32, StrobemetaCfg, { maps::PERCPU_ARRAY }, STROBE_MAX_CFGS> =
    BpfMap::new();

bpf_map! {
    samples {
        r#type: *const [i32; 4],       // BPF_MAP_TYPE_PERF_EVENT_ARRAY
        max_entries: *const [i32; 32],
        key_size: *const [i32; 4],     // sizeof(int)
        value_size: *const [i32; 4],   // sizeof(int)
    }
}

bpf_map! {
    stacks_0 {
        r#type: *const [i32; 7],          // BPF_MAP_TYPE_STACK_TRACE
        max_entries: *const [i32; 16],
        key_size: *const [i32; 4],        // sizeof(uint32_t)
        value_size: *const [i32; 8 * PERF_MAX_STACK_DEPTH], // sizeof(uint64_t) * PERF_MAX_STACK_DEPTH
    }
}

bpf_map! {
    stacks_1 {
        r#type: *const [i32; 7],          // BPF_MAP_TYPE_STACK_TRACE
        max_entries: *const [i32; 16],
        key_size: *const [i32; 4],        // sizeof(uint32_t)
        value_size: *const [i32; 8 * PERF_MAX_STACK_DEPTH], // sizeof(uint64_t) * PERF_MAX_STACK_DEPTH
    }
}

// SUBPROGS: calc_location, read_int_var and read_strobe_meta are the C's
// __noinline static subprograms (export names = the C symbol names; the
// internalize step makes them LOCAL); read_str_var and read_map_var stay
// `#[inline(always)]`, as the C's `__always_inline`.
#[inline(never)]
#[export_name = "calc_location"]
extern "C" fn calc_location(loc: *const StrobeValueLoc, tls_base: *mut c_void) -> *mut c_void {
    let loc = unsafe { &*loc };
    if loc.tls_mode <= TLS_LOCAL_EXEC {
        let addr = unsafe { (tls_base as *mut u8).offset(loc.offset as isize) } as i64;
        return ((loc.tls_mode + 1) * addr) as *mut c_void;
    }

    // Uninitialized locals, as in the C (bpf_probe_read_user fills them,
    // zeroing on failure).
    let mut tls_index = MaybeUninit::<TlsIndex>::uninit();
    let mut dtv = MaybeUninit::<*mut DtvT>::uninit();
    let mut tls_ptr = MaybeUninit::<*mut c_void>::uninit();

    bpf_probe_read_user(
        tls_index.as_mut_ptr() as *mut c_void,
        core::mem::size_of::<TlsIndex>() as u32,
        loc.offset as *const c_void,
    );
    let tls_index = unsafe { tls_index.assume_init() };
    // valid module index is always positive
    let dtv: *mut DtvT = if tls_index.module > 0 {
        let dtv_field = unsafe { core::ptr::addr_of!((*(tls_base as *mut TcbHead)).dtv) };
        bpf_probe_read_user(
            dtv.as_mut_ptr() as *mut c_void,
            core::mem::size_of::<*mut DtvT>() as u32,
            dtv_field as *const c_void,
        );
        unsafe { dtv.assume_init() }.wrapping_add(tls_index.module as usize)
    } else {
        core::ptr::null_mut()
    };
    bpf_probe_read_user(
        tls_ptr.as_mut_ptr() as *mut c_void,
        core::mem::size_of::<*mut c_void>() as u32,
        dtv as *const c_void,
    );
    let tls_ptr = unsafe { tls_ptr.assume_init() };
    // if pointer has (void *)-1 value, then TLS wasn't initialized yet

    if tls_ptr.is_null() || (tls_ptr as i64) == -1 {
        return core::ptr::null_mut();
    }
    (tls_ptr as *mut u8).wrapping_add(tls_index.offset as usize) as *mut c_void
}

#[inline(never)]
#[export_name = "read_int_var"]
extern "C" fn read_int_var(
    cfg: *mut StrobemetaCfg,
    idx: usize,
    tls_base: *mut c_void,
    value: *mut StrobeValueGeneric,
    data: *mut StrobemetaPayload,
) {
    let loc_base = unsafe { core::ptr::addr_of!((*cfg).int_locs) as *const StrobeValueLoc };
    let location = calc_location(unsafe { loc_base.add(idx) }, tls_base);
    if location.is_null() {
        return;
    }

    bpf_probe_read_user(
        value as *mut c_void,
        core::mem::size_of::<StrobeValueGeneric>() as u32,
        location as *const c_void,
    );
    let int_vals_base = unsafe { core::ptr::addr_of_mut!((*data).int_vals) as *mut i64 };
    unsafe { *int_vals_base.add(idx) = (*value).u.val };
    if unsafe { (*value).header.len } != 0 {
        // C: `mask |= (1 << idx)`, an int shift widened to uint64_t.
        unsafe { (*data).int_vals_set_mask |= 1i32.wrapping_shl(idx as u32) as u64 };
    }
}

#[inline(always)]
fn read_str_var(
    cfg: *mut StrobemetaCfg,
    idx: usize,
    tls_base: *mut c_void,
    value: *mut StrobeValueGeneric,
    data: *mut StrobemetaPayload,
    off: usize,
) -> usize {
    let str_lens_base = unsafe { core::ptr::addr_of_mut!((*data).str_lens) as *mut u16 };
    unsafe { *str_lens_base.add(idx) = 0 };
    let loc_base = unsafe { core::ptr::addr_of!((*cfg).str_locs) as *const StrobeValueLoc };
    let location = calc_location(unsafe { loc_base.add(idx) }, tls_base);
    if bpf_probe_read_user(
        value as *mut c_void,
        core::mem::size_of::<StrobeValueGeneric>() as u32,
        location as *const c_void,
    ) != 0
    {
        return off;
    }

    let payload_base = unsafe { core::ptr::addr_of_mut!((*data).payload) as *mut u8 };
    let len = bpf_probe_read_user_str(
        payload_base.wrapping_add(off) as *mut c_void,
        STROBE_MAX_STR_LEN as u32,
        unsafe { (*value).u.ptr },
    ) as u64;
    // A negative return is a huge u64 here, so this check covers errors too.
    if len > STROBE_MAX_STR_LEN as u64 {
        return off;
    }

    unsafe { *str_lens_base.add(idx) = len as u16 };
    off + len as usize
}

#[inline(always)]
fn read_map_var(
    cfg: *mut StrobemetaCfg,
    idx: usize,
    tls_base: *mut c_void,
    value: *mut StrobeValueGeneric,
    data: *mut StrobemetaPayload,
    off: usize,
) -> usize {
    let descr = unsafe {
        (core::ptr::addr_of_mut!((*data).map_descrs) as *mut StrobeMapDescr).add(idx)
    };
    // Uninitialized, as in the C; only read after a successful probe read.
    let mut map = MaybeUninit::<StrobeMapRaw>::uninit();
    let mut off = off;

    unsafe {
        (*descr).tag_len = 0; // presume no tag is set
        (*descr).cnt = -1; // presume no value is set
    }

    let loc_base = unsafe { core::ptr::addr_of!((*cfg).map_locs) as *const StrobeValueLoc };
    let location = calc_location(unsafe { loc_base.add(idx) }, tls_base);
    if bpf_probe_read_user(
        value as *mut c_void,
        core::mem::size_of::<StrobeValueGeneric>() as u32,
        location as *const c_void,
    ) != 0
    {
        return off;
    }

    if bpf_probe_read_user(
        map.as_mut_ptr() as *mut c_void,
        core::mem::size_of::<StrobeMapRaw>() as u32,
        unsafe { (*value).u.ptr },
    ) != 0
    {
        return off;
    }
    let map = unsafe { map.assume_init_ref() };

    unsafe {
        (*descr).id = map.id as u64;
        (*descr).cnt = map.cnt as i16;
    }
    if unsafe { (*cfg).req_meta_idx } == idx as i64 {
        unsafe {
            (*data).req_id = map.id;
            (*data).req_meta_valid = 1;
        }
    }

    let payload_base = unsafe { core::ptr::addr_of_mut!((*data).payload) as *mut u8 };
    let len = bpf_probe_read_user_str(
        payload_base.wrapping_add(off) as *mut c_void,
        STROBE_MAX_STR_LEN as u32,
        map.tag as *const c_void,
    ) as u64;
    if len <= STROBE_MAX_STR_LEN as u64 {
        unsafe { (*descr).tag_len = len as i16 };
        off += len as usize;
    }

    let key_lens_base = unsafe { core::ptr::addr_of_mut!((*descr).key_lens) as *mut u16 };
    let val_lens_base = unsafe { core::ptr::addr_of_mut!((*descr).val_lens) as *mut u16 };
    // C: `for (int i = 0; i < STROBE_MAX_MAP_ENTRIES; ++i)` under NO_UNROLL.
    for i in 0..STROBE_MAX_MAP_ENTRIES as i32 {
        if i as i64 >= map.cnt {
            break;
        }
        let entry = &map.entries[i as usize];

        unsafe { *key_lens_base.add(i as usize) = 0 };
        let len = bpf_probe_read_user_str(
            payload_base.wrapping_add(off) as *mut c_void,
            STROBE_MAX_STR_LEN as u32,
            entry.key as *const c_void,
        ) as u64;
        if len <= STROBE_MAX_STR_LEN as u64 {
            unsafe { *key_lens_base.add(i as usize) = len as u16 };
            off += len as usize;
        }
        unsafe { *val_lens_base.add(i as usize) = 0 };
        let len = bpf_probe_read_user_str(
            payload_base.wrapping_add(off) as *mut c_void,
            STROBE_MAX_STR_LEN as u32,
            entry.val as *const c_void,
        ) as u64;
        if len <= STROBE_MAX_STR_LEN as u64 {
            unsafe { *val_lens_base.add(i as usize) = len as u16 };
            off += len as usize;
        }
    }

    off
}

/// Returns NULL if no metadata was read; otherwise a pointer right after the
/// end of the packed payload.
#[inline(never)]
#[export_name = "read_strobe_meta"]
extern "C" fn read_strobe_meta(task: *mut c_void, data: *mut StrobemetaPayload) -> *mut u8 {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let mut value = StrobeValueGeneric {
        header: StrobeValueHeader {
            len: 0,
            _reserved: [0; 6],
        },
        u: ValueUnion { val: 0 },
    };

    let cfg = bpf_map_lookup_elem(&strobemeta_cfgs, &pid) as *mut StrobemetaCfg;
    if cfg.is_null() {
        return core::ptr::null_mut();
    }

    unsafe {
        (*data).int_vals_set_mask = 0;
        (*data).req_meta_valid = 0;
    }
    let mut payload_off: usize = 0;
    // The C has no task_struct definition either: tls_base is the task.
    let tls_base = task;
    let value_p = &mut value as *mut StrobeValueGeneric;

    // The three loops of the non-USE_BPF_LOOP branch (NO_UNROLL in the C;
    // here LLVM unrolls the ints loop, see the header).
    for i in 0..STROBE_MAX_INTS as i32 {
        read_int_var(cfg, i as usize, tls_base, value_p, data);
    }
    for i in 0..STROBE_MAX_STRS as i32 {
        payload_off = read_str_var(cfg, i as usize, tls_base, value_p, data, payload_off);
    }
    for i in 0..STROBE_MAX_MAPS as i32 {
        payload_off = read_map_var(cfg, i as usize, tls_base, value_p, data, payload_off);
    }

    // Pointer right after the end of the payload, so that on_event sends
    // exactly the useful data.
    unsafe { core::ptr::addr_of_mut!((*data).payload) as *mut u8 }.wrapping_add(payload_off)
}

#[link_section = "raw_tracepoint/kfree_skb"]
#[no_mangle]
extern "C" fn on_event(ctx: *const c_void) -> i32 {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;

    // A stack key, as the C's `uint32_t zero = 0` (a `&0u32` literal would be
    // promoted to a .rodata.cst4 constant the C object does not have).
    let zero: u32 = 0;
    let sample = bpf_map_lookup_elem(&sample_heap, &zero) as *mut StrobelightBpfSample;
    if sample.is_null() {
        return 0;
    }

    unsafe { (*sample).pid = pid };

    bpf_get_current_comm(
        unsafe { core::ptr::addr_of_mut!((*sample).comm) as *mut c_void },
        TASK_COMM_LEN as u32,
    );

    let ktime_ns = bpf_ktime_get_ns();
    unsafe { (*sample).ktime = ktime_ns };

    let task = bpf_get_current_task() as *mut c_void;
    let metadata = unsafe { core::ptr::addr_of_mut!((*sample).metadata) };
    let sample_end = read_strobe_meta(task, metadata);

    unsafe { (*sample).has_meta = i32::from(!sample_end.is_null()) };
    let sample_end = if sample_end.is_null() {
        metadata as *mut u8
    } else {
        sample_end
    };

    if (ktime_ns >> STACK_TABLE_EPOCH_SHIFT) & 1 != 0 {
        unsafe {
            (*sample).kernel_stack_id = bpf_get_stackid(ctx, &stacks_1, 0) as i32;
            (*sample).user_stack_id = bpf_get_stackid(ctx, &stacks_1, BPF_F_USER_STACK) as i32;
        }
    } else {
        unsafe {
            (*sample).kernel_stack_id = bpf_get_stackid(ctx, &stacks_0, 0) as i32;
            (*sample).user_stack_id = bpf_get_stackid(ctx, &stacks_0, BPF_F_USER_STACK) as i32;
        }
    }

    let sample_size = (sample_end as usize).wrapping_sub(sample as usize);
    if sample_size < core::mem::size_of::<StrobelightBpfSample>() {
        bpf_perf_event_output(
            ctx,
            &samples,
            0,
            unsafe { &*sample },
            1 + sample_size as u64,
        );
    }

    0
}

bpf_object!("GPL");
