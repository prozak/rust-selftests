// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_strobemeta_bpf_loop.c, translated
// by hand; include!d by the generated progs/plain_c_strobemeta_bpf_loop.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).
//
// strobemeta.h with USE_BPF_LOOP, inlined into the C file. Against
// strobemeta_bpf_loop.c the plain C drops one thing from the code: the
// `ctx->payload_off ^= index; barrier_var(ctx->payload_off); ctx->payload_off
// ^= index;` at the head of read_var_callback(). The three bpf_loop() calls
// stay, and so does `__pragma_loop_unroll` on the map-entries loop of
// read_map_var().

use core::mem::{size_of, MaybeUninit};
use core::ptr::{addr_of, addr_of_mut, null_mut};

use bpf_rs_core::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task, bpf_get_stackid,
    bpf_ktime_get_ns, bpf_loop, bpf_map_lookup_elem, bpf_perf_event_output, bpf_probe_read_user,
    bpf_probe_read_user_str,
};

const STROBE_MAX_INTS: usize = 2;
const STROBE_MAX_STRS: usize = 25;
const STROBE_MAX_MAPS: usize = 100;
const STROBE_MAX_MAP_ENTRIES: usize = 20;
const STROBE_MAX_STR_LEN: usize = 1;
const READ_MAP_VAR_PAYLOAD_CAP: usize = (1 + STROBE_MAX_MAP_ENTRIES * 2) * STROBE_MAX_STR_LEN;
const STROBE_MAX_PAYLOAD: usize =
    STROBE_MAX_STRS * STROBE_MAX_STR_LEN + STROBE_MAX_MAPS * READ_MAP_VAR_PAYLOAD_CAP;

const TASK_COMM_LEN: usize = 16;
const STACK_TABLE_EPOCH_SHIFT: u64 = 20;
const BPF_F_USER_STACK: u64 = 1 << 8;

const TLS_LOCAL_EXEC: i64 = 0;

/* enum read_type */
const READ_INT_VAR: u32 = 0;
const READ_MAP_VAR: u32 = 1;
const READ_STR_VAR: u32 = 2;

#[allow(non_camel_case_types)]
#[repr(C)]
struct strobe_value_header {
    len: u16,
    _reserved: [u8; 6],
}

#[allow(non_camel_case_types)]
#[repr(C)]
union strobe_value_union {
    val: i64,
    ptr: *mut c_void,
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct strobe_value_generic {
    header: strobe_value_header,
    u: strobe_value_union,
}

#[allow(non_camel_case_types)]
#[derive(Clone, Copy)]
#[repr(C)]
struct strobe_map_entry {
    key: *const u8,
    val: *const u8,
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct strobe_map_raw {
    id: i64,
    cnt: i64,
    tag: *const u8,
    entries: [strobe_map_entry; STROBE_MAX_MAP_ENTRIES],
}

/*
 * if we are in general dynamic TLS mode, we need to read DTV structures
 */
#[allow(non_camel_case_types)]
#[repr(C)]
struct tls_index {
    module: u64,
    offset: u64,
}

#[allow(non_camel_case_types)]
#[derive(Clone, Copy)]
#[repr(C)]
struct dtv_pointer {
    val: *mut c_void,
    is_static: bool,
}

#[allow(non_camel_case_types, dead_code)]
#[repr(C)]
union dtv_t {
    counter: usize,
    pointer: dtv_pointer,
}

#[allow(non_camel_case_types, dead_code)]
#[repr(C)]
struct tcbhead {
    tcb: *mut c_void,
    dtv: *mut dtv_t,
}

/* static void *calc_location(struct strobe_value_loc *loc, void *tls_base) */
fn calc_location(loc: &strobe_value_loc, tls_base: *mut c_void) -> *mut c_void {
    /*
     * tls_mode value is:
     * - -1 (TLS_NOT_SET), if no metavar is present;
     * - 0 (TLS_LOCAL_EXEC), if metavar uses Local Executable mode of TLS
     * (offset from fs:0 for x86-64 or tpidr_el0 for aarch64);
     * - 1 (TLS_IMM_EXEC), if metavar uses Immediate Executable mode of TLS;
     * - 2 (TLS_GENERAL_DYN), if metavar uses General Dynamic mode of TLS;
     * This schema allows to use something like:
     * (tls_mode + 1) * (tls_base + offset)
     * to get NULL for "no metavar" location, or correct pointer for local
     * executable mode without doing extra ifs.
     */
    if loc.tls_mode <= TLS_LOCAL_EXEC {
        /*
         * static executable is simple, we just have offset from
         * tls_base
         */
        let addr = unsafe { (tls_base as *mut u8).offset(loc.offset as isize) } as i64;
        /*
         * multiply by (tls_mode + 1) to get NULL, if we have no
         * metavar in this slot
         */
        return ((loc.tls_mode + 1) * addr) as *mut c_void;
    }
    /*
     * Other modes are more complicated, we need to jump through few hoops.
     *
     * For immediate executable mode (currently supported only for aarch64):
     *  - loc->offset is pointing to a GOT entry containing fixed offset
     *  relative to tls_base;
     *
     * For general dynamic mode:
     *  - loc->offset is pointing to a beginning of double GOT entries;
     *  - (for aarch64 only) second entry points to tls_index_t struct;
     *  - (for x86-64 only) two GOT entries are already tls_index_t;
     *  - tls_index_t->module is used to find start of TLS section in
     *  which variable resides;
     *  - tls_index_t->offset provides offset within that TLS section,
     *  pointing to value of variable.
     */
    let mut tls_index = MaybeUninit::<tls_index>::uninit();
    let mut dtv = MaybeUninit::<*mut dtv_t>::uninit();
    let mut tls_ptr = MaybeUninit::<*mut c_void>::uninit();

    bpf_probe_read_user(
        tls_index.as_mut_ptr() as *mut c_void,
        size_of::<tls_index>() as u32,
        loc.offset as *const c_void,
    );
    let tls_index = unsafe { tls_index.assume_init() };
    /* valid module index is always positive */
    let dtv: *mut dtv_t = if tls_index.module > 0 {
        /* dtv = ((struct tcbhead *)tls_base)->dtv[tls_index.module] */
        bpf_probe_read_user(
            dtv.as_mut_ptr() as *mut c_void,
            size_of::<*mut dtv_t>() as u32,
            unsafe { addr_of!((*(tls_base as *mut tcbhead)).dtv) } as *const c_void,
        );
        unsafe { dtv.assume_init().add(tls_index.module as usize) }
    } else {
        null_mut()
    };
    bpf_probe_read_user(
        tls_ptr.as_mut_ptr() as *mut c_void,
        size_of::<*mut c_void>() as u32,
        dtv as *const c_void,
    );
    let tls_ptr = unsafe { tls_ptr.assume_init() };
    /* if pointer has (void *)-1 value, then TLS wasn't initialized yet */
    if tls_ptr.is_null() || (tls_ptr as i64) == -1 {
        return null_mut();
    }
    unsafe { (tls_ptr as *mut u8).add(tls_index.offset as usize) as *mut c_void }
}

/* static void read_int_var(struct strobemeta_cfg *cfg,
 *                          size_t idx, void *tls_base,
 *                          struct strobe_value_generic *value,
 *                          struct strobemeta_payload *data)
 * {
 *     void *location = calc_location(&cfg->int_locs[idx], tls_base);
 *     if (!location)
 *         return;
 *
 *     bpf_probe_read_user(value, sizeof(struct strobe_value_generic), location);
 *     data->int_vals[idx] = value->val;
 *     if (value->header.len)
 *         data->int_vals_set_mask |= (1 << idx);
 * } */
fn read_int_var(
    cfg: *mut strobemeta_cfg,
    idx: usize,
    tls_base: *mut c_void,
    value: *mut strobe_value_generic,
    data: *mut strobemeta_payload,
) {
    let loc = unsafe { &*(addr_of!((*cfg).int_locs) as *const strobe_value_loc).add(idx) };
    let location = calc_location(loc, tls_base);
    if location.is_null() {
        return;
    }

    bpf_probe_read_user(
        value as *mut c_void,
        size_of::<strobe_value_generic>() as u32,
        location as *const c_void,
    );
    unsafe {
        *(addr_of_mut!((*data).int_vals) as *mut i64).add(idx) = (*value).u.val;
        if (*value).header.len != 0 {
            /* `1 << idx` is an int, sign-extended into the 64-bit mask */
            (*data).int_vals_set_mask |= 1i32.wrapping_shl(idx as u32) as u64;
        }
    }
}

/* static uint64_t read_str_var(struct strobemeta_cfg *cfg,
 *                              size_t idx, void *tls_base,
 *                              struct strobe_value_generic *value,
 *                              struct strobemeta_payload *data,
 *                              size_t off)
 * {
 *     void *location;
 *     uint64_t len;
 *
 *     data->str_lens[idx] = 0;
 *     location = calc_location(&cfg->str_locs[idx], tls_base);
 *     if (bpf_probe_read_user(value, sizeof(struct strobe_value_generic), location))
 *         return off;
 *
 *     len = bpf_probe_read_user_str(&data->payload[off], STROBE_MAX_STR_LEN, value->ptr);
 *     (comment below)
 *     if (len > STROBE_MAX_STR_LEN)
 *         return off;
 *
 *     data->str_lens[idx] = len;
 *     return off + len;
 * } */
fn read_str_var(
    cfg: *mut strobemeta_cfg,
    idx: usize,
    tls_base: *mut c_void,
    value: *mut strobe_value_generic,
    data: *mut strobemeta_payload,
    off: usize,
) -> u64 {
    let str_lens = unsafe { addr_of_mut!((*data).str_lens) as *mut u16 };
    unsafe { *str_lens.add(idx) = 0 };

    let loc = unsafe { &*(addr_of!((*cfg).str_locs) as *const strobe_value_loc).add(idx) };
    let location = calc_location(loc, tls_base);
    if bpf_probe_read_user(
        value as *mut c_void,
        size_of::<strobe_value_generic>() as u32,
        location as *const c_void,
    ) != 0
    {
        return off as u64;
    }

    let payload = unsafe { addr_of_mut!((*data).payload) as *mut u8 };
    let len = bpf_probe_read_user_str(
        unsafe { payload.add(off) } as *mut c_void,
        STROBE_MAX_STR_LEN as u32,
        unsafe { (*value).u.ptr },
    ) as u64;
    /*
     * if bpf_probe_read_user_str returns error (<0), due to casting to
     * unsigned int, it will become big number, so next check is
     * sufficient to check for errors AND prove to BPF verifier, that
     * bpf_probe_read_user_str won't return anything bigger than
     * STROBE_MAX_STR_LEN
     */
    if len > STROBE_MAX_STR_LEN as u64 {
        return off as u64;
    }

    unsafe { *str_lens.add(idx) = len as u16 };
    off as u64 + len
}

/* static uint64_t read_map_var(struct strobemeta_cfg *cfg,
 *                              size_t idx, void *tls_base,
 *                              struct strobe_value_generic *value,
 *                              struct strobemeta_payload *data,
 *                              size_t off)
 * {
 *     struct strobe_map_descr* descr = &data->map_descrs[idx];
 *     struct strobe_map_raw map;
 *     void *location;
 *     uint64_t len;
 *
 *     descr->tag_len = 0; (presume no tag is set)
 *     descr->cnt = -1; (presume no value is set)
 *
 *     location = calc_location(&cfg->map_locs[idx], tls_base);
 *     if (unlikely(bpf_probe_read_user(value, sizeof(struct strobe_value_generic), location)))
 *         return off;
 *
 *     if (unlikely(bpf_probe_read_user(&map, sizeof(struct strobe_map_raw), value->ptr)))
 *         return off;
 *
 *     descr->id = map.id;
 *     descr->cnt = map.cnt;
 *     if (cfg->req_meta_idx == idx) {
 *         data->req_id = map.id;
 *         data->req_meta_valid = 1;
 *     }
 *
 *     len = bpf_probe_read_user_str(&data->payload[off], STROBE_MAX_STR_LEN, map.tag);
 *     if (len <= STROBE_MAX_STR_LEN) {
 *         descr->tag_len = len;
 *         off += len;
 *     }
 *
 *     __pragma_loop_unroll
 *     for (int i = 0; i < STROBE_MAX_MAP_ENTRIES; ++i) {
 *         if (i >= map.cnt)
 *             break;
 *
 *         descr->key_lens[i] = 0;
 *         len = bpf_probe_read_user_str(&data->payload[off], STROBE_MAX_STR_LEN,
 *                                       map.entries[i].key);
 *         if (len <= STROBE_MAX_STR_LEN) {
 *             descr->key_lens[i] = len;
 *             off += len;
 *         }
 *         descr->val_lens[i] = 0;
 *         len = bpf_probe_read_user_str(&data->payload[off], STROBE_MAX_STR_LEN,
 *                                       map.entries[i].val);
 *         if (len <= STROBE_MAX_STR_LEN) {
 *             descr->val_lens[i] = len;
 *             off += len;
 *         }
 *     }
 *
 *     return off;
 * } */
fn read_map_var(
    cfg: *mut strobemeta_cfg,
    idx: usize,
    tls_base: *mut c_void,
    value: *mut strobe_value_generic,
    data: *mut strobemeta_payload,
    off: usize,
) -> u64 {
    let descr = unsafe { (addr_of_mut!((*data).map_descrs) as *mut strobe_map_descr).add(idx) };
    let mut map = MaybeUninit::<strobe_map_raw>::uninit();
    let mut off = off;

    unsafe {
        (*descr).tag_len = 0; /* presume no tag is set */
        (*descr).cnt = -1; /* presume no value is set */
    }

    let loc = unsafe { &*(addr_of!((*cfg).map_locs) as *const strobe_value_loc).add(idx) };
    let location = calc_location(loc, tls_base);
    if bpf_probe_read_user(
        value as *mut c_void,
        size_of::<strobe_value_generic>() as u32,
        location as *const c_void,
    ) != 0
    {
        return off as u64;
    }

    if bpf_probe_read_user(
        map.as_mut_ptr() as *mut c_void,
        size_of::<strobe_map_raw>() as u32,
        unsafe { (*value).u.ptr },
    ) != 0
    {
        return off as u64;
    }
    let map = unsafe { map.assume_init_ref() };

    unsafe {
        (*descr).id = map.id as u64;
        (*descr).cnt = map.cnt as i16;
        if (*cfg).req_meta_idx as u64 == idx as u64 {
            (*data).req_id = map.id;
            (*data).req_meta_valid = 1;
        }
    }

    let payload = unsafe { addr_of_mut!((*data).payload) as *mut u8 };
    let len = bpf_probe_read_user_str(
        unsafe { payload.add(off) } as *mut c_void,
        STROBE_MAX_STR_LEN as u32,
        map.tag as *const c_void,
    ) as u64;
    if len <= STROBE_MAX_STR_LEN as u64 {
        unsafe { (*descr).tag_len = len as i16 };
        off += len as usize;
    }

    let key_lens = unsafe { addr_of_mut!((*descr).key_lens) as *mut u16 };
    let val_lens = unsafe { addr_of_mut!((*descr).val_lens) as *mut u16 };
    let entries = addr_of!(map.entries) as *const strobe_map_entry;

    // `__pragma_loop_unroll` has no Rust spelling, and the plain C keeps it:
    // the C object has the twenty iterations in a row. The body below is the
    // C loop body, stamped out once per `i`, with the C's `break`.
    'entries: {
        macro_rules! map_entry {
            ($i:expr) => {{
                let i: i32 = $i;
                if i as i64 >= map.cnt {
                    break 'entries;
                }

                unsafe { *key_lens.add(i as usize) = 0 };
                let len = bpf_probe_read_user_str(
                    unsafe { payload.add(off) } as *mut c_void,
                    STROBE_MAX_STR_LEN as u32,
                    unsafe { (*entries.add(i as usize)).key } as *const c_void,
                ) as u64;
                if len <= STROBE_MAX_STR_LEN as u64 {
                    unsafe { *key_lens.add(i as usize) = len as u16 };
                    off += len as usize;
                }
                unsafe { *val_lens.add(i as usize) = 0 };
                let len = bpf_probe_read_user_str(
                    unsafe { payload.add(off) } as *mut c_void,
                    STROBE_MAX_STR_LEN as u32,
                    unsafe { (*entries.add(i as usize)).val } as *const c_void,
                ) as u64;
                if len <= STROBE_MAX_STR_LEN as u64 {
                    unsafe { *val_lens.add(i as usize) = len as u16 };
                    off += len as usize;
                }
            }};
        }

        map_entry!(0);
        map_entry!(1);
        map_entry!(2);
        map_entry!(3);
        map_entry!(4);
        map_entry!(5);
        map_entry!(6);
        map_entry!(7);
        map_entry!(8);
        map_entry!(9);
        map_entry!(10);
        map_entry!(11);
        map_entry!(12);
        map_entry!(13);
        map_entry!(14);
        map_entry!(15);
        map_entry!(16);
        map_entry!(17);
        map_entry!(18);
        map_entry!(19);
        const _: () = assert!(STROBE_MAX_MAP_ENTRIES == 20);
    }

    off as u64
}

// The C callback is `int (__u64 index, struct read_var_ctx *)`; bpf_loop()'s
// binding takes the kernel's `long (u64, void *)`.
#[inline(always)]
fn loop_cb(
    f: extern "C" fn(u64, *mut read_var_ctx) -> i32,
) -> extern "C" fn(u64, *mut read_var_ctx) -> i64 {
    unsafe { core::mem::transmute(f) }
}

/*
 * read_strobe_meta returns NULL, if no metadata was read; otherwise returns
 * pointer to *right after* payload ends
 */
/* static void *read_strobe_meta(struct task_struct *task,
 *                               struct strobemeta_payload *data) */
fn read_strobe_meta(task: *mut c_void, data: *mut strobemeta_payload) -> *mut c_void {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let mut value = strobe_value_generic {
        header: strobe_value_header { len: 0, _reserved: [0; 6] },
        u: strobe_value_union { val: 0 },
    };

    let cfg = bpf_map_lookup_elem(&strobemeta_cfgs, &pid) as *mut strobemeta_cfg;
    if cfg.is_null() {
        return null_mut();
    }

    unsafe {
        (*data).int_vals_set_mask = 0;
        (*data).req_meta_valid = 0;
    }
    /*
     * we don't have struct task_struct definition, it should be:
     * tls_base = (void *)task->thread.fsbase;
     */
    let tls_base = task;

    let mut ctx = read_var_ctx {
        data,
        tls_base,
        cfg,
        payload_off: 0,
        value: addr_of_mut!(value) as *mut c_void,
        r#type: READ_INT_VAR,
    };

    ctx.r#type = READ_INT_VAR;
    let err = bpf_loop(STROBE_MAX_INTS as u32, loop_cb(read_var_callback), addr_of_mut!(ctx), 0) as i32;
    if err != STROBE_MAX_INTS as i32 {
        return null_mut();
    }

    ctx.r#type = READ_STR_VAR;
    let err = bpf_loop(STROBE_MAX_STRS as u32, loop_cb(read_var_callback), addr_of_mut!(ctx), 0) as i32;
    if err != STROBE_MAX_STRS as i32 {
        return null_mut();
    }

    ctx.r#type = READ_MAP_VAR;
    let err = bpf_loop(STROBE_MAX_MAPS as u32, loop_cb(read_var_callback), addr_of_mut!(ctx), 0) as i32;
    if err != STROBE_MAX_MAPS as i32 {
        return null_mut();
    }

    let mut payload_off = ctx.payload_off;
    /* this should not really happen, here only to satisfy verifier */
    if payload_off > STROBE_MAX_PAYLOAD as u64 {
        payload_off = STROBE_MAX_PAYLOAD as u64;
    }

    /*
     * return pointer right after end of payload, so it's possible to
     * calculate exact amount of useful data that needs to be sent
     */
    unsafe { (addr_of_mut!((*data).payload) as *mut u8).add(payload_off as usize) as *mut c_void }
}

// HAND: read_var_callback -- translate the C below (see the file comment)
//   static int read_var_callback(__u64 index, struct read_var_ctx *ctx)
//   {
//       switch (ctx->type) {
//       case READ_INT_VAR:
//           if (index >= STROBE_MAX_INTS)
//               return 1;
//           read_int_var(ctx->cfg, index, ctx->tls_base, ctx->value, ctx->data);
//           break;
//       case READ_MAP_VAR:
//           if (index >= STROBE_MAX_MAPS)
//               return 1;
//           if (ctx->payload_off > sizeof(ctx->data->payload) - READ_MAP_VAR_PAYLOAD_CAP)
//               return 1;
//           ctx->payload_off = read_map_var(ctx->cfg, index, ctx->tls_base,
//                           ctx->value, ctx->data, ctx->payload_off);
//           break;
//       case READ_STR_VAR:
//           if (index >= STROBE_MAX_STRS)
//               return 1;
//           if (ctx->payload_off > sizeof(ctx->data->payload) - STROBE_MAX_STR_LEN)
//               return 1;
//           ctx->payload_off = read_str_var(ctx->cfg, index, ctx->tls_base,
//                           ctx->value, ctx->data, ctx->payload_off);
//           break;
//       }
//       return 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn read_var_callback(index: u64, ctx: *mut read_var_ctx) -> i32 {
    unsafe {
        match (*ctx).r#type {
            READ_INT_VAR => {
                if index >= STROBE_MAX_INTS as u64 {
                    return 1;
                }
                read_int_var(
                    (*ctx).cfg,
                    index as usize,
                    (*ctx).tls_base,
                    (*ctx).value as *mut strobe_value_generic,
                    (*ctx).data,
                );
            }
            READ_MAP_VAR => {
                if index >= STROBE_MAX_MAPS as u64 {
                    return 1;
                }
                if (*ctx).payload_off > (STROBE_MAX_PAYLOAD - READ_MAP_VAR_PAYLOAD_CAP) as u64 {
                    return 1;
                }
                (*ctx).payload_off = read_map_var(
                    (*ctx).cfg,
                    index as usize,
                    (*ctx).tls_base,
                    (*ctx).value as *mut strobe_value_generic,
                    (*ctx).data,
                    (*ctx).payload_off as usize,
                );
            }
            READ_STR_VAR => {
                if index >= STROBE_MAX_STRS as u64 {
                    return 1;
                }
                if (*ctx).payload_off > (STROBE_MAX_PAYLOAD - STROBE_MAX_STR_LEN) as u64 {
                    return 1;
                }
                (*ctx).payload_off = read_str_var(
                    (*ctx).cfg,
                    index as usize,
                    (*ctx).tls_base,
                    (*ctx).value as *mut strobe_value_generic,
                    (*ctx).data,
                    (*ctx).payload_off as usize,
                );
            }
            _ => {}
        }
    }
    0
}

// HAND: on_event -- translate the C below (see the file comment)
//   SEC("raw_tracepoint/kfree_skb")
//   __success
//   int on_event(struct pt_regs *ctx) {
//       pid_t pid =  bpf_get_current_pid_tgid() >> 32;
//       struct strobelight_bpf_sample* sample;
//       struct task_struct *task;
//       uint32_t zero = 0;
//       uint64_t ktime_ns;
//       void *sample_end;
//
//       sample = bpf_map_lookup_elem(&sample_heap, &zero);
//       if (!sample)
//           return 0; /* this will never happen */
//
//       sample->pid = pid;
//       bpf_get_current_comm(&sample->comm, TASK_COMM_LEN);
//       ktime_ns = bpf_ktime_get_ns();
//       sample->ktime = ktime_ns;
//
//       task = (struct task_struct *)bpf_get_current_task();
//       sample_end = read_strobe_meta(task, &sample->metadata);
//       sample->has_meta = sample_end != NULL;
//       sample_end = sample_end ? : &sample->metadata;
//
//       if ((ktime_ns >> STACK_TABLE_EPOCH_SHIFT) & 1) {
//           sample->kernel_stack_id = bpf_get_stackid(ctx, &stacks_1, 0);
//           sample->user_stack_id = bpf_get_stackid(ctx, &stacks_1, BPF_F_USER_STACK);
//       } else {
//           sample->kernel_stack_id = bpf_get_stackid(ctx, &stacks_0, 0);
//           sample->user_stack_id = bpf_get_stackid(ctx, &stacks_0, BPF_F_USER_STACK);
//       }
//
//       uint64_t sample_size = sample_end - (void *)sample;
//       /* should always be true */
//       if (sample_size < sizeof(struct strobelight_bpf_sample))
//           bpf_perf_event_output(ctx, &samples, 0, sample, 1 + sample_size);
//       return 0;
//   }
#[link_section = "raw_tracepoint/kfree_skb"]
#[no_mangle]
extern "C" fn on_event(ctx: *mut c_void) -> i32 {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let zero: u32 = 0;

    let sample = bpf_map_lookup_elem(&sample_heap, &zero) as *mut strobelight_bpf_sample;
    if sample.is_null() {
        return 0; /* this will never happen */
    }

    unsafe { (*sample).pid = pid };
    bpf_get_current_comm(unsafe { addr_of_mut!((*sample).comm) } as *mut c_void, TASK_COMM_LEN as u32);
    let ktime_ns = bpf_ktime_get_ns();
    unsafe { (*sample).ktime = ktime_ns };

    let task = bpf_get_current_task() as *mut c_void;
    let metadata = unsafe { addr_of_mut!((*sample).metadata) };
    let sample_end = read_strobe_meta(task, metadata);
    unsafe { (*sample).has_meta = i32::from(!sample_end.is_null()) };
    let sample_end = if sample_end.is_null() { metadata as *mut c_void } else { sample_end };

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

    let sample_size = (sample_end as u64).wrapping_sub(sample as u64);
    /* should always be true */
    if sample_size < size_of::<strobelight_bpf_sample>() as u64 {
        bpf_perf_event_output(ctx, &samples, 0, unsafe { &*sample }, 1 + sample_size);
    }
    0
}
