// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_ptr_off.c, translated
// by hand; include!d by the generated progs/verifier_ptr_off.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_get_current_task, bpf_skb_load_bytes};
use bpf_rs_core::vload;
use btf_macros::btf;

#[btf]
struct task_struct {
    pid: i32,
    tgid: i32,
}

#[btf]
struct sk_buff {
    len: u32,
    data_len: u32,
}

// bpf_core_cast(p, struct task_struct) is
// (struct task_struct *)bpf_rdonly_cast(p, bpf_core_type_id_kernel(struct task_struct))
// BTF_TYPE_ID: tid_task_struct struct task_struct
extern "C" {
    fn tid_task_struct() -> u64;
}

// HAND: size_of_two -- translate the C below (see the file comment)
//   /* What is at a known offset of a read-only map is known */
//   SEC("tc")
//   __description("offset of a pointer: one of two elements of a read-only map")
//   __success
//   int size_of_two(struct __sk_buff *skb)
//   {
//       char buf[32];
//
//       return bpf_skb_load_bytes(skb, 0, buf, (skb->mark ? &cfgs[0] : &cfgs[1])->size);
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn size_of_two(skb: *mut __sk_buff) -> i32 {
    // char buf[32];
    let mut buf = core::mem::MaybeUninit::<[u8; 32]>::uninit();

    unsafe {
        // cfgs is `const volatile`: one of two addresses, then one load
        let cfg: *const __anon_type493 = if vload!((*skb).mark) != 0 { &cfgs[0] } else { &cfgs[1] };
        let size = core::ptr::read_volatile(core::ptr::addr_of!((*cfg).size));
        bpf_skb_load_bytes(skb as *const c_void, 0, buf.as_mut_ptr() as *mut c_void, size as u32) as i32
    }
}

// HAND: field_behind_core_cast -- translate the C below (see the file comment)
//   /* The prototypes of the two kfuncs say void *. The verifier makes a pointer to a struct of it. */
//   SEC("tc")
//   __description("offset of a pointer: one of two fields behind bpf_core_cast()")
//   __success
//   int field_behind_core_cast(struct __sk_buff *skb)
//   {
//       struct task_struct *task = bpf_core_cast((void *)bpf_get_current_task(), struct task_struct);
//
//       return skb->mark ? task->pid : task->tgid;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn field_behind_core_cast(skb: *mut __sk_buff) -> i32 {
    unsafe {
        let task = bpf_rdonly_cast(bpf_get_current_task() as *mut c_void, tid_task_struct() as u32) as *const task_struct;

        // Both field addresses first, then the choice, then one load: two
        // accesses in two branches get merged by rustc into one access with
        // a chosen path before the CO-RE lowering, which then has no field
        // to name.
        let pid: *const i32 = (&*task).pid().get().unwrap();
        let tgid: *const i32 = (&*task).tgid().get().unwrap();

        *(if vload!((*skb).mark) != 0 { pid } else { tgid })
    }
}

// HAND: field_behind_kern_ctx -- translate the C below (see the file comment)
//   SEC("tc")
//   __description("offset of a pointer: one of two fields behind bpf_cast_to_kern_ctx()")
//   __success
//   int field_behind_kern_ctx(struct __sk_buff *ctx)
//   {
//       struct sk_buff *skb = bpf_cast_to_kern_ctx(ctx);
//
//       return ctx->mark ? skb->len : skb->data_len;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn field_behind_kern_ctx(ctx: *mut __sk_buff) -> i32 {
    unsafe {
        let skb = bpf_cast_to_kern_ctx(ctx as *mut c_void) as *const sk_buff;

        // as in field_behind_core_cast: addresses, choice, one load
        let len: *const u32 = (&*skb).len().get().unwrap();
        let data_len: *const u32 = (&*skb).data_len().get().unwrap();

        *(if vload!((*ctx).mark) != 0 { len } else { data_len }) as i32
    }
}
