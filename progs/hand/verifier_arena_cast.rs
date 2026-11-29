// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_arena_cast.c, translated
// by hand; include!d by the generated progs/verifier_arena_cast.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_get_current_task_btf;
use btf_macros::btf;

// The C reads two members of vmlinux.h's task_struct; only those two are
// declared here, each access is a CO-RE field relocation.
#[btf]
struct task_struct {
    group_leader: *mut task_struct,
    stack: *mut (),
}

// #define CAST_R6(p): r6 = addr_space_cast(p, 0, 1)
//   asm volatile (
//   "r1 = %[ptr];"
//   ".8byte %[cast_r6_r1];"
//   "r1 = %[arena] ll;"
//   :
//   : [ptr]"r"(p),
//     __imm_addr(arena),
//     __imm_insn(cast_r6_r1, CAST_KERN(BPF_REG_6, BPF_REG_1))
//   : "r1", "r6")
macro_rules! cast_r6 {
    ($p:expr) => {
        core::arch::asm!(
            "r1 = {ptr}",
            // BPF_ALU64 | BPF_MOV | BPF_X, dst r6, src r1, off 1, imm 1
            ".8byte 4295038655",
            "r1 = {arena} ll",
            ptr = in(reg) $p,
            arena = sym arena,
            out("r1") _,
            out("r6") _,
            options(nostack),
        )
    };
}

// HAND: __kfunc_btf_root -- translate the C below (see the file comment)
//   /* BTF FUNC records are not generated for kfuncs referenced from inline assembly */
//   void __kfunc_btf_root(void)
//   {
//       bpf_task_release(bpf_task_acquire(0));
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn __kfunc_btf_root() {
    unsafe {
        bpf_task_release(bpf_task_acquire(core::ptr::null_mut()));
    }
}

// HAND: untrusted_btf_id -- translate the C below (see the file comment)
//   /* the prog can sleep: what it reads from task_struct outside of an RCU section is untrusted */
//   SEC("syscall")
//   __description("arena cast: an untrusted pointer to task_struct, it's a move")
//   __success __log_level(2)
//   __msg("R6=untrusted_ptr_task_struct()")
//   __xlated("r6 = r1")
//   int untrusted_btf_id(void *ctx)
//   {
//       CAST_R6(bpf_get_current_task_btf()->group_leader);
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn untrusted_btf_id(_ctx: *mut c_void) -> i32 {
    let task = bpf_get_current_task_btf::<task_struct>();
    unsafe {
        cast_r6!(*(&*task).group_leader().get().unwrap());
    }
    0
}

// HAND: untrusted_mem -- translate the C below (see the file comment)
//   SEC("syscall")
//   __description("arena cast: an untrusted pointer to kernel memory, it's a move")
//   __success __log_level(2)
//   __msg("R6=rdonly_untrusted_mem(sz=0)")
//   __xlated("r6 = r1")
//   int untrusted_mem(void *ctx)
//   {
//       CAST_R6(bpf_get_current_task_btf()->stack);
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn untrusted_mem(_ctx: *mut c_void) -> i32 {
    let task = bpf_get_current_task_btf::<task_struct>();
    unsafe {
        cast_r6!(*(&*task).stack().get().unwrap());
    }
    0
}
