// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_uprobe_write_ctx.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_uprobe_write_ctx` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: write_ax write_r15 write_di write_ip write_sp write_ax_u32 write_orig_ax write_cs write_cs_u32 write_flags write_ss read_flags kprobe_write_flags

use bpf_rs_core::{bpf_object, test_tags};

test_tags! {
    write_ax:
        __description("uprobe: write ctx->ax"),
        __success;
    write_r15:
        __description("uprobe: write ctx->r15"),
        __success;
    write_di:
        __description("uprobe: write ctx->di"),
        __success;
    write_ip:
        __description("uprobe: write ctx->ip"),
        __success;
    write_sp:
        __description("uprobe: write ctx->sp"),
        __success;
    write_ax_u32:
        __description("uprobe: write lower half of ctx->ax"),
        __success;
    write_orig_ax:
        __description("uprobe: write ctx->orig_ax"),
        __failure,
        __msg("invalid bpf_context access");
    write_cs:
        __description("uprobe: write ctx->cs"),
        __failure,
        __msg("invalid bpf_context access");
    write_cs_u32:
        __description("uprobe: write lower half of ctx->cs"),
        __failure,
        __msg("invalid bpf_context access");
    write_flags:
        __description("uprobe: write ctx->flags"),
        __failure,
        __msg("invalid bpf_context access");
    write_ss:
        __description("uprobe: write ctx->ss"),
        __failure,
        __msg("invalid bpf_context access");
    read_flags:
        __description("uprobe: read ctx->flags"),
        __success;
    kprobe_write_flags:
        __description("kprobe: write ctx->flags"),
        __failure,
        __msg("invalid bpf_context access");
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_ax
extern "C" fn write_ax() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u64 *)(r1 + 80) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_r15
extern "C" fn write_r15() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u64 *)(r1 + 0) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_di
extern "C" fn write_di() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u64 *)(r1 + 112) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_ip
extern "C" fn write_ip() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u64 *)(r1 + 128) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_sp
extern "C" fn write_sp() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u64 *)(r1 + 152) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_ax_u32
extern "C" fn write_ax_u32() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u32 *)(r1 + 80) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_orig_ax
extern "C" fn write_orig_ax() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u64 *)(r1 + 120) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_cs
extern "C" fn write_cs() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u64 *)(r1 + 136) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_cs_u32
extern "C" fn write_cs_u32() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u32 *)(r1 + 136) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_flags
extern "C" fn write_flags() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u64 *)(r1 + 144) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_ss
extern "C" fn write_ss() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u64 *)(r1 + 160) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "uprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: read_flags
extern "C" fn read_flags() {
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r1 + 144);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "kprobe"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: kprobe_write_flags
extern "C" fn kprobe_write_flags() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u64 *)(r1 + 144) = r2;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

bpf_object!("GPL");
