// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Idiomatic variant of progs/user_ringbuf_success.rs (TRANSLATING.md
// "Idiomatic variants"), same C program:
// tools/testing/selftests/bpf/progs/user_ringbuf_success.c.
//
// What replaced what:
// - The C's `enum test_msg_op` tag plus anonymous operand union (and the
//   first version's `u32` constants matched against `msg_op` with a union
//   field read in every arm) is `enum Msg { Inc64(i64), Inc32(i32),
//   Mul64(i64), Mul32(i32) }`: the operation and its operand travel
//   together, so an arm can no longer read the wrong union member.
// - `handle_sample_msg`'s switch is `Msg::try_from(&TestMsg)` (a checked
//   decode of the user-written tag; an unknown tag is `Err(tag)`) followed
//   by `match` on the result; the arithmetic is one `Msg::apply`.
// - `publish_next_kern_msg`'s switch is `Msg::for_index(index)` (an
//   `Option`, `None` for the C's unreachable `default:`), the wire struct
//   is written by one `Msg::encode`, and `expected_user_mutated` is updated
//   by the same `Msg::apply` the reader uses on `kern_mutated`.
//
// What stayed C-shaped, and why:
// - `TestMsg` (u32 tag + operand union) is the wire layout user space
//   writes into the user ring buffer and reads from the kernel ring buffer;
//   no `#[repr(u32)]` enum is laid over those bytes, since a tag outside
//   0..=3 written by user space would be undefined behaviour. Reading a
//   union member is the decode's one `unsafe`.
// - The globals keep their C names, types and sections (the consumer reads
//   and writes them through the skeleton), hence `static mut` and their
//   `unsafe` accesses. The maps, the three fentry programs and the four
//   callbacks (record_sample, read_protocol_msg, publish_next_kern_msg,
//   do_nothing_cb) are those of the first version; record_sample,
//   do_nothing_cb and the three program bodies are unchanged from it.
// - The unknown-op path (printk "Unrecognized op %d" + `err = 2`) and the
//   reserve-then-discard `err = 5` path stay, as in the C.
//
// What the original tested that this variant does not:
// - The decode copies the operand union out of the sample once, before
//   dispatching on the tag (one read of user-written memory). rustc/LLVM
//   lower that copy to two 32-bit loads at +8 and +12, hoisted above the
//   tag compare, and rebuild the i64 with shift/or; the C and the first
//   version load the operand inside each arm (one 64-bit load, or one
//   32-bit load + sign extension). So the per-arm narrow/wide loads from
//   the dynptr slice are no longer exercised; the loads stay within the
//   16 bytes bpf_dynptr_data() returned.
// - Otherwise nothing that was checked: same programs, sections, callbacks
//   (handle_sample_msg, publish_kern_messages and is_test_process are
//   inlined in the C object, the first version and here alike), same
//   helper call sites, same BTF VARs/FUNCs/DATASECs. In the publish path
//   the operand is stored before the tag (the C object stores the tag
//   first; the source order in both is operand first, the order in the
//   object is the compiler's in each case).

use core::ffi::c_void;

use bpf_rs_core::helpers::{
    bpf_dynptr_data, bpf_dynptr_read, bpf_get_current_pid_tgid, bpf_loop, bpf_ringbuf_discard,
    bpf_ringbuf_reserve, bpf_ringbuf_submit, bpf_trace_printk, bpf_user_ringbuf_drain,
    sync_fetch_and_add_u32,
};

// The C source logs on every one of these error branches. The trace log is
// an observable, so a dropped call is a divergence even though the
// userspace test only reads `err` (see TRANSLATING.md, printk-count).
macro_rules! printk {
    ($lit:literal $(, $arg:expr)*) => {{
        static FMT: &[u8] = $lit;
        bpf_trace_printk(
            FMT.as_ptr() as *const c_void,
            FMT.len() as u32,
            printk!(@arg 0 $(, $arg)*),
            printk!(@arg 1 $(, $arg)*),
            0,
        )
    }};
    (@arg $n:tt) => { 0u64 };
    (@arg 0, $a:expr) => { $a as u64 };
    (@arg 1, $a:expr) => { 0u64 };
    (@arg 0, $a:expr, $b:expr) => { $a as u64 };
    (@arg 1, $a:expr, $b:expr) => { $b as u64 };
}
use bpf_rs_core::{bpf_map, bpf_object};

bpf_map! {
    user_ringbuf {
        r#type: *const [i32; 31], // BPF_MAP_TYPE_USER_RINGBUF
    }
}

bpf_map! {
    kernel_ringbuf {
        r#type: *const [i32; 27], // BPF_MAP_TYPE_RINGBUF
    }
}

/* inputs */
#[no_mangle]
static mut pid: i32 = 0;
#[no_mangle]
static mut err: i32 = 0;
#[no_mangle]
static mut val: i32 = 0;

#[no_mangle]
static mut read: i32 = 0;

/* Counter used for end-to-end protocol test */
#[no_mangle]
static mut kern_mutated: u64 = 0;
#[no_mangle]
static mut user_mutated: u64 = 0;
#[no_mangle]
static mut expected_user_mutated: u64 = 0;

const TEST_OP_64: i32 = 4;
const TEST_OP_32: i32 = 2;

// enum test_msg_op, as it appears on the wire.
const TEST_MSG_OP_INC64: u32 = 0;
const TEST_MSG_OP_INC32: u32 = 1;
const TEST_MSG_OP_MUL64: u32 = 2;
const TEST_MSG_OP_MUL32: u32 = 3;
const TEST_MSG_OP_NUM_OPS: u32 = 4;

/// The operand union of `struct test_msg`.
#[repr(C)]
#[derive(Clone, Copy)]
union TestMsgOperand {
    operand_64: i64,
    operand_32: i32,
}

/// `struct test_msg` as user space and the kernel ring buffer hold it.
#[repr(C)]
#[derive(Clone, Copy)]
struct TestMsg {
    msg_op: u32,
    operand: TestMsgOperand,
}

/// One protocol message: the operation with its operand.
#[derive(Clone, Copy)]
enum Msg {
    Inc64(i64),
    Inc32(i32),
    Mul64(i64),
    Mul32(i32),
}

impl TryFrom<&TestMsg> for Msg {
    /// The unrecognized `msg_op`.
    type Error = u32;

    fn try_from(wire: &TestMsg) -> Result<Self, u32> {
        // SAFETY: both union members are plain integers, every bit pattern
        // is valid for either.
        let operand = wire.operand;
        unsafe {
            match wire.msg_op {
                TEST_MSG_OP_INC64 => Ok(Msg::Inc64(operand.operand_64)),
                TEST_MSG_OP_INC32 => Ok(Msg::Inc32(operand.operand_32)),
                TEST_MSG_OP_MUL64 => Ok(Msg::Mul64(operand.operand_64)),
                TEST_MSG_OP_MUL32 => Ok(Msg::Mul32(operand.operand_32)),
                op => Err(op),
            }
        }
    }
}

impl Msg {
    /// The message the kernel publishes as the `index`-th one.
    fn for_index(index: u32) -> Option<Msg> {
        match index % TEST_MSG_OP_NUM_OPS {
            TEST_MSG_OP_INC64 => Some(Msg::Inc64(TEST_OP_64 as i64)),
            TEST_MSG_OP_INC32 => Some(Msg::Inc32(TEST_OP_32)),
            TEST_MSG_OP_MUL64 => Some(Msg::Mul64(TEST_OP_64 as i64)),
            TEST_MSG_OP_MUL32 => Some(Msg::Mul32(TEST_OP_32)),
            _ => None,
        }
    }

    /// The wire form of the message.
    fn encode(self) -> TestMsg {
        let (msg_op, operand) = match self {
            Msg::Inc64(v) => (TEST_MSG_OP_INC64, TestMsgOperand { operand_64: v }),
            Msg::Inc32(v) => (TEST_MSG_OP_INC32, TestMsgOperand { operand_32: v }),
            Msg::Mul64(v) => (TEST_MSG_OP_MUL64, TestMsgOperand { operand_64: v }),
            Msg::Mul32(v) => (TEST_MSG_OP_MUL32, TestMsgOperand { operand_32: v }),
        };
        TestMsg { msg_op, operand }
    }

    /// The counter after applying the message to it (C u64 arithmetic,
    /// signed operands sign-extended).
    fn apply(self, acc: u64) -> u64 {
        match self {
            Msg::Inc64(v) => acc.wrapping_add(v as u64),
            Msg::Inc32(v) => acc.wrapping_add(v as u64),
            Msg::Mul64(v) => acc.wrapping_mul(v as u64),
            Msg::Mul32(v) => acc.wrapping_mul(v as u64),
        }
    }
}

#[repr(C)]
struct Sample {
    pid: i32,
    seq: i32,
    value: i64,
    comm: [u8; 16],
}

fn is_test_process() -> bool {
    let cur_pid = (bpf_get_current_pid_tgid() >> 32) as i32;
    cur_pid == unsafe { pid }
}

static mut RECORD_SAMPLE_NUM_CALLS: i32 = 0;

extern "C" fn record_sample(dynptr: *mut c_void, _context: *mut c_void) -> i64 {
    let n = unsafe { RECORD_SAMPLE_NUM_CALLS };
    unsafe { RECORD_SAMPLE_NUM_CALLS = n.wrapping_add(1) };

    if n % 2 == 0 {
        let mut stack_sample = Sample {
            pid: 0,
            seq: 0,
            value: 0,
            comm: [0; 16],
        };
        let status = bpf_dynptr_read(
            &mut stack_sample as *mut Sample as *mut c_void,
            core::mem::size_of::<Sample>() as u64,
            dynptr as *const c_void,
            0,
            0,
        );
        if status != 0 {
            printk!(b"bpf_dynptr_read() failed: %d\n\0", status);
            unsafe { err = 1 };
            return 1;
        }
    } else {
        let sample = bpf_dynptr_data(
            dynptr as *const c_void,
            0,
            core::mem::size_of::<Sample>() as u64,
        );
        if sample.is_null() {
            printk!(b"Unexpectedly failed to get sample\n\0");
            unsafe { err = 2 };
            return 1;
        }
    }

    sync_fetch_and_add_u32(core::ptr::addr_of_mut!(read) as *mut u32, 1);
    0
}

fn handle_sample_msg(wire: &TestMsg) {
    match Msg::try_from(wire) {
        Ok(msg) => unsafe { kern_mutated = msg.apply(kern_mutated) },
        Err(op) => {
            printk!(b"Unrecognized op %d\n\0", op);
            unsafe { err = 2 };
        }
    }
}

extern "C" fn read_protocol_msg(dynptr: *mut c_void, _context: *mut c_void) -> i64 {
    let msg = bpf_dynptr_data(
        dynptr as *const c_void,
        0,
        core::mem::size_of::<TestMsg>() as u64,
    ) as *const TestMsg;
    // SAFETY: a non-null bpf_dynptr_data() result covers size_of::<TestMsg>()
    // bytes of the sample.
    let Some(msg) = (unsafe { msg.as_ref() }) else {
        unsafe { err = 1 };
        printk!(b"Unexpectedly failed to get msg\n\0");
        return 0;
    };

    handle_sample_msg(msg);

    0
}

extern "C" fn publish_next_kern_msg(index: u64, _context: *mut c_void) -> i64 {
    let rec =
        bpf_ringbuf_reserve(&kernel_ringbuf, core::mem::size_of::<TestMsg>() as u64, 0) as *mut TestMsg;
    if rec.is_null() {
        unsafe { err = 4 };
        return 1;
    }

    let Some(msg) = Msg::for_index(index as u32) else {
        bpf_ringbuf_discard(rec as *mut c_void, 0);
        unsafe { err = 5 };
        return 1;
    };
    // SAFETY: `rec` is a non-null reservation of size_of::<TestMsg>() bytes.
    unsafe {
        rec.write(msg.encode());
        expected_user_mutated = msg.apply(expected_user_mutated);
    }

    bpf_ringbuf_submit(rec as *mut c_void, 0);

    0
}

fn publish_kern_messages() {
    if unsafe { expected_user_mutated != user_mutated } {
        unsafe {
            printk!(b"%lu != %lu\n\0", expected_user_mutated, user_mutated);
            err = 3;
        }
        return;
    }

    bpf_loop(8, publish_next_kern_msg, core::ptr::null_mut(), 0);
}

#[link_section = "fentry/__x64_sys_prctl"]
#[no_mangle]
extern "C" fn test_user_ringbuf_protocol(_ctx: *const c_void) -> i32 {
    if !is_test_process() {
        return 0;
    }

    let status = bpf_user_ringbuf_drain(&user_ringbuf, read_protocol_msg, core::ptr::null_mut(), 0);
    if status < 0 {
        printk!(b"Drain returned: %ld\n\0", status);
        unsafe { err = 1 };
        return 0;
    }

    publish_kern_messages();

    0
}

#[link_section = "fentry/__x64_sys_getpgid"]
#[no_mangle]
extern "C" fn test_user_ringbuf(_ctx: *const c_void) -> i32 {
    if !is_test_process() {
        return 0;
    }

    let status = bpf_user_ringbuf_drain(&user_ringbuf, record_sample, core::ptr::null_mut(), 0);
    unsafe { err = status as i32 };

    0
}

extern "C" fn do_nothing_cb(_dynptr: *mut c_void, _context: *mut c_void) -> i64 {
    sync_fetch_and_add_u32(core::ptr::addr_of_mut!(read) as *mut u32, 1);
    0
}

#[link_section = "fentry/__x64_sys_prlimit64"]
#[no_mangle]
extern "C" fn test_user_ringbuf_epoll(_ctx: *const c_void) -> i32 {
    if !is_test_process() {
        return 0;
    }

    let num_samples = bpf_user_ringbuf_drain(&user_ringbuf, do_nothing_cb, core::ptr::null_mut(), 0);
    if num_samples <= 0 {
        unsafe { err = 1 };
    }

    0
}

bpf_object!("GPL");
