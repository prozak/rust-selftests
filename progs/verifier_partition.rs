// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/verifier_partition.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_partition.rs
// (include!d below): global_no_error, read_u64, part_of_dynptr, index_from_bpf_for, index_from_bpf_for_bad.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_partition` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: suspect_first_loop suspect_first_loop_bad join_first join_first_bad peeled_apart loops_after_bulk many_loops inner_loop_only outer_loop_only loop_disjoint_apart loop_disjoint_apart_bad linear_at_first linear_at_first_bad address_is_unproven cut_range_on_path cut_range_in_pass cut_range_bad cut_range_at_header cut_range_at_header_bad __kfunc_btf_root pass_with_error_ends first_error_has_no_suspect log_of_failing_path large_frame error_after_pass loop_disjoint_apart_after_peel loop_disjoint_apart_after_move counter_of_two_entries counter_of_two_entries_bad leftover_of_inner_loop load_at_r2 call_in_peeled_trips deep_failing_path global_no_error deep_failing_path_global peel_more_after_prune peel_more_after_prune_bad read_u64 same same_too returns_late late_state_of_a_trip threshold_of_truncated_distance threshold_of_truncated_distance_bad second_choice second_choice_bad peel_more_after_undo peel_more_after_undo_bad long_block_before_loop store_number part_of_two_types all_of_two_types bytes_of_pointer part_of_pointer_is_unknown part_of_null_pointer part_of_reference_released part_of_reference_leaked part_of_dynptr helper_writes_around_zero helper_writes_over_zero helper_writes_up_to_zero write_around_ptr write_over_ptr write_up_to_ptr write_rest_over_ptr load_one_of_two_ptrs load_one_of_two_ptrs_bad load_ptr_or_number index_follows_slot index_follows_slot_bad index_with_gap index_with_gap_bad word_stays_number size_stays_number atomic_through_ptr index_from_bpf_for index_from_bpf_for_bad below_2k other_below_2k load_if_r1_is_small callee_tests_arg callee_tests_smaller_arg callee_tests_other_arg callee_returns_arg args_are_equal args_differ t1 t2 t3 t4 t5 t6 t7 t8 t9 t10 t11 t12 t13 t14 t15 t16 t17 t18 t19 t20 later_deps_add_no_calls store_keeps_slot_between store_forgets_slot read_up_to_8_bytes helper_keeps_slot_of_caller helper_forgets_slot_of_caller made_up_ptr_needs_no_fork

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    suspect_first_loop:
        __description("suspect: the loop that made data_deps imprecise, not the last one"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,4} }}insns");
    suspect_first_loop_bad:
        __description("suspect: the sum is too large"),
        __failure,
        __msg("invalid access to map value, value_size=2048 off=2080 size=1");
    join_first:
        __description("peel: states that start a trip are joined"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    join_first_bad:
        __description("peel: states that start a trip are joined, one trip too many"),
        __failure,
        __msg("invalid access to map value, value_size=2048 off=2049 size=1");
    peeled_apart:
        __description("peeled_apart: the join of a trip is imprecise"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    loops_after_bulk:
        __description("suspect: four loops are peeled in one pass"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    many_loops:
        __description("suspect: many loops are widened and peeled"),
        __success;
    inner_loop_only:
        __description("peel: the outer loop does not use up the budget of the inner loop"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,6} }}insns");
    outer_loop_only:
        __description("peel: the inner loop does not use up the budget of the outer loop"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,6} }}insns");
    loop_disjoint_apart:
        __description("loop_disjoint_apart: data_deps have a few values in the leftover"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    loop_disjoint_apart_bad:
        __description("loop_disjoint_apart: one value too many"),
        __failure,
        __msg("invalid access to map value, value_size=2048 off=2048");
    linear_at_first:
        __description("loop_disjoint_apart: an xreg is linear only in the first trips"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,4} }}insns");
    linear_at_first_bad:
        __description("loop_disjoint_apart: linear at first, one value too many"),
        __failure,
        __msg("invalid access to map value, value_size=2048 off=2048");
    address_is_unproven:
        __description("deps: an access that is unproven because of its address"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    cut_range_on_path:
        __description("failing_path: a jump cuts a range in two, the loop needs many trips"),
        __success;
    cut_range_in_pass:
        __description("a jump cuts a range in two in a pass"),
        __success;
    cut_range_bad:
        __description("a jump cuts a range in two, the negative part gets through"),
        __failure,
        __msg("R9 min value is negative");
    cut_range_at_header:
        __description("a jump cuts a range in two at the header of a loop"),
        __success;
    cut_range_at_header_bad:
        __description("a jump cuts a range in two at the header of a loop, the second part is checked"),
        __failure,
        __msg("invalid access to map value, value_size=2048 off=2048 size=1");
    pass_with_error_ends:
        __description("a pass with an error ends at its budget"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,6} }}insns");
    first_error_has_no_suspect:
        __description("suspect: the first error has none"),
        __failure,
        __msg("invalid access to map value, value_size=2048 off=65535 size=1"),
        __log_level("4"),
        __msg("processed {{[0-9]{1,4} }}insns");
    log_of_failing_path:
        __description("log: the path-sensitive run is repeated"),
        __failure,
        __log_level("1"),
        __msg("r7 *= r6"),
        __msg("r1 += r6"),
        __msg("unbounded min value");
    error_after_pass:
        __description("partition: check_after_pass() finds the error"),
        __load_if_large_stack,
        __success,
        __log_level("2"),
        __msg("combined stack size"),
        __msg("pass 1");
    loop_disjoint_apart_after_peel:
        __description("loop_disjoint_apart: replaces peeling"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    loop_disjoint_apart_after_move:
        __description("loop_disjoint_apart: replaces peeling that helped"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    counter_of_two_entries:
        __description("loop_disjoint_apart: a counter keeps two entries apart"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    counter_of_two_entries_bad:
        __description("loop_disjoint_apart: a counter of two entries, one byte too far"),
        __failure,
        __msg("invalid access to map value, value_size=2048 off=2048 size=1");
    leftover_of_inner_loop:
        __description("partition: the leftover of an inner loop does not end it"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,6} }}insns");
    call_in_peeled_trips:
        __description("peel: a call in the loop is unproven too"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    deep_failing_path:
        __description("failing_path: the error is 300 trips deep"),
        __failure,
        __msg("invalid access to map value"),
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    deep_failing_path_global:
        __description("failing_path: a global function does not hide that a run is over its budget"),
        __failure,
        __msg("invalid access to map value"),
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    peel_more_after_prune:
        __description("peel_more: the next partition does not prune the peeled trips"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,4} }}insns");
    peel_more_after_prune_bad:
        __description("peel_more: the loop is left too early"),
        __failure,
        __msg("invalid access to map value, value_size=2048");
    late_state_of_a_trip:
        __description("trips: a state gets to its trip after a later trip"),
        __failure,
        __msg("invalid access to map value, value_size=14 off=1048576");
    threshold_of_truncated_distance:
        __description("trips: a distance is not larger than its numbers allow"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    threshold_of_truncated_distance_bad:
        __description("trips: a distance, one byte too far"),
        __failure,
        __msg("invalid access to map value, value_size=2048");
    second_choice:
        __description("undo: a second choice is undone when the budget grows"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    second_choice_bad:
        __description("undo: a second choice, one element too many"),
        __failure,
        __msg("invalid access to map value, value_size=2048 off=2048");
    peel_more_after_undo:
        __description("peel_more: after an undo"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,5} }}insns");
    peel_more_after_undo_bad:
        __description("peel_more: after an undo, one byte too far"),
        __failure,
        __msg("invalid access to map value, value_size=2048 off=2048 size=1");
    long_block_before_loop:
        __description("peel: a loop does not pay for the code in front of it"),
        __success,
        __log_level("2"),
        __msg("pass 2"),
        __not_msg("pass 3");
    part_of_two_types:
        __description("join: a part of a slot with two types is a number"),
        __success,
        __caps_unpriv("39 | 12"),
        __failure_unpriv,
        __msg_unpriv("invalid size of register fill");
    all_of_two_types:
        __description("join: all of a slot with two types is no pointer"),
        __failure,
        __msg("R1 invalid mem access 'scalar'");
    bytes_of_pointer:
        __description("fill: a loop over the bytes of a pointer"),
        __success,
        __caps_unpriv("39 | 12"),
        __failure_unpriv;
    part_of_pointer_is_unknown:
        __description("fill: a part of a pointer is not its offset"),
        __failure,
        __msg("invalid access to map value, value_size=2048");
    part_of_null_pointer:
        __description("fill: a part of a NULL pointer is 0"),
        __success;
    part_of_reference_released:
        __description("fill: a part of a reference does not release it"),
        __failure,
        __msg("R1 type=scalar expected=ringbuf_mem");
    part_of_reference_leaked:
        __description("fill: the reference is held after a load of a part"),
        __failure,
        __msg("Unreleased reference");
    part_of_dynptr:
        __description("fill: a part of a dynptr"),
        __failure,
        __msg("invalid read from stack");
    helper_writes_around_zero:
        __description("control_deps: the address that a helper writes to"),
        __success;
    helper_writes_over_zero:
        __description("control_deps: the address that a helper writes to, over the zero"),
        __failure,
        __msg("R1 invalid mem access 'scalar'");
    helper_writes_up_to_zero:
        __description("control_deps: the size that a helper writes, over the zero"),
        __failure,
        __msg("R1 invalid mem access 'scalar'");
    write_around_ptr:
        __description("step: a helper writes before or after the pointer"),
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    write_over_ptr:
        __description("step: the second address is the pointer"),
        __failure,
        __msg("R1 invalid mem access 'scalar'");
    write_up_to_ptr:
        __description("step: the size gets to the pointer"),
        __failure,
        __msg("R1 invalid mem access 'scalar'");
    write_rest_over_ptr:
        __description("step: the size is 24 at the first address and 8 at the second one"),
        __failure,
        __msg("R1 invalid mem access 'scalar'");
    load_one_of_two_ptrs:
        __description("fork: load one of two pointers"),
        __success,
        __retval("0"),
        __caps_unpriv("39 | 12"),
        __failure_unpriv,
        __msg_unpriv("R1 variable stack access prohibited for !root");
    load_one_of_two_ptrs_bad:
        __description("fork: one object is too small"),
        __failure,
        __msg("invalid access to map value, value_size=14 off=14 size=1");
    load_ptr_or_number:
        __description("fork: a pointer or a number"),
        __failure,
        __msg("R1 invalid mem access 'scalar'");
    index_follows_slot:
        __description("fork: the index has one value in each state"),
        __success,
        __retval("0");
    index_follows_slot_bad:
        __description("fork: the large index goes with the small object"),
        __failure,
        __msg("invalid access to map value, value_size=14 off=100 size=1");
    index_with_gap:
        __description("fork: the index does not get to the numbers"),
        __success,
        __retval("0");
    index_with_gap_bad:
        __description("fork: the index gets to the numbers"),
        __failure,
        __msg("R1 invalid mem access 'scalar'");
    word_stays_number:
        __description("fork: a word that is used as a number stays a number"),
        __success,
        __log_level("2"),
        __msg("pass 1"),
        __not_msg("fork R");
    size_stays_number:
        __description("fork: another argument of the call stays a number"),
        __success,
        __log_level("2"),
        __msg("pass 1");
    atomic_through_ptr:
        __description("fork: an atomic add through one of two pointers"),
        __success,
        __retval("0");
    index_from_bpf_for:
        __description("fork: the index is from bpf_for"),
        __success,
        __retval("0");
    index_from_bpf_for_bad:
        __description("fork: the index is from bpf_for, some objects are too small"),
        __failure,
        __msg("invalid access to map value, value_size=14 off=14 size=1");
    callee_tests_arg:
        __description("in frames: the function tests the argument for the caller"),
        __success;
    callee_tests_smaller_arg:
        __description("in frames: the function tests the argument minus one"),
        __failure,
        __msg("invalid access to map value, value_size=2048 off=2048");
    callee_tests_other_arg:
        __description("in frames: the function tests another number"),
        __failure,
        __msg("unbounded min value is not allowed");
    callee_returns_arg:
        __description("in frames: the function returns the argument"),
        __success;
    args_are_equal:
        __description("in frames: two arguments are equal"),
        __success;
    args_differ:
        __description("in frames: two arguments differ by one"),
        __failure,
        __msg("invalid access to map value, value_size=14 off=14");
    later_deps_add_no_calls:
        __description("in frames: later deps do not add calls"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{1,4} }}insns");
    store_keeps_slot_between:
        __description("deps: a store to one of two slots keeps the slot between them"),
        __success;
    store_forgets_slot:
        __description("deps: a store to one of two slots forgets both"),
        __failure,
        __msg("R1 invalid mem access 'scalar'");
    helper_keeps_slot_of_caller:
        __description("deps: a helper keeps the slot between two buffers of the caller"),
        __success;
    helper_forgets_slot_of_caller:
        __description("deps: a helper writes to a slot of the caller"),
        __failure,
        __msg("R1 invalid mem access 'scalar'");
    made_up_ptr_needs_no_fork:
        __description("fork: a load through a value from an unproven insn asks for none"),
        __success;
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union __sk_buff__anon26 {
    flow_keys: *mut c_void,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union __sk_buff__anon30 {
    sk: *mut c_void,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct __sk_buff {
    len: u32,
    pkt_type: u32,
    mark: u32,
    queue_mapping: u32,
    protocol: u32,
    vlan_present: u32,
    vlan_tci: u32,
    vlan_proto: u32,
    priority: u32,
    ingress_ifindex: u32,
    ifindex: u32,
    tc_index: u32,
    cb: [u32; 5],
    hash: u32,
    tc_classid: u32,
    data: u32,
    data_end: u32,
    napi_id: u32,
    family: u32,
    remote_ip4: u32,
    local_ip4: u32,
    remote_ip6: [u32; 4],
    local_ip6: [u32; 4],
    remote_port: u32,
    local_port: u32,
    data_meta: u32,
    __anon26: __sk_buff__anon26,
    tstamp: u64,
    wire_len: u32,
    gso_segs: u32,
    __anon30: __sk_buff__anon30,
    gso_size: u32,
    tstamp_type: u8,
    hwtstamp: u64,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bytes2k {
    b: [i8; 2048],
}

bpf_map! {
    map2k {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const bytes2k,
    }
}

bpf_map! {
    ringbuf {
        r#type: *const [i32; 27],
        max_entries: *const [i32; 4096],
    }
}

#[link_section = ".data.large"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut large: [i8; 64] = [0; 64];

#[link_section = ".data.small"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut small: [i8; 14] = [0; 14];

extern "C" {
    fn bpf_rcu_read_lock();
    fn bpf_rcu_read_unlock();
    fn bpf_preempt_disable();
    fn bpf_preempt_enable();
    fn bpf_dynptr_from_skb(a0: *mut c_void, a1: u64, a2: *mut c_void) -> i32;
    fn bpf_iter_num_new(a0: *mut c_void, a1: i32, a2: i32) -> i32;
    fn bpf_iter_num_next(a0: *mut c_void) -> *mut c_void;
    fn bpf_iter_num_destroy(a0: *mut c_void);
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: suspect_first_loop
extern "C" fn suspect_first_loop() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r6 += r7;",
            "r7 += 1;",
            "if r7 < 8 goto 1b;",
            "r8 = 0;",
            "2:",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 3f;",
            "r8 += 1;",
            "goto 2b;",
            "3:",
            "if r8 <= 3 goto 9f;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: suspect_first_loop_bad
extern "C" fn suspect_first_loop_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r6 += r7;",
            "r7 += 1;",
            "if r7 < 65 goto 1b;",
            "r8 = 0;",
            "2:",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 3f;",
            "r8 += 1;",
            "goto 2b;",
            "3:",
            "if r8 <= 3 goto 9f;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: join_first
extern "C" fn join_first() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "r6 += 3;",
            "2:",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r7 += 1;",
            "if r7 < 600 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: join_first_bad
extern "C" fn join_first_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "r6 += 3;",
            "2:",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r7 += 1;",
            "if r7 < 683 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: peeled_apart
extern "C" fn peeled_apart() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "r8 = 0;",
            "1:",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "r6 += 100;",
            "goto 3f;",
            "2:",
            "r7 += 100;",
            "3:",
            "r8 += 1;",
            "if r8 < 20 goto 1b;",
            "r6 += r7;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loops_after_bulk
extern "C" fn loops_after_bulk() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            ".rept 1500;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto +1;",
            "r8 = r0;",
            ".endr;",
            ".rept 4;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "r6 += 3;",
            "2:",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r7 += 1;",
            "if r7 < 200 goto 1b;",
            ".endr;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: many_loops
extern "C" fn many_loops() {
    unsafe {
        core::arch::asm!(
            ".rept 20000;",
            "r7 = 0;",
            "1:",
            "r7 += 1;",
            "if r7 < 3 goto 1b;",
            ".endr;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            ".rept 64;",
            "r7 = 0;",
            "r8 = 1;",
            "1:",
            "r8 *= 2;",
            "r7 += 1;",
            "if r7 < 3 goto 1b;",
            "r6 += r8;",
            ".endr;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: inner_loop_only
extern "C" fn inner_loop_only() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r8 = 0;",
            "4:",
            "r6 = r8;",
            "r7 = 0;",
            "1:",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "r6 += 3;",
            "2:",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r7 += 1;",
            "if r7 < 400 goto 1b;",
            "r8 += 1;",
            "if r8 < 400 goto 4b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: outer_loop_only
extern "C" fn outer_loop_only() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "r6 += 3;",
            "2:",
            "r8 = 0;",
            "3:",
            "r8 += 1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 != 0 goto 3b;",
            "r2 = r8;",
            "r2 &= 7;",
            "r2 += r6;",
            "r1 = r9;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "r7 += 1;",
            "if r7 < 100 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_disjoint_apart
extern "C" fn loop_disjoint_apart() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            ".byte 0xe5;",
            ".byte 0;",
            ".short 15;",
            ".long 0;",
            "r2 = r6;",
            "r2 *= r6;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "if r2 >= 256 goto 9f;",
            "r6 += 1;",
            "goto 1b;",
            "2:",
            "if r2 == 0 goto 9f;",
            "r6 += -1;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 2032);",
            "r7 += r0;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_disjoint_apart_bad
extern "C" fn loop_disjoint_apart_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            ".byte 0xe5;",
            ".byte 0;",
            ".short 15;",
            ".long 0;",
            "r2 = r6;",
            "r2 *= r6;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "if r2 >= 257 goto 9f;",
            "r6 += 1;",
            "goto 1b;",
            "2:",
            "if r2 == 0 goto 9f;",
            "r6 += -1;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 2032);",
            "r7 += r0;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: linear_at_first
extern "C" fn linear_at_first() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 1f;",
            "r6 = 0x1000000;",
            "1:",
            "r6 += 1;",
            "r2 = r6;",
            "r2 &= 15;",
            "r2 *= r2;",
            "if r2 <= 49 goto 2f;",
            "r6 += -8;",
            "2:",
            "r2 = r6;",
            "r2 &= 15;",
            "r1 = r9;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 2040);",
            "r7 += 1;",
            "if r7 < 1000000 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: linear_at_first_bad
extern "C" fn linear_at_first_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 1f;",
            "r6 = 0x1000000;",
            "1:",
            "r6 += 1;",
            "r2 = r6;",
            "r2 &= 15;",
            "r2 *= r2;",
            "if r2 <= 64 goto 2f;",
            "r6 += -8;",
            "2:",
            "r2 = r6;",
            "r2 &= 15;",
            "r1 = r9;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 2040);",
            "r7 += 1;",
            "if r7 < 1000000 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: address_is_unproven
extern "C" fn address_is_unproven() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "r2 = r6;",
            "r2 *= r6;",
            "if r2 == 64 goto 3f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "*(u8 *)(r1 + 0) = r7;",
            "r6 += 1;",
            "2:",
            "r7 += 1;",
            "if r7 < 200 goto 1b;",
            "3:",
            "r2 = r6;",
            "r2 *= r6;",
            "if r2 == 0 goto 9f;",
            "r1 = r10;",
            "r1 += r6;",
            "r2 = *(u8 *)(r1 - 9);",
            "r1 = r9;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cut_range_on_path
extern "C" fn cut_range_on_path() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r8 = *(u64 *)(r9 + 8);",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 5f;",
            "r8 &= 7;",
            "r8 += -4;",
            "5:",
            "if r8 < 3 goto 9f;",
            "if r8 s< 0 goto 9f;",
            "if r8 s> 10 goto 9f;",
            "r9 += r8;",
            "r9 += -3;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r2 = r7;",
            "r2 &= 1;",
            "r6 += r2;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r7 += 1;",
            "if r7 < 4000 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cut_range_in_pass
extern "C" fn cut_range_in_pass() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r8 = *(u64 *)(r9 + 8);",
            "r8 &= 7;",
            "r8 += -4;",
            "if r8 < 3 goto 9f;",
            "if r8 s< 0 goto 9f;",
            "r9 += r8;",
            "r0 = *(u8 *)(r9 - 3);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cut_range_bad
extern "C" fn cut_range_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r8 = *(u64 *)(r9 + 8);",
            "r8 &= 7;",
            "r8 += -4;",
            "if r8 < 3 goto 9f;",
            "r9 += r8;",
            "r0 = *(u8 *)(r9 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cut_range_at_header
extern "C" fn cut_range_at_header() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r8 = -4;",
            "1:",
            "if r8 < 3 goto 2f;",
            "if r8 s< 0 goto 2f;",
            "r1 = r9;",
            "r1 += r8;",
            "r0 = *(u8 *)(r1 - 3);",
            "r0 = *(u8 *)(r1 + 2044);",
            "2:",
            "call 7;",
            "r8 = r0;",
            "r8 &= 7;",
            "r8 += -4;",
            "if r0 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cut_range_at_header_bad
extern "C" fn cut_range_at_header_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r8 = -4;",
            "1:",
            "if r8 < 3 goto 2f;",
            "if r8 s< 0 goto 2f;",
            "r1 = r9;",
            "r1 += r8;",
            "r0 = *(u8 *)(r1 - 3);",
            "r0 = *(u8 *)(r1 + 2045);",
            "2:",
            "call 7;",
            "r8 = r0;",
            "r8 &= 7;",
            "r8 += -4;",
            "if r0 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

// __kfunc_btf_root: the C's reference to each kfunc the asm calls, for its
// BTF prototype (llc emits one only for a real call or address load).
#[no_mangle]
#[inline(never)]
extern "C" fn __kfunc_btf_root() {
    unsafe {
        bpf_rcu_read_lock();
        bpf_rcu_read_unlock();
        bpf_preempt_disable();
        bpf_preempt_enable();
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pass_with_error_ends
extern "C" fn pass_with_error_ends() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            ".rept 60;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r6 = r0;",
            "r7 = 0;",
            "if r6 == 0 goto +1;",
            "r7 = 1;",
            "if r6 == 0 goto +1;",
            "call bpf_rcu_read_lock;",
            "if r7 == 0 goto +1;",
            "call bpf_rcu_read_unlock;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r6 = r0;",
            "r7 = 0;",
            "if r6 == 0 goto +1;",
            "r7 = 1;",
            "if r6 == 0 goto +1;",
            "call bpf_preempt_disable;",
            "if r7 == 0 goto +1;",
            "call bpf_preempt_enable;",
            ".endr;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: first_error_has_no_suspect
extern "C" fn first_error_has_no_suspect() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = *(u16 *)(r9 + 0);",
            "r7 = r6;",
            "r7 *= r6;",
            "if r7 > 100 goto 9f;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r6 = 0;",
            "1:",
            "r6 += 1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 != 0 goto 1b;",
            "r6 >>= 32;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: log_of_failing_path
extern "C" fn log_of_failing_path() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = *(u64 *)(r9 + 0);",
            "r7 = r6;",
            "r7 *= r6;",
            "r8 = 0;",
            "if r7 != 2 goto 1f;",
            "r8 = 1;",
            "1:",
            "if r8 == 0 goto 9f;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: large_frame
extern "C" fn large_frame() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 1600) = 0;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: error_after_pass
extern "C" fn error_after_pass() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r7 = r0;",
            "r8 = 1;",
            "if w0 & 1 goto 1f;",
            "r7 = 0;",
            "r8 = 0;",
            "1:",
            "r7 &= 960;",
            "if r8 != 0 goto 2f;",
            "r7 = -r7;",
            "r1 = r10;",
            "r1 += r7;",
            "*(u64 *)(r1 - 16) = 0;",
            "2:",
            "call {large_frame};",
            "r6 = 3;",
            "3:",
            "r6 += -1;",
            "if r6 != 0 goto 3b;",
            "9:",
            "r0 = 0;",
            "exit;",
            large_frame = sym large_frame,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_disjoint_apart_after_peel
extern "C" fn loop_disjoint_apart_after_peel() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r8 = 0;",
            "4:",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r3 = r6;",
            "r3 *= r6;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "if r3 >= 4 goto 3f;",
            "r6 += 1;",
            "2:",
            "r7 += 1;",
            "if r7 < 200 goto 1b;",
            "3:",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 2045);",
            "r8 += 1;",
            "if r8 < 50 goto 4b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_disjoint_apart_after_move
extern "C" fn loop_disjoint_apart_after_move() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "r8 = 0;",
            "1:",
            "r3 = r6;",
            "r3 *= r6;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "if r3 >= 64 goto 3f;",
            "r1 = r9;",
            "r1 += r6;",
            "*(u8 *)(r1 + 0) = r7;",
            "r6 += 1;",
            "2:",
            "r8 += r0;",
            "r7 += 1;",
            "if r7 < 250 goto 1b;",
            "3:",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 2039);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: counter_of_two_entries
extern "C" fn counter_of_two_entries() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "r8 = 0;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 1f;",
            "r6 = 0x100000;",
            "1:",
            "r3 = r6;",
            "r3 >>= 20;",
            "r3 += 2;",
            "r4 = 6;",
            "r4 /= r3;",
            "r4 *= r3;",
            "r1 = r9;",
            "r1 += r4;",
            "r0 = *(u8 *)(r1 + 2041);",
            "r8 += 1;",
            "r2 = r8;",
            "r2 *= r8;",
            "if r2 <= 49 goto 2f;",
            "r8 = 0;",
            "2:",
            "r1 = r9;",
            "r1 += r8;",
            "r0 = *(u8 *)(r1 + 2040);",
            "r6 += 1;",
            "r7 += 1;",
            "if r7 < 100000 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: counter_of_two_entries_bad
extern "C" fn counter_of_two_entries_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "r8 = 0;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 1f;",
            "r6 = 0x100000;",
            "1:",
            "r3 = r6;",
            "r3 >>= 20;",
            "r3 += 2;",
            "r4 = 6;",
            "r4 /= r3;",
            "r4 *= r3;",
            "r1 = r9;",
            "r1 += r4;",
            "r0 = *(u8 *)(r1 + 2042);",
            "r8 += 1;",
            "r2 = r8;",
            "r2 *= r8;",
            "if r2 <= 49 goto 2f;",
            "r8 = 0;",
            "2:",
            "r1 = r9;",
            "r1 += r8;",
            "r0 = *(u8 *)(r1 + 2040);",
            "r6 += 1;",
            "r7 += 1;",
            "if r7 < 100000 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: leftover_of_inner_loop
extern "C" fn leftover_of_inner_loop() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r8 = 0;",
            "4:",
            "r7 = 0;",
            "1:",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r6 += 1;",
            "if r0 == 0 goto 2f;",
            "r7 += 1;",
            "r2 = r7;",
            "r2 *= r7;",
            "if r2 < 4096 goto 1b;",
            "2:",
            "r8 += 1;",
            "r2 = r8;",
            "r2 *= r8;",
            "if r2 < 9 goto 4b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: load_at_r2
extern "C" fn load_at_r2() {
    unsafe {
        core::arch::asm!(
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: call_in_peeled_trips
extern "C" fn call_in_peeled_trips() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 2f;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r6 += 1;",
            "2:",
            "r1 = r9;",
            "r2 = r7;",
            "call {load_at_r2};",
            "r7 += 1;",
            "if r7 < 700 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            load_at_r2 = sym load_at_r2,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: deep_failing_path
extern "C" fn deep_failing_path() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = *(u16 *)(r9 + 0);",
            "if r7 > 400 goto 9f;",
            "1:",
            "if r7 == 0 goto 3f;",
            "r7 += -1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 1b;",
            "r6 += 1;",
            "goto 1b;",
            "3:",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 1748);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: deep_failing_path_global
extern "C" fn deep_failing_path_global() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "call {global_no_error};",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            "r7 = *(u16 *)(r9 + 0);",
            "if r7 > 400 goto 9f;",
            "1:",
            "if r7 == 0 goto 3f;",
            "r7 += -1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto 1b;",
            "r6 += 1;",
            "goto 1b;",
            "3:",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 1748);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            global_no_error = sym global_no_error,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: peel_more_after_prune
extern "C" fn peel_more_after_prune() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "call bpf_rcu_read_lock;",
            "r6 = *(u8 *)(r9 + 0);",
            "r8 = 1;",
            "1:",
            "if r6 < 8 goto 2f;",
            "r6 >>= 1;",
            "if r8 == 0 goto 1b;",
            "r8 += -1;",
            "goto 1b;",
            "2:",
            "r6 <<= 8;",
            "r6 += r8;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "call bpf_rcu_read_unlock;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: peel_more_after_prune_bad
extern "C" fn peel_more_after_prune_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "call bpf_rcu_read_lock;",
            "r6 = *(u8 *)(r9 + 0);",
            "r8 = 1;",
            "1:",
            "if r6 < 9 goto 2f;",
            "r6 >>= 1;",
            "if r8 == 0 goto 1b;",
            "r8 += -1;",
            "goto 1b;",
            "2:",
            "r6 <<= 8;",
            "r6 += r8;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "call bpf_rcu_read_unlock;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: same
extern "C" fn same() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: same_too
extern "C" fn same_too() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: returns_late
extern "C" fn returns_late() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "call {same};",
            "r1 = 1;",
            "call {same};",
            "exit;",
            same = sym same,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: late_state_of_a_trip
extern "C" fn late_state_of_a_trip() {
    unsafe {
        core::arch::asm!(
            "call {returns_late};",
            "r1 = 0;",
            "call {same_too};",
            "r1 = 1;",
            "call {same_too};",
            "if r0 == 0 goto 9f;",
            "r8 = 0;",
            "r1 = 3;",
            "*(u64 *)(r10 - 8) = r1;",
            "1:",
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r7 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 16) = r9;",
            "*(u64 *)(r10 - 32) = r9;",
            "*(u64 *)(r10 - 40) = r9;",
            "2:",
            "r0 = 0;",
            "if r6 > 2 goto 3f;",
            "if r8 == 0 goto 3f;",
            "r2 = r9;",
            "r2 <<= 20;",
            "r1 = {small} ll;",
            "r1 += r2;",
            "r2 = 1;",
            "*(u8 *)(r1 + 0) = r2;",
            "3:",
            "if r8 == 0 goto 4f;",
            "r1 = *(u64 *)(r10 - 40);",
            "if r1 == 0 goto 4f;",
            "call {returns_late};",
            "if r0 == 0 goto 4f;",
            "r9 = 1;",
            "4:",
            "r1 = *(u64 *)(r10 - 32);",
            "r9 |= r1;",
            "r1 = *(u64 *)(r10 - 40);",
            "*(u64 *)(r10 - 32) = r1;",
            "r1 = 1;",
            "*(u64 *)(r10 - 40) = r1;",
            "r6 += 1;",
            "if r6 == 8 goto 5f;",
            ".byte 0xe5;",
            ".byte 0;",
            ".short 5;",
            ".long 0;",
            "r7 = *(u64 *)(r10 - 16);",
            "r2 = *(u64 *)(r10 - 8);",
            "r7 += r2;",
            "*(u64 *)(r10 - 16) = r2;",
            "goto 2b;",
            "5:",
            "r1 = {small} ll;",
            "r1 += r7;",
            "call {read_u64};",
            "r8 = 1;",
            ".byte 0xe5;",
            ".byte 0;",
            ".short 1;",
            ".long 0;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            small = sym small,
            returns_late = sym returns_late,
            same_too = sym same_too,
            read_u64 = sym read_u64,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: threshold_of_truncated_distance
extern "C" fn threshold_of_truncated_distance() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "w6 = 0;",
            "w8 = 0;",
            "1:",
            "w7 = w8;",
            "w8 = w6;",
            "w8 += 16;",
            "w8 &= 255;",
            "2:",
            ".byte 0xe5;",
            ".byte 0;",
            ".short 9;",
            ".long 0;",
            "w2 = w6;",
            "r1 = r9;",
            "r1 += r2;",
            "*(u8 *)(r1 + 1792) = 0;",
            "w6 += 1;",
            "w2 = w6;",
            "w2 &= 255;",
            "if w8 == w2 goto 3f;",
            "goto 2b;",
            "3:",
            "w8 = w7;",
            "w8 += 1;",
            "w7 &= 65535;",
            "if w7 < 15 goto 1b;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: threshold_of_truncated_distance_bad
extern "C" fn threshold_of_truncated_distance_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "w6 = 0;",
            "w8 = 0;",
            "1:",
            "w7 = w8;",
            "w8 = w6;",
            "w8 += 16;",
            "w8 &= 255;",
            "2:",
            ".byte 0xe5;",
            ".byte 0;",
            ".short 9;",
            ".long 0;",
            "w2 = w6;",
            "r1 = r9;",
            "r1 += r2;",
            "*(u8 *)(r1 + 1793) = 0;",
            "w6 += 1;",
            "w2 = w6;",
            "w2 &= 255;",
            "if w8 == w2 goto 3f;",
            "goto 2b;",
            "3:",
            "w8 = w7;",
            "w8 += 1;",
            "w7 &= 65535;",
            "if w7 < 15 goto 1b;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: second_choice
extern "C" fn second_choice() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r4 = *(u64 *)(r9 + 8);",
            "r1 = r4;",
            "r1 &= 4;",
            "if r1 == 0 goto 9f;",
            "w6 = 0;",
            "w7 = 64;",
            "w3 = 0;",
            "r8 = -1;",
            "1:",
            "w2 = w7;",
            "w2 += w6;",
            "w2 >>= 1;",
            "r5 = r2;",
            "r5 <<= 5;",
            "r1 = r9;",
            "r1 += r5;",
            "r0 = *(u64 *)(r1 + 0);",
            "if r0 == r4 goto 3f;",
            "if r0 < r4 goto 4f;",
            "w7 = w2;",
            "4:",
            "w2 += 1;",
            "if r0 < r4 goto 5f;",
            "w2 = w6;",
            "5:",
            "w6 = w2;",
            "r2 = r8;",
            "3:",
            "if r0 == r4 goto 2f;",
            "if w3 > 126 goto 2f;",
            "w3 += 1;",
            "r8 = r2;",
            "if w6 < w7 goto 1b;",
            "2:",
            "if r2 s< 0 goto 9f;",
            "r2 <<= 5;",
            "r1 = r9;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: second_choice_bad
extern "C" fn second_choice_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r4 = *(u64 *)(r9 + 8);",
            "r1 = r4;",
            "r1 &= 4;",
            "if r1 == 0 goto 9f;",
            "w6 = 0;",
            "w7 = 65;",
            "w3 = 0;",
            "r8 = -1;",
            "1:",
            "w2 = w7;",
            "w2 += w6;",
            "w2 >>= 1;",
            "r5 = r2;",
            "r5 <<= 5;",
            "r1 = r9;",
            "r1 += r5;",
            "r0 = *(u64 *)(r1 + 0);",
            "if r0 == r4 goto 3f;",
            "if r0 < r4 goto 4f;",
            "w7 = w2;",
            "4:",
            "w2 += 1;",
            "if r0 < r4 goto 5f;",
            "w2 = w6;",
            "5:",
            "w6 = w2;",
            "r2 = r8;",
            "3:",
            "if r0 == r4 goto 2f;",
            "if w3 > 126 goto 2f;",
            "w3 += 1;",
            "r8 = r2;",
            "if w6 < w7 goto 1b;",
            "2:",
            "if r2 s< 0 goto 9f;",
            "r2 <<= 5;",
            "r1 = r9;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: peel_more_after_undo
extern "C" fn peel_more_after_undo() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = *(u64 *)(r9 + 0);",
            "if r6 != 2 goto 3f;",
            "call bpf_rcu_read_lock;",
            "3:",
            "w2 = 0;",
            "w7 = 0;",
            "1:",
            "w3 = w7;",
            "w3 += 16;",
            "w3 &= 255;",
            "2:",
            "r1 = r9;",
            "r1 += r7;",
            "*(u8 *)(r1 + 1792) = r2;",
            "w7 += 1;",
            "w5 = w7;",
            "w5 &= 255;",
            "if w3 != w5 goto 2b;",
            "w2 += 1;",
            "if w2 != 16 goto 1b;",
            "r1 = r9;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "if r6 != 2 goto 9f;",
            "call bpf_rcu_read_unlock;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: peel_more_after_undo_bad
extern "C" fn peel_more_after_undo_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = *(u64 *)(r9 + 0);",
            "if r6 != 2 goto 3f;",
            "call bpf_rcu_read_lock;",
            "3:",
            "w2 = 0;",
            "w7 = 0;",
            "1:",
            "w3 = w7;",
            "w3 += 16;",
            "w3 &= 255;",
            "2:",
            "r1 = r9;",
            "r1 += r7;",
            "*(u8 *)(r1 + 1793) = r2;",
            "w7 += 1;",
            "w5 = w7;",
            "w5 &= 255;",
            "if w3 != w5 goto 2b;",
            "w2 += 1;",
            "if w2 != 16 goto 1b;",
            "r1 = r9;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "if r6 != 2 goto 9f;",
            "call bpf_rcu_read_unlock;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: long_block_before_loop
extern "C" fn long_block_before_loop() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = 0;",
            ".rept 600;",
            "r0 = 0;",
            ".endr;",
            ".rept 16;",
            "r7 = 1;",
            "r8 = 0;",
            "1:",
            "r7 *= 2;",
            "r8 += 1;",
            "if r8 < 5 goto 1b;",
            "r6 += r7;",
            ".endr;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_number
extern "C" fn store_number() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 &= 7;",
            "*(u64 *)(r2 + 0) = r1;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: part_of_two_types
extern "C" fn part_of_two_types() {
    unsafe {
        core::arch::asm!(
            "r6 = r10;",
            "r6 += -16;",
            "*(u64 *)(r10 - 16) = r6;",
            "call 7;",
            "if w0 == 7 goto 9f;",
            "r1 = 3;",
            "r2 = {store_number} ll;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 181;",
            "9:",
            "r0 = *(u8 *)(r6 + 7);",
            "exit;",
            store_number = sym store_number,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: all_of_two_types
extern "C" fn all_of_two_types() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 16) = r10;",
            "call 7;",
            "if w0 == 7 goto 9f;",
            "r1 = 3;",
            "r2 = {store_number} ll;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 181;",
            "9:",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 = *(u8 *)(r1 - 8);",
            "exit;",
            store_number = sym store_number,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: bytes_of_pointer
extern "C" fn bytes_of_pointer() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "*(u64 *)(r10 - 16) = r9;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -16;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r7 ^= r0;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "r9 = *(u64 *)(r10 - 16);",
            "*(u8 *)(r9 + 0) = r7;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: part_of_pointer_is_unknown
extern "C" fn part_of_pointer_is_unknown() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "*(u64 *)(r10 - 16) = r9;",
            "r6 = *(u16 *)(r10 - 16);",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: part_of_null_pointer
extern "C" fn part_of_null_pointer() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r1 = {map2k} ll;",
            "r2 = r9;",
            "call 1;",
            "r6 = r0;",
            "*(u64 *)(r10 - 16) = r0;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto +0;",
            "if r6 != 0 goto 9f;",
            "r6 = *(u32 *)(r10 - 16);",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: part_of_reference_released
extern "C" fn part_of_reference_released() {
    unsafe {
        core::arch::asm!(
            "r1 = {ringbuf} ll;",
            "r2 = 8;",
            "r3 = 0;",
            "call 131;",
            "if r0 == 0 goto 9f;",
            "*(u64 *)(r10 - 16) = r0;",
            "r1 = *(u32 *)(r10 - 16);",
            "r2 = 0;",
            "call 133;",
            "9:",
            "r0 = 0;",
            "exit;",
            ringbuf = sym ringbuf,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: part_of_reference_leaked
extern "C" fn part_of_reference_leaked() {
    unsafe {
        core::arch::asm!(
            "r1 = {ringbuf} ll;",
            "r2 = 8;",
            "r3 = 0;",
            "call 131;",
            "if r0 == 0 goto 9f;",
            "*(u64 *)(r10 - 16) = r0;",
            "r1 = *(u32 *)(r10 - 16);",
            "9:",
            "r0 = 0;",
            "exit;",
            ringbuf = sym ringbuf,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: helper_writes_around_zero
extern "C" fn helper_writes_around_zero() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 16) = r1;",
            "call 7;",
            "r6 = 0;",
            "r2 = 8;",
            "if w0 & 1 goto 1f;",
            "r6 = 24;",
            "r2 = 7;",
            "1:",
            "r1 = r10;",
            "r1 += -32;",
            "r1 += r6;",
            "call 16;",
            "r1 = *(u64 *)(r10 - 16);",
            "if r1 == 0 goto 9f;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: helper_writes_over_zero
extern "C" fn helper_writes_over_zero() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 16) = r1;",
            "call 7;",
            "r6 = 0;",
            "r2 = 8;",
            "if w0 & 1 goto 1f;",
            "r6 = 16;",
            "r2 = 8;",
            "1:",
            "r1 = r10;",
            "r1 += -32;",
            "r1 += r6;",
            "call 16;",
            "r1 = *(u64 *)(r10 - 16);",
            "if r1 == 0 goto 9f;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: helper_writes_up_to_zero
extern "C" fn helper_writes_up_to_zero() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 16) = r1;",
            "call 7;",
            "r6 = 0;",
            "r2 = 8;",
            "if w0 & 1 goto 1f;",
            "r6 = 8;",
            "r2 = 9;",
            "1:",
            "r1 = r10;",
            "r1 += -32;",
            "r1 += r6;",
            "call 16;",
            "r1 = *(u64 *)(r10 - 16);",
            "if r1 == 0 goto 9f;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_around_ptr
extern "C" fn write_around_ptr() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "*(u64 *)(r10 - 16) = r9;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r0 *= 16;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r2 = 8;",
            "call 16;",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_over_ptr
extern "C" fn write_over_ptr() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "*(u64 *)(r10 - 16) = r9;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r0 *= 8;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r2 = 8;",
            "call 16;",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_up_to_ptr
extern "C" fn write_up_to_ptr() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "*(u64 *)(r10 - 16) = r9;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r0 *= 15;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r2 = 9;",
            "call 16;",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_rest_over_ptr
extern "C" fn write_rest_over_ptr() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "*(u64 *)(r10 - 16) = r9;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r0 *= 16;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r2 = 24;",
            "r2 -= r0;",
            "call 16;",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: load_one_of_two_ptrs
extern "C" fn load_one_of_two_ptrs() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r1 = r9;",
            "*(u64 *)(r10 - 24) = r1;",
            "r1 = {small} ll;",
            "*(u64 *)(r10 - 16) = r1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r6 = r0;",
            "r0 <<= 3;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r1 = *(u64 *)(r1 + 0);",
            "r0 = *(u8 *)(r1 + 13);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            small = sym small,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: load_one_of_two_ptrs_bad
extern "C" fn load_one_of_two_ptrs_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r1 = r9;",
            "*(u64 *)(r10 - 24) = r1;",
            "r1 = {small} ll;",
            "*(u64 *)(r10 - 16) = r1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r6 = r0;",
            "r0 <<= 3;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r1 = *(u64 *)(r1 + 0);",
            "r0 = *(u8 *)(r1 + 14);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            small = sym small,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: load_ptr_or_number
extern "C" fn load_ptr_or_number() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r1 = r9;",
            "*(u64 *)(r10 - 24) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r6 = r0;",
            "r0 <<= 3;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r1 = *(u64 *)(r1 + 0);",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_follows_slot
extern "C" fn index_follows_slot() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r1 = {small} ll;",
            "*(u64 *)(r10 - 24) = r1;",
            "r1 = r9;",
            "*(u64 *)(r10 - 16) = r1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r6 = r0;",
            "r0 <<= 3;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r1 = *(u64 *)(r1 + 0);",
            "r6 *= 100;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            small = sym small,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_follows_slot_bad
extern "C" fn index_follows_slot_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r1 = r9;",
            "*(u64 *)(r10 - 24) = r1;",
            "r1 = {small} ll;",
            "*(u64 *)(r10 - 16) = r1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r6 = r0;",
            "r0 <<= 3;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r1 = *(u64 *)(r1 + 0);",
            "r6 *= 100;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            small = sym small,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_with_gap
extern "C" fn index_with_gap() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r1 = 7;",
            "*(u64 *)(r10 - 56) = r9;",
            "*(u64 *)(r10 - 48) = r9;",
            "*(u64 *)(r10 - 40) = r1;",
            "*(u64 *)(r10 - 32) = r1;",
            "*(u64 *)(r10 - 24) = r9;",
            "*(u64 *)(r10 - 16) = r9;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 5 * 8;",
            "r1 = r10;",
            "r1 += r0;",
            "r1 = *(u64 *)(r1 - 56);",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_with_gap_bad
extern "C" fn index_with_gap_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r1 = 7;",
            "*(u64 *)(r10 - 56) = r9;",
            "*(u64 *)(r10 - 48) = r9;",
            "*(u64 *)(r10 - 40) = r1;",
            "*(u64 *)(r10 - 32) = r1;",
            "*(u64 *)(r10 - 24) = r9;",
            "*(u64 *)(r10 - 16) = r9;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 3 * 8;",
            "r1 = r10;",
            "r1 += r0;",
            "r1 = *(u64 *)(r1 - 56);",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: word_stays_number
extern "C" fn word_stays_number() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r1 = r9;",
            "*(u64 *)(r10 - 24) = r1;",
            "r1 = 7;",
            "*(u64 *)(r10 - 16) = r1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r6 = r0;",
            "r0 <<= 3;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r1 = *(u64 *)(r1 + 0);",
            "r6 = *(u64 *)(r9 + 8);",
            "r6 += r1;",
            "r7 = 0;",
            "if r6 < 2048 goto +1;",
            "r7 = -22;",
            "call 7;",
            "if r7 != 0 goto 9f;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: size_stays_number
extern "C" fn size_stays_number() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r1 = r9;",
            "*(u64 *)(r10 - 24) = r1;",
            "r1 = {small} ll;",
            "*(u64 *)(r10 - 16) = r1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r6 = r0;",
            "r0 <<= 3;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r1 = *(u64 *)(r1 + 0);",
            "r7 = r1;",
            "if r7 > 14 goto 9f;",
            "if r7 == 0 goto 9f;",
            "r8 = r10;",
            "r8 += -24;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "if r0 == 0 goto +1;",
            "r8 += 8;",
            "r1 = *(u64 *)(r8 + 0);",
            "r2 = r7;",
            "call 16;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            small = sym small,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: atomic_through_ptr
extern "C" fn atomic_through_ptr() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r1 = r9;",
            "*(u64 *)(r10 - 24) = r1;",
            "r1 = r9;",
            "*(u64 *)(r10 - 16) = r1;",
            "r0 = *(u8 *)(r9 + 0);",
            "r0 &= 1;",
            "r6 = r0;",
            "r0 <<= 3;",
            "r1 = r10;",
            "r1 += -24;",
            "r1 += r0;",
            "r1 = *(u64 *)(r1 + 0);",
            "r2 = 1;",
            "lock *(u64 *)(r1 + 8) += r2;",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: below_2k
extern "C" fn below_2k() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "if r1 >= 2048 goto +1;",
            "r0 = 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: other_below_2k
extern "C" fn other_below_2k() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "r1 = r2;",
            "if r1 >= 2048 goto +1;",
            "r0 = 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: load_if_r1_is_small
extern "C" fn load_if_r1_is_small() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "if r1 >= 14 goto 1f;",
            "r1 = {small} ll;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "exit;",
            small = sym small,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_tests_arg
extern "C" fn callee_tests_arg() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = *(u64 *)(r9 + 0);",
            "r2 = *(u64 *)(r9 + 8);",
            "r1 = r6;",
            "r1 += 0;",
            "call {below_2k};",
            "if r0 == 0 goto 9f;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            below_2k = sym below_2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_tests_smaller_arg
extern "C" fn callee_tests_smaller_arg() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = *(u64 *)(r9 + 0);",
            "r2 = *(u64 *)(r9 + 8);",
            "r1 = r6;",
            "r1 += -1;",
            "call {below_2k};",
            "if r0 == 0 goto 9f;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            below_2k = sym below_2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_tests_other_arg
extern "C" fn callee_tests_other_arg() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = *(u64 *)(r9 + 0);",
            "r2 = *(u64 *)(r9 + 8);",
            "r1 = r6;",
            "r1 += 0;",
            "call {other_below_2k};",
            "if r0 == 0 goto 9f;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            other_below_2k = sym other_below_2k,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_returns_arg
extern "C" fn callee_returns_arg() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = *(u64 *)(r9 + 0);",
            "r2 = *(u64 *)(r9 + 8);",
            "r1 = r6;",
            "r1 += 0;",
            "call {same};",
            "if r0 >= 2048 goto 9f;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            same = sym same,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: args_are_equal
extern "C" fn args_are_equal() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = r0;",
            "r2 = r0;",
            "r2 += 0;",
            "call {load_if_r1_is_small};",
            "exit;",
            load_if_r1_is_small = sym load_if_r1_is_small,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: args_differ
extern "C" fn args_differ() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = r0;",
            "r2 = r0;",
            "r2 += 1;",
            "call {load_if_r1_is_small};",
            "exit;",
            load_if_r1_is_small = sym load_if_r1_is_small,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t1
extern "C" fn t1() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {same};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {same};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            same = sym same,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t2
extern "C" fn t2() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t1};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t1};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t1 = sym t1,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t3
extern "C" fn t3() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t2};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t2};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t2 = sym t2,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t4
extern "C" fn t4() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t3};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t3};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t3 = sym t3,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t5
extern "C" fn t5() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t4};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t4};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t4 = sym t4,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t6
extern "C" fn t6() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t5};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t5};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t5 = sym t5,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t7
extern "C" fn t7() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t6};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t6};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t6 = sym t6,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t8
extern "C" fn t8() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t7};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t7};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t7 = sym t7,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t9
extern "C" fn t9() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t8};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t8};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t8 = sym t8,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t10
extern "C" fn t10() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t9};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t9};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t9 = sym t9,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t11
extern "C" fn t11() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t10};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t10};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t10 = sym t10,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t12
extern "C" fn t12() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t11};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t11};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t11 = sym t11,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t13
extern "C" fn t13() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t12};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t12};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t12 = sym t12,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t14
extern "C" fn t14() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t13};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t13};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t13 = sym t13,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t15
extern "C" fn t15() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t14};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t14};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t14 = sym t14,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t16
extern "C" fn t16() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t15};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t15};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t15 = sym t15,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t17
extern "C" fn t17() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t16};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t16};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t16 = sym t16,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t18
extern "C" fn t18() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t17};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t17};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t17 = sym t17,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t19
extern "C" fn t19() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t18};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t18};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t18 = sym t18,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: t20
extern "C" fn t20() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call {t19};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += 1;",
            "call {t19};",
            "r0 += r7;",
            "r0 &= 7;",
            "exit;",
            t19 = sym t19,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: later_deps_add_no_calls
extern "C" fn later_deps_add_no_calls() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = {map2k} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = r0;",
            "r6 = *(u64 *)(r9 + 0);",
            "r2 = *(u64 *)(r9 + 8);",
            "r1 = r6;",
            "r1 += 0;",
            "call {below_2k};",
            "if r0 == 0 goto 9f;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r8 = r0;",
            "r8 &= 1;",
            "r1 = *(u64 *)(r9 + 8);",
            "call {t20};",
            "r8 += r0;",
            "r6 = *(u64 *)(r9 + 16);",
            "r7 = 0;",
            "if r6 < 2040 goto +1;",
            "r7 = 1;",
            "if r7 != 0 goto 9f;",
            "r6 += r8;",
            "r1 = r9;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map2k = sym map2k,
            below_2k = sym below_2k,
            t20 = sym t20,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_keeps_slot_between
extern "C" fn store_keeps_slot_between() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 16) = r1;",
            "r8 = r10;",
            "r8 += -8;",
            "call 7;",
            "if r0 > 5 goto +2;",
            "r8 = r10;",
            "r8 += -24;",
            "r1 = r8;",
            "*(u64 *)(r1 + 0) = 1;",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 = *(u32 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_forgets_slot
extern "C" fn store_forgets_slot() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 16) = r1;",
            "r8 = r10;",
            "r8 += -8;",
            "call 7;",
            "if r0 > 5 goto +2;",
            "r8 = r10;",
            "r8 += -16;",
            "r1 = r8;",
            "*(u64 *)(r1 + 0) = 1;",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 = *(u32 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: read_up_to_8_bytes
extern "C" fn read_up_to_8_bytes() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call 7;",
            "r1 = r6;",
            "r2 = r0;",
            "r2 &= 7;",
            "r2 += 1;",
            "r3 = 0;",
            "call 113;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: helper_keeps_slot_of_caller
extern "C" fn helper_keeps_slot_of_caller() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 16) = r1;",
            "r8 = r10;",
            "r8 += -8;",
            "call 7;",
            "if r0 > 5 goto +2;",
            "r8 = r10;",
            "r8 += -24;",
            "r1 = r8;",
            "call {read_up_to_8_bytes};",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 = *(u32 *)(r1 + 0);",
            "exit;",
            read_up_to_8_bytes = sym read_up_to_8_bytes,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: helper_forgets_slot_of_caller
extern "C" fn helper_forgets_slot_of_caller() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 16) = r1;",
            "r8 = r10;",
            "r8 += -8;",
            "call 7;",
            "if r0 > 5 goto +2;",
            "r8 = r10;",
            "r8 += -17;",
            "r1 = r8;",
            "call {read_up_to_8_bytes};",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 = *(u32 *)(r1 + 0);",
            "exit;",
            read_up_to_8_bytes = sym read_up_to_8_bytes,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: made_up_ptr_needs_no_fork
extern "C" fn made_up_ptr_needs_no_fork() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "call 7;",
            "*(u64 *)(r10 - 8) = r9;",
            "*(u64 *)(r10 - 16) = r0;",
            "r0 &= 8;",
            "r1 = r10;",
            "r1 += -16;",
            "r1 += r0;",
            "r6 = *(u64 *)(r1 + 0);",
            "if r6 > 7 goto 9f;",
            "r8 = 0;",
            "r7 = 1;",
            "1:",
            "r7 *= 2;",
            "r8 += 1;",
            "if r8 < 5 goto 1b;",
            "*(u64 *)(r10 - 32) = r9;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "r1 = *(u64 *)(r1 + 0);",
            "r1 = *(u32 *)(r1 + 76);",
            "r2 = *(u32 *)(r9 + 80);",
            "r3 = r1;",
            "r3 += 8;",
            "if r3 > r2 goto 9f;",
            "r1 += r6;",
            "r1 = *(u8 *)(r1 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

include!("hand/verifier_partition.rs");

bpf_object!("GPL");
