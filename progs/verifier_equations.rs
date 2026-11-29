// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_equations.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_equations` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: chain_after_other_path chain_after_other_path_bad and_mask_with_high_hole after_constant after_constant_bad after_division after_division_bad both_edges_are_infeasible walk_down walk_down_bad carry carry_bad carry_swapped carry_swapped_bad no_carry no_carry_bad carry_of_next_number_bad carry_of_double_bad carry_sign_extended_bad carry_16_bits_bad carry_31_bits_bad carry_32_bit_jump_bad borrow borrow_bad carry_of_extended_copy_bad carry_of_16_bit_product_bad low_8_bits_of_sum low_8_bits_of_sum_bad low_16_bits_of_sum low_16_bits_of_sum_bad same_truncation_twice same_truncation_twice_bad low_16_bits_tell_low_8_bits low_16_bits_tell_low_8_bits_bad low_8_bits_tell_low_16_bits truncation_next_to_sum truncation_next_to_sum_bad truncation_with_sign truncation_with_sign_bad and_rounds_up and_rounds_up_bad and_after_shift and_after_shift_bad and_with_hole and_with_hole_bad or_const or_const_bad xor_const xor_const_bad op_square op_square_bad op_mod op_mod_bad op_div_of_unknown op_div_of_unknown_bad op_shift_by_number op_shift_by_number_bad op_chain op_chain_bad op_twice op_twice_bad op_other_constant op_other_width op_operand_is_written op_reads_truncation_made_later op_reads_truncation_made_later_bad op_reads_truncation_made_before op_reads_truncation_made_before_bad op_reads_truncation_tested_before op_reads_truncation_tested_before_bad op_reads_more_than_was_tested op_reads_more_than_truncation mod_pow2 mod_pow2_bad mod_not_pow2 arsh32 arsh32_bad rsh32_of_wide_number rsh32_of_wide_number_bad truncate_then_shift truncate_then_shift_bad truncate_then_shift_join truncate_then_shift_join_bad and_then_join and_then_join_bad op_then_join op_then_join_bad op_on_one_path sub_quotient_then_join sub_quotient_then_join_bad truncate_then_shift_other magic_division magic_division_bad ring_mask ring_mask_bad ring_step ring_step_bad ring_down ring_does_not_wrap ring_modulo ring_modulo_bad movsx_keeps_range32 movsx_keeps_range32_bad sum_of_low_half sum_of_low_half_bad chain_of_adds32 chain_of_adds32_bad enters_inner_loop_again find_level leftover_without_trip_count far_pkt_comes_back far_pkt_other_is_tested not_zero_then_not_negative not_zero_then_not_negative_bad not_8_then_not_negative write_next_to_spill write_next_to_spill_bad write_over_high_half_of_spill write_over_high_half_of_spill_bad write_over_high_half_read_all write_into_low_half_of_spill records_in_groups records_in_groups_bad s16_counter_through_zero s16_counter_through_zero_bad index_of_best index_of_best_bad copies_in_control_deps copies_in_control_deps_bad sum_in_irreducible_loops sum_in_irreducible_loops_bad walk_to_range walk_to_range_bad cond_then_zero cond_then_zero_bad cond_of_low_half cond_of_low_half_bad and_of_two_values and_of_two_values_bad jump_that_does_not_count zero_byte_next_to_spill zero_byte_next_to_spill_bad other_byte_next_to_spill arsh_of_range_over_smax arsh_of_range_over_smax_bad arsh32_of_range_over_smax arsh32_of_range_over_smax_bad distance_has_step distance_has_step_bad sum_has_step sum_has_step_bad sum_has_no_step negative_product_has_step negative_product_has_step_bad sum_of_steps_wraps int_goes_to_zero int_goes_to_zero_bad int_goes_through_zero int_goes_through_zero_bad chain_of_sums_then_join chain_of_sums_then_join_bad new_id_at_header new_id_at_header_bad join_of_widened_state_is_refined near_pointer_keeps_range near_pointer_keeps_range_bad past_64k_keeps_range past_64k_keeps_range_bad before_64k_keeps_range far_pointer_loses_range far_copy_gets_no_range range_for_taken_branch range_for_taken_branch_bad far_pointers_share_no_id cond_tells_what_is_checked cond_tells_what_is_checked_bad paths_have_an_equation one_path_has_no_equation shifts_extend_twice shifts_extend_twice_bad shifts_extend_what_is_tested shifts_extend_what_is_tested_bad shifts_differ extend_to_64_and_32 extend_to_64_and_32_bad extend_known_sign extend_known_sign_bad two_strides two_strides_bad size_goes_with_cond size_goes_with_range live_callee callee_of_no_run call_that_no_run_gets_to pointer_walks_to_pointer pointer_walks_to_pointer_bad pointer_starts_after_end pointer_walks_to_other_object two_trips two_trips_bad steps_one_walk steps_wrong_guess steps_by_alias steps_of_a_constant wrong_step_of_a_constant wrong_step_of_the_counter rest_of_map_value rest_of_map_value_bad rest_of_stack rest_of_stack_bad rest_is_changed_bad rest_on_one_path_bad end_is_tested end_is_tested_bad rest_is_tested rest_is_tested_bad rest_is_tested_32 rest_bounds_len rest_bounds_len_bad rest_wraps_bad rest_wraps_32_bad rest_is_signed rest_is_signed_le rest_is_signed_le_bad rest_of_packet_bad

use bpf_rs_core::{bpf_object, test_tags};

test_tags! {
    chain_after_other_path:
        __success;
    chain_after_other_path_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    and_mask_with_high_hole:
        __failure,
        __msg("write to stack R1");
    after_constant:
        __success;
    after_constant_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    after_division:
        __success;
    after_division_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    both_edges_are_infeasible:
        __success,
        __retval("0"),
        __xlated("if r3 s< 0x14 goto pc+1"),
        __xlated("goto pc-1"),
        __xlated("r0 = 0");
    walk_down:
        __success;
    walk_down_bad:
        __failure,
        __msg("invalid access to map value, value_size=64 off=-8");
    carry:
        __success;
    carry_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    carry_swapped:
        __success;
    carry_swapped_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    no_carry:
        __success;
    no_carry_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    carry_of_next_number_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    carry_of_double_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    carry_sign_extended_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    carry_16_bits_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    carry_31_bits_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    carry_32_bit_jump_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    borrow:
        __success;
    borrow_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    carry_of_extended_copy_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    carry_of_16_bit_product_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    low_8_bits_of_sum:
        __success;
    low_8_bits_of_sum_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    low_16_bits_of_sum:
        __success;
    low_16_bits_of_sum_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    same_truncation_twice:
        __success;
    same_truncation_twice_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    low_16_bits_tell_low_8_bits:
        __success;
    low_16_bits_tell_low_8_bits_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    low_8_bits_tell_low_16_bits:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    truncation_next_to_sum:
        __success;
    truncation_next_to_sum_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    truncation_with_sign:
        __success;
    truncation_with_sign_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    and_rounds_up:
        __success;
    and_rounds_up_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    and_after_shift:
        __success;
    and_after_shift_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    and_with_hole:
        __success;
    and_with_hole_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    or_const:
        __success;
    or_const_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    xor_const:
        __success;
    xor_const_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_square:
        __success;
    op_square_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_mod:
        __success;
    op_mod_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_div_of_unknown:
        __success;
    op_div_of_unknown_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_shift_by_number:
        __success;
    op_shift_by_number_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_chain:
        __success;
    op_chain_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_twice:
        __success;
    op_twice_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_other_constant:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_other_width:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_operand_is_written:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_reads_truncation_made_later:
        __success;
    op_reads_truncation_made_later_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_reads_truncation_made_before:
        __success;
    op_reads_truncation_made_before_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_reads_truncation_tested_before:
        __success;
    op_reads_truncation_tested_before_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_reads_more_than_was_tested:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_reads_more_than_truncation:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    mod_pow2:
        __success;
    mod_pow2_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    mod_not_pow2:
        __failure,
        __msg("write to stack R1");
    arsh32:
        __success;
    arsh32_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    rsh32_of_wide_number:
        __success;
    rsh32_of_wide_number_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    truncate_then_shift:
        __success;
    truncate_then_shift_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    truncate_then_shift_join:
        __success;
    truncate_then_shift_join_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    and_then_join:
        __success;
    and_then_join_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_then_join:
        __success;
    op_then_join_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    op_on_one_path:
        __failure,
        __msg("write to stack R1");
    sub_quotient_then_join:
        __success;
    sub_quotient_then_join_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    truncate_then_shift_other:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    magic_division:
        __success;
    magic_division_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    ring_mask:
        __success;
    ring_mask_bad:
        __failure,
        __msg("write to stack R1");
    ring_step:
        __success;
    ring_step_bad:
        __failure,
        __msg("write to stack R1");
    ring_down:
        __success;
    ring_does_not_wrap:
        __failure,
        __msg("write to stack R1");
    ring_modulo:
        __success;
    ring_modulo_bad:
        __failure,
        __msg("write to stack R1");
    movsx_keeps_range32:
        __success;
    movsx_keeps_range32_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    sum_of_low_half:
        __success;
    sum_of_low_half_bad:
        __failure,
        __msg("write to stack R1");
    chain_of_adds32:
        __success;
    chain_of_adds32_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    enters_inner_loop_again:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    leftover_without_trip_count:
        __success;
    far_pkt_comes_back:
        __success;
    far_pkt_other_is_tested:
        __failure,
        __msg("invalid access to packet");
    not_zero_then_not_negative:
        __success;
    not_zero_then_not_negative_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    not_8_then_not_negative:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    write_next_to_spill:
        __success;
    write_next_to_spill_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    write_over_high_half_of_spill:
        __success;
    write_over_high_half_of_spill_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    write_over_high_half_read_all:
        __failure,
        __msg("math between fp pointer");
    write_into_low_half_of_spill:
        __failure,
        __msg("write to stack R1");
    records_in_groups:
        __success;
    records_in_groups_bad:
        __failure,
        __msg("invalid access to packet");
    s16_counter_through_zero:
        __success,
        __log_level("2"),
        __not_msg("pass 1"),
        __msg("has trip count 216"),
        __not_msg("pass 1");
    s16_counter_through_zero_bad:
        __failure,
        __msg("write to stack R1");
    index_of_best:
        __success;
    index_of_best_bad:
        __failure,
        __msg("write to stack R1");
    copies_in_control_deps:
        __success,
        __log_level("4"),
        __msg("processed {{[0-9][0-9][0-9][0-9]}} insns");
    copies_in_control_deps_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    sum_in_irreducible_loops:
        __success,
        __log_level("4"),
        __msg("processed {{[0-9][0-9][0-9]}} insns");
    sum_in_irreducible_loops_bad:
        __failure,
        __msg("write to stack R1");
    walk_to_range:
        __success;
    walk_to_range_bad:
        __failure,
        __msg("invalid access to map value");
    cond_then_zero:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    cond_then_zero_bad:
        __failure,
        __msg("write to stack R1");
    cond_of_low_half:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    cond_of_low_half_bad:
        __failure,
        __msg("write to stack R1");
    and_of_two_values:
        __success;
    and_of_two_values_bad:
        __failure,
        __msg("write to stack R1");
    jump_that_does_not_count:
        __failure,
        __msg("invalid write to stack R8 off=0 size=1");
    zero_byte_next_to_spill:
        __success;
    zero_byte_next_to_spill_bad:
        __failure,
        __msg("write to stack R1");
    other_byte_next_to_spill:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    arsh_of_range_over_smax:
        __success;
    arsh_of_range_over_smax_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    arsh32_of_range_over_smax:
        __success;
    arsh32_of_range_over_smax_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    distance_has_step:
        __success;
    distance_has_step_bad:
        __failure,
        __msg("write to stack R1");
    sum_has_step:
        __success;
    sum_has_step_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    sum_has_no_step:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    negative_product_has_step:
        __success;
    negative_product_has_step_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    sum_of_steps_wraps:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    int_goes_to_zero:
        __success;
    int_goes_to_zero_bad:
        __failure,
        __msg("write to stack R1");
    int_goes_through_zero:
        __success;
    int_goes_through_zero_bad:
        __failure,
        __msg("write to stack R1");
    chain_of_sums_then_join:
        __success;
    chain_of_sums_then_join_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    new_id_at_header:
        __success;
    new_id_at_header_bad:
        __failure,
        __msg("invalid access to packet"),
        __log_level("2");
    join_of_widened_state_is_refined:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    near_pointer_keeps_range:
        __success;
    near_pointer_keeps_range_bad:
        __failure,
        __msg("invalid access to packet");
    past_64k_keeps_range:
        __success;
    past_64k_keeps_range_bad:
        __failure,
        __msg("invalid access to packet");
    before_64k_keeps_range:
        __success;
    far_pointer_loses_range:
        __failure,
        __msg("invalid access to packet");
    far_copy_gets_no_range:
        __failure,
        __msg("invalid access to packet");
    range_for_taken_branch:
        __success;
    range_for_taken_branch_bad:
        __failure,
        __msg("invalid access to packet");
    far_pointers_share_no_id:
        __failure,
        __msg("write to stack R1");
    cond_tells_what_is_checked:
        __success;
    cond_tells_what_is_checked_bad:
        __failure,
        __msg("invalid access to packet");
    paths_have_an_equation:
        __success;
    one_path_has_no_equation:
        __failure,
        __log_level("2"),
        __msg("path-sensitive run after pass 0"),
        __msg("write to stack R1");
    shifts_extend_twice:
        __success;
    shifts_extend_twice_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    shifts_extend_what_is_tested:
        __success;
    shifts_extend_what_is_tested_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    shifts_differ:
        __failure,
        __msg("write to stack R1");
    extend_to_64_and_32:
        __success;
    extend_to_64_and_32_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    extend_known_sign:
        __success;
    extend_known_sign_bad:
        __failure,
        __msg("invalid variable-offset write to stack R1");
    two_strides:
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{2} }}insns");
    two_strides_bad:
        __failure,
        __msg("invalid access to packet");
    size_goes_with_cond:
        __caps_unpriv("39 | 12"),
        __success,
        __success_unpriv,
        __xlated_unpriv("nospec"),
        __xlated_unpriv("call");
    size_goes_with_range:
        __caps_unpriv("39 | 12"),
        __success,
        __success_unpriv,
        __xlated_unpriv("nospec"),
        __xlated_unpriv("call");
    call_that_no_run_gets_to:
        __success,
        __retval("0");
    pointer_walks_to_pointer:
        __success;
    pointer_walks_to_pointer_bad:
        __failure,
        __msg("write to stack R1");
    pointer_starts_after_end:
        __failure,
        __msg("write to stack R2");
    pointer_walks_to_other_object:
        __failure,
        __msg("write to stack R2");
    two_trips:
        __success,
        __log_level("4"),
        __msg("processed {{[0-9]{2} }}insns");
    two_trips_bad:
        __failure,
        __msg("invalid read from stack");
    steps_one_walk:
        __success,
        __log_level("4"),
        __msg("processed 15 insns");
    steps_wrong_guess:
        __failure,
        __msg("invalid write to stack");
    steps_by_alias:
        __failure,
        __msg("math between fp pointer and register");
    steps_of_a_constant:
        __success,
        __retval("0");
    wrong_step_of_a_constant:
        __success,
        __retval("0");
    wrong_step_of_the_counter:
        __success,
        __retval("0");
    rest_of_map_value:
        __success;
    rest_of_map_value_bad:
        __failure,
        __msg("memory, len pair leads to invalid memory access");
    rest_of_stack:
        __success;
    rest_of_stack_bad:
        __failure,
        __msg("memory, len pair leads to invalid memory access");
    rest_is_changed_bad:
        __failure,
        __msg("memory, len pair leads to invalid memory access");
    rest_on_one_path_bad:
        __failure,
        __msg("memory, len pair leads to invalid memory access");
    end_is_tested:
        __success;
    end_is_tested_bad:
        __failure,
        __msg("memory, len pair leads to invalid memory access");
    rest_is_tested:
        __success;
    rest_is_tested_bad:
        __failure,
        __msg("memory, len pair leads to invalid memory access");
    rest_is_tested_32:
        __success;
    rest_bounds_len:
        __success;
    rest_bounds_len_bad:
        __failure,
        __msg("memory, len pair leads to invalid memory access");
    rest_wraps_bad:
        __failure,
        __msg("memory, len pair leads to invalid memory access");
    rest_wraps_32_bad:
        __failure,
        __msg("memory, len pair leads to invalid memory access");
    rest_is_signed:
        __success;
    rest_is_signed_le:
        __success;
    rest_is_signed_le_bad:
        __failure,
        __msg("memory, len pair leads to invalid memory access");
    rest_of_packet_bad:
        __failure,
        __msg("invalid access to packet");
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut words: [u64; 8] = [0; 8];

#[link_section = ".bss.bytes"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut bytes: [u8; 65536] = [0; 65536];

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: chain_after_other_path
extern "C" fn chain_after_other_path() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 = w6;",
            "r7 = r6;",
            "r7 >>= 1;",
            "r7 >>= 1;",
            "r7 >>= 1;",
            "r7 >>= 1;",
            "call 5;",
            "if r0 != 0 goto 2f;",
            "r7 >>= 1;",
            "r7 >>= 1;",
            "r7 >>= 1;",
            "if r6 > 1023 goto 9f;",
            "goto 1f;",
            "2:",
            "goto +0;",
            "r0 = 0;",
            "exit;",
            "1:",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: chain_after_other_path_bad
extern "C" fn chain_after_other_path_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 = w6;",
            "r7 = r6;",
            "r7 >>= 1;",
            "r7 >>= 1;",
            "r7 >>= 1;",
            "r7 >>= 1;",
            "call 5;",
            "if r0 != 0 goto 2f;",
            "r7 >>= 1;",
            "r7 >>= 1;",
            "r7 >>= 1;",
            "if r6 > 1023 goto 9f;",
            "goto 1f;",
            "2:",
            "goto +0;",
            "r0 = 0;",
            "exit;",
            "1:",
            "r1 = r10;",
            "r1 += -7;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_mask_with_high_hole
extern "C" fn and_mask_with_high_hole() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 >>= 20;",
            "r2 = 0xfffffffefffffff8 ll;",
            "r7 = r6;",
            "r7 &= r2;",
            "if r6 > 400 goto 9f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: after_constant
extern "C" fn after_constant() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 = w6;",
            "r8 = r6;",
            "r8 &= 3;",
            "r7 = r6;",
            "r7 += r8;",
            "w9 = w6;",
            "w9 += -1;",
            "call 5;",
            "if r0 != 0 goto 1f;",
            "goto 2f;",
            "1:",
            "call 5;",
            "r2 = r0;",
            "r1 = r0;",
            "r1 *= 3;",
            "if r1 < 6 goto 9f;",
            "if r1 > 100 goto 9f;",
            "if r2 > 2 goto 9f;",
            "r0 = r1;",
            "exit;",
            "2:",
            "if r9 > 58 goto 9f;",
            "*(u64 *)(r10 - 72) = r6;",
            "*(u64 *)(r10 - 80) = r8;",
            "r1 = r10;",
            "r1 += -63;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: after_constant_bad
extern "C" fn after_constant_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 = w6;",
            "r8 = r6;",
            "r8 &= 3;",
            "r7 = r6;",
            "r7 += r8;",
            "w9 = w6;",
            "w9 += -1;",
            "call 5;",
            "if r0 != 0 goto 1f;",
            "goto 2f;",
            "1:",
            "call 5;",
            "r2 = r0;",
            "r1 = r0;",
            "r1 *= 3;",
            "if r1 < 6 goto 9f;",
            "if r1 > 100 goto 9f;",
            "if r2 > 2 goto 9f;",
            "r0 = r1;",
            "exit;",
            "2:",
            "if r9 > 58 goto 9f;",
            "*(u64 *)(r10 - 72) = r6;",
            "*(u64 *)(r10 - 80) = r8;",
            "r1 = r10;",
            "r1 += -62;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: after_division
extern "C" fn after_division() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 = w6;",
            "r8 = r6;",
            "r8 &= 3;",
            "r7 = r6;",
            "r7 += r8;",
            "w9 = w6;",
            "w9 += -1;",
            "call 5;",
            "if r0 != 0 goto 1f;",
            "goto 2f;",
            "1:",
            "call 5;",
            "r2 = r0;",
            "r1 = r0;",
            "r1 *= 3;",
            "if r1 < 6 goto 9f;",
            "if r1 > 100 goto 9f;",
            "if r2 > 50 goto 9f;",
            "r1 >>= 1;",
            "r1 += r2;",
            "r0 = r1;",
            "exit;",
            "2:",
            "if r9 > 58 goto 9f;",
            "*(u64 *)(r10 - 72) = r6;",
            "*(u64 *)(r10 - 80) = r8;",
            "r1 = r10;",
            "r1 += -63;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: after_division_bad
extern "C" fn after_division_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 = w6;",
            "r8 = r6;",
            "r8 &= 3;",
            "r7 = r6;",
            "r7 += r8;",
            "w9 = w6;",
            "w9 += -1;",
            "call 5;",
            "if r0 != 0 goto 1f;",
            "goto 2f;",
            "1:",
            "call 5;",
            "r2 = r0;",
            "r1 = r0;",
            "r1 *= 3;",
            "if r1 < 6 goto 9f;",
            "if r1 > 100 goto 9f;",
            "if r2 > 50 goto 9f;",
            "r1 >>= 1;",
            "r1 += r2;",
            "r0 = r1;",
            "exit;",
            "2:",
            "if r9 > 58 goto 9f;",
            "*(u64 *)(r10 - 72) = r6;",
            "*(u64 *)(r10 - 80) = r8;",
            "r1 = r10;",
            "r1 += -62;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: both_edges_are_infeasible
extern "C" fn both_edges_are_infeasible() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 255;",
            "r7 = r0;",
            "r7 >>= 8;",
            "r7 &= 255;",
            "r8 = r0;",
            "r8 >>= 56;",
            "r1 = r6;",
            "r1 -= r7;",
            "r2 = r7;",
            "r2 -= r8;",
            "r3 = r8;",
            "r3 -= r6;",
            "if r1 s< 20 goto 9f;",
            "if r2 s< 20 goto 9f;",
            "if r3 s< 20 goto 9f;",
            "if r6 > 128 goto 1f;",
            "r1 += 1;",
            "1:",
            "r0 = r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r0 += r7;",
            "r0 += r8;",
            "exit;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: walk_down
extern "C" fn walk_down() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r0 &= 0x38;",
            "if r0 == 0 goto 9f;",
            "r1 = {words} ll;",
            "r2 = r1;",
            "r2 += r0;",
            "1:",
            "r0 = *(u64 *)(r2 - 8);",
            "r2 += -8;",
            "if r2 > r1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: walk_down_bad
extern "C" fn walk_down_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r0 &= 0x38;",
            "if r0 == 0 goto 9f;",
            "r1 = {words} ll;",
            "r2 = r1;",
            "r2 += r0;",
            "1:",
            "r0 = *(u64 *)(r2 - 16);",
            "r2 += -8;",
            "if r2 > r1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry
extern "C" fn carry() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "if r2 == r7 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -56;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_bad
extern "C" fn carry_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "if r2 == r7 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -55;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_swapped
extern "C" fn carry_swapped() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "w2 = w7;",
            "if r7 == r2 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -56;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_swapped_bad
extern "C" fn carry_swapped_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "w2 = w7;",
            "if r7 == r2 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -55;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: no_carry
extern "C" fn no_carry() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "if r2 != r7 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: no_carry_bad
extern "C" fn no_carry_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "if r2 != r7 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -63;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_of_next_number_bad
extern "C" fn carry_of_next_number_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "w2 += 1;",
            "if r2 == r7 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -56;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_of_double_bad
extern "C" fn carry_of_double_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "w2 += w2;",
            "if r2 == r7 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -56;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_sign_extended_bad
extern "C" fn carry_sign_extended_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "r2 <<= 32;",
            "r2 s>>= 32;",
            "if r2 == r7 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -56;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_16_bits_bad
extern "C" fn carry_16_bits_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "r2 &= 0xffff;",
            "if r2 == r7 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -56;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_31_bits_bad
extern "C" fn carry_31_bits_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "r2 &= 0x7fffffff;",
            "if r2 == r7 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -56;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_32_bit_jump_bad
extern "C" fn carry_32_bit_jump_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = 0x100000000 ll;",
            "r7 = r6;",
            "r7 &= 63;",
            "r7 += r8;",
            "r7 += -8;",
            "r2 = r7;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "w2 += 1;",
            "if w2 == w7 goto 9f;",
            "r7 -= r8;",
            "r7 = -r7;",
            "r7 += 55;",
            "r1 = r10;",
            "r1 += -56;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: borrow
extern "C" fn borrow() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 15;",
            "r7 += -8;",
            "w2 = w7;",
            "if r2 == r7 goto 9f;",
            "r7 += 8;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: borrow_bad
extern "C" fn borrow_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 15;",
            "r7 += -8;",
            "w2 = w7;",
            "if r2 == r7 goto 9f;",
            "r7 += 8;",
            "r1 = r10;",
            "r1 += -7;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_of_extended_copy_bad
extern "C" fn carry_of_extended_copy_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r3 = r6;",
            "r3 <<= 32;",
            "r3 s>>= 32;",
            "w2 = w6;",
            "if r2 == r3 goto 9f;",
            "r7 = r6;",
            "r7 >>= 32;",
            "if r7 != 0 goto 9f;",
            "r7 = r6;",
            "r7 >>= 28;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_of_16_bit_product_bad
extern "C" fn carry_of_16_bit_product_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 0xffff;",
            "r2 *= 0x10003;",
            "w3 = w6;",
            "w3 *= 0x10003;",
            "if r3 == r2 goto 9f;",
            "if r2 != 0x10003 goto 9f;",
            "r7 = r6;",
            "r7 >>= 16;",
            "r7 &= 15;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: low_8_bits_of_sum
extern "C" fn low_8_bits_of_sum() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 255;",
            "w2 = w7;",
            "w2 += -1;",
            "w2 &= 255;",
            "if w2 > 99 goto 9f;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: low_8_bits_of_sum_bad
extern "C" fn low_8_bits_of_sum_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 255;",
            "w2 = w7;",
            "w2 += -1;",
            "w2 &= 255;",
            "if w2 > 99 goto 9f;",
            "r1 = r10;",
            "r1 += -100;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: low_16_bits_of_sum
extern "C" fn low_16_bits_of_sum() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 0xffff;",
            "w2 = w7;",
            "w2 += -1;",
            "w2 &= 0xffff;",
            "if w2 > 99 goto 9f;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: low_16_bits_of_sum_bad
extern "C" fn low_16_bits_of_sum_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 0xffff;",
            "w2 = w7;",
            "w2 += -1;",
            "w2 &= 0xffff;",
            "if w2 > 99 goto 9f;",
            "r1 = r10;",
            "r1 += -100;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: same_truncation_twice
extern "C" fn same_truncation_twice() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 &= 0xffff;",
            "r6 &= 0xffff;",
            "if r6 > 100 goto 9f;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: same_truncation_twice_bad
extern "C" fn same_truncation_twice_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 &= 0xffff;",
            "r6 &= 0xffff;",
            "if r6 > 100 goto 9f;",
            "r1 = r10;",
            "r1 += -100;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: low_16_bits_tell_low_8_bits
extern "C" fn low_16_bits_tell_low_8_bits() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 255;",
            "r6 &= 0xffff;",
            "if r6 > 100 goto 9f;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: low_16_bits_tell_low_8_bits_bad
extern "C" fn low_16_bits_tell_low_8_bits_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 255;",
            "r6 &= 0xffff;",
            "if r6 > 100 goto 9f;",
            "r1 = r10;",
            "r1 += -100;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: low_8_bits_tell_low_16_bits
extern "C" fn low_8_bits_tell_low_16_bits() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 0xffff;",
            "r6 &= 255;",
            "if r6 > 100 goto 9f;",
            "r1 = r10;",
            "r1 += -256;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: truncation_next_to_sum
extern "C" fn truncation_next_to_sum() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r0 <<= 8;",
            "r8 = r6;",
            "r8 += r0;",
            "r7 = r6;",
            "r7 &= 255;",
            "if r6 > 50 goto 9f;",
            "if r8 == 7 goto 9f;",
            "r1 = r10;",
            "r1 += -51;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: truncation_next_to_sum_bad
extern "C" fn truncation_next_to_sum_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r0 <<= 8;",
            "r8 = r6;",
            "r8 += r0;",
            "r7 = r6;",
            "r7 &= 255;",
            "if r6 > 50 goto 9f;",
            "if r8 == 7 goto 9f;",
            "r1 = r10;",
            "r1 += -50;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: truncation_with_sign
extern "C" fn truncation_with_sign() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 0xffff;",
            "r6 <<= 48;",
            "r6 s>>= 48;",
            "if r6 s< 0 goto 9f;",
            "if r6 s> 100 goto 9f;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: truncation_with_sign_bad
extern "C" fn truncation_with_sign_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 0xffff;",
            "r6 <<= 48;",
            "r6 s>>= 48;",
            "if r6 s< 0 goto 9f;",
            "if r6 s> 100 goto 9f;",
            "r1 = r10;",
            "r1 += -100;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_rounds_up
extern "C" fn and_rounds_up() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 &= 0xffff;",
            "w7 = w6;",
            "w7 += 7;",
            "w7 &= 0x1fff8;",
            "if w6 > 50 goto 9f;",
            "r1 = r10;",
            "r1 += -57;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_rounds_up_bad
extern "C" fn and_rounds_up_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 &= 0xffff;",
            "w7 = w6;",
            "w7 += 7;",
            "w7 &= 0x1fff8;",
            "if w6 > 50 goto 9f;",
            "r1 = r10;",
            "r1 += -56;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_after_shift
extern "C" fn and_after_shift() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 <<= 2;",
            "w7 &= 0x3ffc;",
            "if w6 > 15 goto 9f;",
            "r1 = r10;",
            "r1 += -61;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_after_shift_bad
extern "C" fn and_after_shift_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 <<= 2;",
            "w7 &= 0x3ffc;",
            "if w6 > 15 goto 9f;",
            "r1 = r10;",
            "r1 += -60;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_with_hole
extern "C" fn and_with_hole() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 &= 0xfd;",
            "if w6 > 63 goto 9f;",
            "r1 = r10;",
            "r1 += -62;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_with_hole_bad
extern "C" fn and_with_hole_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 &= 0xfd;",
            "if w6 > 63 goto 9f;",
            "r1 = r10;",
            "r1 += -61;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: or_const
extern "C" fn or_const() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 |= 1;",
            "if w6 > 62 goto 9f;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: or_const_bad
extern "C" fn or_const_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 |= 1;",
            "if w6 > 62 goto 9f;",
            "r1 = r10;",
            "r1 += -63;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: xor_const
extern "C" fn xor_const() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 ^= 1;",
            "if r6 > 62 goto 9f;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: xor_const_bad
extern "C" fn xor_const_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 ^= 1;",
            "if r6 > 62 goto 9f;",
            "r1 = r10;",
            "r1 += -63;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_square
extern "C" fn op_square() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 *= r6;",
            "if r6 > 10 goto 9f;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_square_bad
extern "C" fn op_square_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 *= r6;",
            "if r6 > 10 goto 9f;",
            "r1 = r10;",
            "r1 += -100;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_mod
extern "C" fn op_mod() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 %= 100;",
            "if r6 > 20 goto 9f;",
            "r1 = r10;",
            "r1 += -21;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_mod_bad
extern "C" fn op_mod_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 %= 100;",
            "if r6 > 20 goto 9f;",
            "r1 = r10;",
            "r1 += -20;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_div_of_unknown
extern "C" fn op_div_of_unknown() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 /= 3;",
            "if r6 > 100 goto 9f;",
            "r1 = r10;",
            "r1 += -34;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_div_of_unknown_bad
extern "C" fn op_div_of_unknown_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 /= 3;",
            "if r6 > 100 goto 9f;",
            "r1 = r10;",
            "r1 += -33;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_shift_by_number
extern "C" fn op_shift_by_number() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 7;",
            "r7 = 1;",
            "r7 <<= r6;",
            "if r6 > 5 goto 9f;",
            "r1 = r10;",
            "r1 += -33;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_shift_by_number_bad
extern "C" fn op_shift_by_number_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 7;",
            "r7 = 1;",
            "r7 <<= r6;",
            "if r6 > 5 goto 9f;",
            "r1 = r10;",
            "r1 += -32;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_chain
extern "C" fn op_chain() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 ^= 1;",
            "r7 *= r7;",
            "r7 /= 16;",
            "r7 |= 1;",
            "if r6 > 20 goto 9f;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_chain_bad
extern "C" fn op_chain_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 ^= 1;",
            "r7 *= r7;",
            "r7 /= 16;",
            "r7 |= 1;",
            "if r6 > 20 goto 9f;",
            "r1 = r10;",
            "r1 += -27;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_twice
extern "C" fn op_twice() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 ^= 0x55;",
            "r8 = r6;",
            "r8 ^= 0x55;",
            "if r8 > 10 goto 9f;",
            "r1 = r10;",
            "r1 += -11;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_twice_bad
extern "C" fn op_twice_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 ^= 0x55;",
            "r8 = r6;",
            "r8 ^= 0x55;",
            "if r8 > 10 goto 9f;",
            "r1 = r10;",
            "r1 += -10;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_other_constant
extern "C" fn op_other_constant() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 0xff;",
            "r7 = r6;",
            "r7 ^= 0x55;",
            "r8 = r6;",
            "r8 ^= 0x15;",
            "if r8 > 10 goto 9f;",
            "r1 = r10;",
            "r1 += -11;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_other_width
extern "C" fn op_other_width() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 0xff;",
            "r6 <<= 28;",
            "r7 = r6;",
            "r7 /= 3;",
            "r8 = r6;",
            "w8 /= 3;",
            "r7 >>= 20;",
            "if r8 > 10 goto 9f;",
            "r1 = r10;",
            "r1 += -11;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_operand_is_written
extern "C" fn op_operand_is_written() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 0xf;",
            "r7 = r6;",
            "r7 *= r6;",
            "r6 = r0;",
            "r6 >>= 4;",
            "if r6 > 10 goto 9f;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_reads_truncation_made_later
extern "C" fn op_reads_truncation_made_later() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 0xf8;",
            "r6 &= 0xff;",
            "if r6 > 8 goto 9f;",
            "r1 = r10;",
            "r1 += -9;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_reads_truncation_made_later_bad
extern "C" fn op_reads_truncation_made_later_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 0xf8;",
            "r6 &= 0xff;",
            "if r6 > 8 goto 9f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_reads_truncation_made_before
extern "C" fn op_reads_truncation_made_before() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = r6;",
            "r8 &= 0xff;",
            "r7 = r6;",
            "r7 &= 0xf8;",
            "if r8 > 8 goto 9f;",
            "r1 = r10;",
            "r1 += -9;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_reads_truncation_made_before_bad
extern "C" fn op_reads_truncation_made_before_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = r6;",
            "r8 &= 0xff;",
            "r7 = r6;",
            "r7 &= 0xf8;",
            "if r8 > 8 goto 9f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_reads_truncation_tested_before
extern "C" fn op_reads_truncation_tested_before() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = r6;",
            "r8 &= 0xff;",
            "if r8 > 0xdf goto 9f;",
            "r7 = r6;",
            "r7 &= 0xf0;",
            "r7 >>= 4;",
            "r1 = r10;",
            "r1 += -14;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_reads_truncation_tested_before_bad
extern "C" fn op_reads_truncation_tested_before_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = r6;",
            "r8 &= 0xff;",
            "if r8 > 0xdf goto 9f;",
            "r7 = r6;",
            "r7 &= 0xf0;",
            "r7 >>= 4;",
            "r1 = r10;",
            "r1 += -13;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_reads_more_than_was_tested
extern "C" fn op_reads_more_than_was_tested() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = r6;",
            "r8 &= 0xff;",
            "if r8 > 0xdf goto 9f;",
            "r7 = r6;",
            "r7 &= 0x1f0;",
            "r7 >>= 4;",
            "r1 = r10;",
            "r1 += -14;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_reads_more_than_truncation
extern "C" fn op_reads_more_than_truncation() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 0x1f8;",
            "r6 &= 0xff;",
            "if r6 > 8 goto 9f;",
            "r1 = r10;",
            "r1 += -9;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mod_pow2
extern "C" fn mod_pow2() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 %= 256;",
            "if r6 > 50 goto 9f;",
            "r1 = r10;",
            "r1 += -51;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mod_pow2_bad
extern "C" fn mod_pow2_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 %= 256;",
            "if r6 > 50 goto 9f;",
            "r1 = r10;",
            "r1 += -50;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mod_not_pow2
extern "C" fn mod_not_pow2() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = 0x100000004 ll;",
            "r7 = r6;",
            "r7 %= r2;",
            "if w6 != 0 goto 9f;",
            "w7 = w7;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arsh32
extern "C" fn arsh32() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 s>>= 1;",
            "if w6 s< 1 goto 9f;",
            "if w6 s> 100 goto 9f;",
            "r1 = r10;",
            "r1 += -51;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arsh32_bad
extern "C" fn arsh32_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 s>>= 1;",
            "if w6 s< 1 goto 9f;",
            "if w6 s> 100 goto 9f;",
            "r1 = r10;",
            "r1 += -50;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rsh32_of_wide_number
extern "C" fn rsh32_of_wide_number() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 >>= 1;",
            "if w6 > 100 goto 9f;",
            "r1 = r10;",
            "r1 += -51;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rsh32_of_wide_number_bad
extern "C" fn rsh32_of_wide_number_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 >>= 1;",
            "if w6 > 100 goto 9f;",
            "r1 = r10;",
            "r1 += -50;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: truncate_then_shift
extern "C" fn truncate_then_shift() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 += 7;",
            "r7 <<= 32;",
            "r7 s>>= 32;",
            "r7 >>= 3;",
            "if w6 s< 1 goto 9f;",
            "if w6 s> 500 goto 9f;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: truncate_then_shift_bad
extern "C" fn truncate_then_shift_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 += 7;",
            "r7 <<= 32;",
            "r7 s>>= 32;",
            "r7 >>= 3;",
            "if w6 s< 1 goto 9f;",
            "if w6 s> 500 goto 9f;",
            "r1 = r10;",
            "r1 += -63;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: truncate_then_shift_join
extern "C" fn truncate_then_shift_join() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "if r0 > 5 goto 1f;",
            "w7 = w6;",
            "w7 += 7;",
            "w7 >>= 3;",
            "goto 2f;",
            "1:",
            "r0 = 0;",
            "w7 = w6;",
            "w7 += 7;",
            "w7 >>= 3;",
            "2:",
            "if w6 > 500 goto 9f;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: truncate_then_shift_join_bad
extern "C" fn truncate_then_shift_join_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "if r0 > 5 goto 1f;",
            "w7 = w6;",
            "w7 += 7;",
            "w7 >>= 3;",
            "goto 2f;",
            "1:",
            "r0 = 0;",
            "w7 = w6;",
            "w7 += 7;",
            "w7 >>= 3;",
            "2:",
            "if w6 > 500 goto 9f;",
            "r1 = r10;",
            "r1 += -63;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_then_join
extern "C" fn and_then_join() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 &= 0xf8;",
            "call 5;",
            "r8 = 1;",
            "if r0 != 0 goto 1f;",
            "r8 = 0;",
            "1:",
            "if w6 > 64 goto 9f;",
            "r7 += r8;",
            "r1 = r10;",
            "r1 += -66;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_then_join_bad
extern "C" fn and_then_join_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 &= 0xf8;",
            "call 5;",
            "r8 = 1;",
            "if r0 != 0 goto 1f;",
            "r8 = 0;",
            "1:",
            "if w6 > 64 goto 9f;",
            "r7 += r8;",
            "r1 = r10;",
            "r1 += -65;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_then_join
extern "C" fn op_then_join() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 *= r6;",
            "call 5;",
            "r8 = 1;",
            "if r0 != 0 goto 1f;",
            "r8 = 0;",
            "1:",
            "if r6 > 10 goto 9f;",
            "r7 += r8;",
            "r1 = r10;",
            "r1 += -102;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_then_join_bad
extern "C" fn op_then_join_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 *= r6;",
            "call 5;",
            "r8 = 1;",
            "if r0 != 0 goto 1f;",
            "r8 = 0;",
            "1:",
            "if r6 > 10 goto 9f;",
            "r7 += r8;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: op_on_one_path
extern "C" fn op_on_one_path() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 0xf;",
            "r7 = r6;",
            "r7 *= r6;",
            "call 5;",
            "if r0 != 0 goto 1f;",
            "r7 = 200;",
            "1:",
            "if r6 > 10 goto 9f;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sub_quotient_then_join
extern "C" fn sub_quotient_then_join() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 0xffff;",
            "r2 = r6;",
            "r2 >>= 2;",
            "r7 = r6;",
            "r7 -= r2;",
            "call 5;",
            "r8 = 1;",
            "if r0 != 0 goto 1f;",
            "r8 = 0;",
            "1:",
            "if r6 > 30 goto 9f;",
            "r7 += r8;",
            "r7 += 7;",
            "r1 = r10;",
            "r1 += -39;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sub_quotient_then_join_bad
extern "C" fn sub_quotient_then_join_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 0xffff;",
            "r2 = r6;",
            "r2 >>= 2;",
            "r7 = r6;",
            "r7 -= r2;",
            "call 5;",
            "r8 = 1;",
            "if r0 != 0 goto 1f;",
            "r8 = 0;",
            "1:",
            "if r6 > 30 goto 9f;",
            "r7 += r8;",
            "r7 += 7;",
            "r1 = r10;",
            "r1 += -31;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: truncate_then_shift_other
extern "C" fn truncate_then_shift_other() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "if r0 > 5 goto 1f;",
            "w7 = w6;",
            "w7 += 7;",
            "w7 >>= 3;",
            "goto 2f;",
            "1:",
            "call 5;",
            "w7 = w0;",
            "w7 += 7;",
            "w7 >>= 3;",
            "2:",
            "if w6 > 500 goto 9f;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: magic_division
extern "C" fn magic_division() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "r1 = 0xaaaaaaab ll;",
            "r7 *= r1;",
            "r7 >>= 33;",
            "if w6 > 300 goto 9f;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: magic_division_bad
extern "C" fn magic_division_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "r1 = 0xaaaaaaab ll;",
            "r7 *= r1;",
            "r7 >>= 33;",
            "if w6 > 300 goto 9f;",
            "r1 = r10;",
            "r1 += -100;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ring_mask
extern "C" fn ring_mask() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "r7 += 1;",
            "r7 &= 63;",
            "r6 += 1;",
            "if r6 != 10000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ring_mask_bad
extern "C" fn ring_mask_bad() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -63;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "r7 += 1;",
            "r7 &= 63;",
            "r6 += 1;",
            "if r6 != 10000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ring_step
extern "C" fn ring_step() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -57;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "w7 += 8;",
            "w7 &= 63;",
            "r6 += 1;",
            "if r6 != 10000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ring_step_bad
extern "C" fn ring_step_bad() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -56;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "w7 += 8;",
            "w7 &= 63;",
            "r6 += 1;",
            "if r6 != 10000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ring_down
extern "C" fn ring_down() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "w7 += -1;",
            "w7 &= 63;",
            "r6 += 1;",
            "if r6 != 10000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ring_does_not_wrap
extern "C" fn ring_does_not_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "r7 += 1;",
            "r7 &= 0xfffff;",
            "r6 += 1;",
            "if r6 != 10000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ring_modulo
extern "C" fn ring_modulo() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -60;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "w7 += 1;",
            "r2 = r7;",
            "r3 = 0x88888889 ll;",
            "r2 *= r3;",
            "r2 >>= 37;",
            "w2 *= 60;",
            "w7 -= w2;",
            "r6 += 1;",
            "if r6 != 10000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ring_modulo_bad
extern "C" fn ring_modulo_bad() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -59;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "w7 += 1;",
            "r2 = r7;",
            "r3 = 0x88888889 ll;",
            "r2 *= r3;",
            "r2 >>= 37;",
            "w2 *= 60;",
            "w7 -= w2;",
            "r6 += 1;",
            "if r6 != 10000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: movsx_keeps_range32
extern "C" fn movsx_keeps_range32() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "if w6 s< -100 goto 9f;",
            "if w6 s> 100 goto 9f;",
            "r7 = (s32)r6;",
            "r7 += 100;",
            "r1 = r10;",
            "r1 += -201;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: movsx_keeps_range32_bad
extern "C" fn movsx_keeps_range32_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "if w6 s< -100 goto 9f;",
            "if w6 s> 100 goto 9f;",
            "r7 = (s32)r6;",
            "r7 += 100;",
            "r1 = r10;",
            "r1 += -200;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_of_low_half
extern "C" fn sum_of_low_half() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 <<= 51;",
            "r6 s>>= 51;",
            "if r6 s> 256 goto 9f;",
            "call 5;",
            "r0 &= 7;",
            "r7 = r6;",
            "r7 <<= 32;",
            "r7 >>= 32;",
            "r7 += r0;",
            "w6 += -1;",
            "if w6 > 63 goto 9f;",
            "r1 = r10;",
            "r1 += -72;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_of_low_half_bad
extern "C" fn sum_of_low_half_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 <<= 51;",
            "r6 s>>= 51;",
            "if r6 s> 256 goto 9f;",
            "call 5;",
            "r0 &= 7;",
            "r7 = r6;",
            "r7 <<= 32;",
            "r7 >>= 32;",
            "r7 += r0;",
            "w6 += -1;",
            "if w6 > 63 goto 9f;",
            "r1 = r10;",
            "r1 += -71;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: chain_of_adds32
extern "C" fn chain_of_adds32() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 = w6;",
            "r7 = r6;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "if w6 < 20 goto 9f;",
            "if w6 > 83 goto 9f;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: chain_of_adds32_bad
extern "C" fn chain_of_adds32_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 = w6;",
            "r7 = r6;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "w6 += 1;",
            "if w6 < 20 goto 9f;",
            "if w6 > 83 goto 9f;",
            "r1 = r10;",
            "r1 += -63;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: enters_inner_loop_again
extern "C" fn enters_inner_loop_again() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "if r6 > 64 goto 9f;",
            "if r6 == 0 goto 9f;",
            "r7 = 0;",
            "1:",
            "r1 = {words} ll;",
            "r1 += r7;",
            "r1 = *(u8 *)(r1 + 0);",
            "r2 = 0;",
            "2:",
            "r2 += 1;",
            "r3 = 0;",
            "3:",
            "r3 += 1;",
            "if r3 < r0 goto 3b;",
            "if r2 < r0 goto 2b;",
            "r7 += 1;",
            "if r7 != r6 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: find_level
extern "C" fn find_level() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u64 *)(r1 + 0);",
            "if r2 != 0 goto 2f;",
            "r2 = 1;",
            "1:",
            "r3 = r2;",
            "r3 >>= 4;",
            "*(u64 *)(r1 + 0) = r3;",
            "r2 *= 3;",
            "r3 = *(u64 *)(r1 + 0);",
            "if r3 == 0 goto 1b;",
            "2:",
            "r0 = *(u64 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: leftover_without_trip_count
extern "C" fn leftover_without_trip_count() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r1 = r10;",
            "r1 += -8;",
            "call {find_level};",
            "r1 = {words} ll;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 - 1);",
            "exit;",
            words = sym words,
            find_level = sym find_level,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_pkt_comes_back
extern "C" fn far_pkt_comes_back() {
    unsafe {
        core::arch::asm!(
            "r9 = *(u32 *)(r1 + 76);",
            "r8 = *(u32 *)(r1 + 80);",
            "r7 = 0;",
            "1:",
            "r7 += 1;",
            "r9 += 8;",
            "call 7;",
            "if r0 != 0 goto 1b;",
            "r5 = r9;",
            "r5 += 16;",
            "if r7 > 10 goto 9f;",
            "r4 = r5;",
            "r4 += 8;",
            "if r4 > r8 goto 9f;",
            "r0 = *(u64 *)(r5 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_pkt_other_is_tested
extern "C" fn far_pkt_other_is_tested() {
    unsafe {
        core::arch::asm!(
            "r9 = *(u32 *)(r1 + 76);",
            "r8 = *(u32 *)(r1 + 80);",
            "r7 = 0;",
            "1:",
            "r7 += 1;",
            "r9 += 8;",
            "call 7;",
            "if r0 != 0 goto 1b;",
            "r5 = r9;",
            "r5 += 16;",
            "if r7 > 10 goto 9f;",
            "r4 = r9;",
            "r4 += 8;",
            "if r4 > r8 goto 9f;",
            "r0 = *(u64 *)(r5 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: not_zero_then_not_negative
extern "C" fn not_zero_then_not_negative() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 127;",
            "r6 += -63;",
            "r2 = r6;",
            "r2 += 7;",
            "r2 &= -8;",
            "if r2 == 0 goto 9f;",
            "if r6 s< -7 goto 9f;",
            "if r2 s> 64 goto 9f;",
            "r7 = 64;",
            "r7 -= r2;",
            "r1 = r10;",
            "r1 += -57;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: not_zero_then_not_negative_bad
extern "C" fn not_zero_then_not_negative_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 127;",
            "r6 += -63;",
            "r2 = r6;",
            "r2 += 7;",
            "r2 &= -8;",
            "if r2 == 0 goto 9f;",
            "if r6 s< -7 goto 9f;",
            "if r2 s> 64 goto 9f;",
            "r7 = 64;",
            "r7 -= r2;",
            "r1 = r10;",
            "r1 += -56;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: not_8_then_not_negative
extern "C" fn not_8_then_not_negative() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 127;",
            "r6 += -63;",
            "r2 = r6;",
            "r2 += 7;",
            "r2 &= -8;",
            "if r2 == 8 goto 9f;",
            "if r6 s< -7 goto 9f;",
            "if r2 s> 64 goto 9f;",
            "r7 = 64;",
            "r7 -= r2;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_next_to_spill
extern "C" fn write_next_to_spill() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "*(u32 *)(r10 - 128) = r6;",
            "*(u32 *)(r10 - 124) = 1;",
            "r2 = *(u32 *)(r10 - 128);",
            "if r2 > 7 goto 9f;",
            "r7 = *(u32 *)(r10 - 128);",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_next_to_spill_bad
extern "C" fn write_next_to_spill_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "*(u32 *)(r10 - 128) = r6;",
            "*(u32 *)(r10 - 124) = 1;",
            "r2 = *(u32 *)(r10 - 128);",
            "if r2 > 7 goto 9f;",
            "r7 = *(u32 *)(r10 - 128);",
            "r1 = r10;",
            "r1 += -7;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_over_high_half_of_spill
extern "C" fn write_over_high_half_of_spill() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 7;",
            "*(u64 *)(r10 - 128) = r6;",
            "*(u32 *)(r10 - 124) = -1;",
            "r7 = *(u32 *)(r10 - 128);",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_over_high_half_of_spill_bad
extern "C" fn write_over_high_half_of_spill_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 7;",
            "*(u64 *)(r10 - 128) = r6;",
            "*(u32 *)(r10 - 124) = -1;",
            "r7 = *(u32 *)(r10 - 128);",
            "r1 = r10;",
            "r1 += -7;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_over_high_half_read_all
extern "C" fn write_over_high_half_read_all() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 7;",
            "*(u64 *)(r10 - 128) = r6;",
            "*(u32 *)(r10 - 124) = -1;",
            "r7 = *(u64 *)(r10 - 128);",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: write_into_low_half_of_spill
extern "C" fn write_into_low_half_of_spill() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 7;",
            "*(u64 *)(r10 - 128) = r6;",
            "*(u8 *)(r10 - 125) = 1;",
            "r7 = *(u32 *)(r10 - 128);",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: records_in_groups
extern "C" fn records_in_groups() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32 *)(r1 + 76);",
            "r8 = *(u32 *)(r1 + 80);",
            "r9 = *(u32 *)(r1 + 8);",
            "r6 = 0;",
            "1:",
            "r2 = 0;",
            "2:",
            "if r9 == 1 goto 3f;",
            "if r9 != 2 goto 4f;",
            "3:",
            "r1 = r7;",
            "r1 += r2;",
            "r3 = r1;",
            "r3 += 4;",
            "if r3 > r8 goto 4f;",
            "r9 = *(u8 *)(r1 + 3);",
            "r2 += 4;",
            "if r2 != 64 goto 2b;",
            "4:",
            "r7 += r2;",
            "r1 = r7;",
            "r1 += 2;",
            "if r1 > r8 goto 7f;",
            "r2 = 0;",
            "5:",
            "r1 = r7;",
            "if r9 == 3 goto 6f;",
            "if r9 != 4 goto 7f;",
            "r3 = *(u8 *)(r7 + 1);",
            "r3 <<= 3;",
            "r1 += r3;",
            "6:",
            "r9 = *(u8 *)(r7 + 0);",
            "r7 = r1;",
            "r7 += 8;",
            "if r2 > 4 goto 7f;",
            "r2 += 1;",
            "r1 += 10;",
            "if r1 <= r8 goto 5b;",
            "7:",
            "if r9 != 5 goto 9f;",
            "r6 += 1;",
            "if r6 != 3 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: records_in_groups_bad
extern "C" fn records_in_groups_bad() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32 *)(r1 + 76);",
            "r8 = *(u32 *)(r1 + 80);",
            "r9 = *(u32 *)(r1 + 8);",
            "r6 = 0;",
            "1:",
            "r2 = 0;",
            "2:",
            "if r9 == 1 goto 3f;",
            "if r9 != 2 goto 4f;",
            "3:",
            "r1 = r7;",
            "r1 += r2;",
            "r3 = r1;",
            "r3 += 4;",
            "if r3 > r8 goto 4f;",
            "r9 = *(u8 *)(r1 + 3);",
            "r2 += 4;",
            "if r2 != 64 goto 2b;",
            "4:",
            "r7 += r2;",
            "r1 = r7;",
            "r1 += 2;",
            "if r1 > r8 goto 7f;",
            "r2 = 0;",
            "5:",
            "r1 = r7;",
            "if r9 == 3 goto 6f;",
            "if r9 != 4 goto 7f;",
            "r3 = *(u8 *)(r7 + 1);",
            "r3 <<= 3;",
            "r1 += r3;",
            "6:",
            "r9 = *(u8 *)(r7 + 0);",
            "r7 = r1;",
            "r7 += 8;",
            "if r2 > 4 goto 7f;",
            "r2 += 1;",
            "r1 += 9;",
            "if r1 <= r8 goto 5b;",
            "7:",
            "if r9 != 5 goto 9f;",
            "r6 += 1;",
            "if r6 != 3 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: s16_counter_through_zero
extern "C" fn s16_counter_through_zero() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 &= 255;",
            "w6 += -43;",
            "w3 = 0xfffc;",
            "w2 = -4;",
            "r7 = 0;",
            "if w6 s<= w2 goto 9f;",
            "1:",
            "w1 = w2;",
            "w1 += 4;",
            "r7 = (s32)r1;",
            "r4 = r10;",
            "r4 += -256;",
            "r4 += r7;",
            "*(u8 *)(r4 + 0) = 0;",
            "w3 += 1;",
            "w2 = (s16)w3;",
            "if w6 s> w2 goto 1b;",
            "r1 = r10;",
            "r1 += -216;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: s16_counter_through_zero_bad
extern "C" fn s16_counter_through_zero_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 &= 255;",
            "w6 += -43;",
            "w3 = 0xfffc;",
            "w2 = -4;",
            "r7 = 0;",
            "if w6 s<= w2 goto 9f;",
            "1:",
            "w1 = w2;",
            "w1 += 4;",
            "r7 = (s32)r1;",
            "r4 = r10;",
            "r4 += -256;",
            "r4 += r7;",
            "*(u8 *)(r4 + 0) = 0;",
            "w3 += 1;",
            "w2 = (s16)w3;",
            "if w6 s> w2 goto 1b;",
            "r1 = r10;",
            "r1 += -215;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_of_best
extern "C" fn index_of_best() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = 0xffff;",
            "w6 = 0;",
            "r8 = 0;",
            "1:",
            ".byte 0xe5, 0;",
            ".short 11;",
            ".long 0;",
            "call 5;",
            "r0 &= 255;",
            "w5 = w8;",
            "if w0 > w6 goto 2f;",
            "w5 = w7;",
            "2:",
            "if w0 > w6 goto 3f;",
            "w0 = w6;",
            "3:",
            "w7 = w5;",
            "w6 = w0;",
            "r8 += 1;",
            "if r8 != 400 goto 1b;",
            "w2 = w7;",
            "w2 <<= 16;",
            "w2 s>>= 16;",
            "if w2 s< 0 goto 9f;",
            "r7 &= 0xffff;",
            "r1 = r10;",
            "r1 += -400;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_of_best_bad
extern "C" fn index_of_best_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = 0xffff;",
            "w6 = 0;",
            "r8 = 0;",
            "1:",
            ".byte 0xe5, 0;",
            ".short 11;",
            ".long 0;",
            "call 5;",
            "r0 &= 255;",
            "w5 = w8;",
            "if w0 > w6 goto 2f;",
            "w5 = w7;",
            "2:",
            "if w0 > w6 goto 3f;",
            "w0 = w6;",
            "3:",
            "w7 = w5;",
            "w6 = w0;",
            "r8 += 1;",
            "if r8 != 400 goto 1b;",
            "w2 = w7;",
            "w2 <<= 16;",
            "w2 s>>= 16;",
            "if w2 s< 0 goto 9f;",
            "r7 &= 0xffff;",
            "r1 = r10;",
            "r1 += -399;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copies_in_control_deps
extern "C" fn copies_in_control_deps() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r8 = r0;",
            "r8 &= 255;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x40) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x48) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x50) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x58) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x60) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x68) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x70) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x78) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x80) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x88) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x90) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x98) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xa0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xa8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xb0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xb8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xc0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xc8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xd0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xd8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xe0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xe8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xf0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xf8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x100) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x108) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x110) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x118) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x120) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x128) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x130) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x138) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x140) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x148) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x150) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x158) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x160) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x168) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x170) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x178) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x180) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x188) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x190) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x198) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x1a0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x1a8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x1b0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x1b8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "r1 = *(u64 *)(r10 - 0x40);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x48);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x50);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x58);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x60);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x68);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x70);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x78);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x80);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x88);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x90);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x98);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xa0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xa8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xb0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xb8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xc0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xc8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xd0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xd8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xe0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xe8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xf0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xf8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x100);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x108);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x110);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x118);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x120);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x128);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x130);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x138);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x140);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x148);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x150);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x158);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x160);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x168);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x170);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x178);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x180);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x188);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x190);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x198);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x1a0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x1a8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x1b0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x1b8);",
            "r7 ^= r1;",
            "r1 = 0;",
            "if r6 < 16 goto +1;",
            "r1 = 1;",
            "if r7 == 3 goto 9f;",
            "if r1 != 0 goto 9f;",
            "r7 = r6;",
            "r1 = r10;",
            "r1 += -16;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copies_in_control_deps_bad
extern "C" fn copies_in_control_deps_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r8 = r0;",
            "r8 &= 255;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x40) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x48) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x50) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x58) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x60) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x68) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x70) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x78) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x80) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x88) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x90) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x98) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xa0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xa8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xb0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xb8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xc0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xc8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xd0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xd8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xe0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xe8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xf0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0xf8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x100) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x108) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x110) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x118) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x120) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x128) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x130) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x138) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x140) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x148) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x150) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x158) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x160) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x168) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x170) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x178) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x180) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x188) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x190) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x198) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x1a0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x1a8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x1b0) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "call 5;",
            "r1 = 0;",
            "if r0 == 1 goto +1;",
            "r1 = r7;",
            "*(u64 *)(r10 - 0x1b8) = r1;",
            "if r0 != 1 goto +1;",
            "r7 += r8;",
            "r1 = *(u64 *)(r10 - 0x40);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x48);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x50);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x58);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x60);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x68);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x70);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x78);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x80);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x88);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x90);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x98);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xa0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xa8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xb0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xb8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xc0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xc8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xd0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xd8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xe0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xe8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xf0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0xf8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x100);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x108);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x110);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x118);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x120);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x128);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x130);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x138);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x140);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x148);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x150);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x158);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x160);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x168);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x170);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x178);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x180);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x188);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x190);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x198);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x1a0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x1a8);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x1b0);",
            "r7 ^= r1;",
            "r1 = *(u64 *)(r10 - 0x1b8);",
            "r7 ^= r1;",
            "r1 = 0;",
            "if r6 < 16 goto +1;",
            "r1 = 1;",
            "if r7 == 3 goto 9f;",
            "if r1 != 0 goto 9f;",
            "r7 = r6;",
            "r1 = r10;",
            "r1 += -15;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_in_irreducible_loops
extern "C" fn sum_in_irreducible_loops() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = r6;",
            "r8 &= 255;",
            "r7 = 0;",
            "if r8 == 0 goto 9f;",
            "r8 += -1;",
            "if r6 s< 0 goto 5f;",
            "1:",
            "call 5;",
            "r9 = 0;",
            "if r0 == 1 goto 6f;",
            "2:",
            "call 5;",
            "3:",
            "call 5;",
            "if r0 == 2 goto 4f;",
            "r9 = r0;",
            "r9 &= 7;",
            "r9 += 4;",
            "4:",
            "if r9 > r0 goto 7f;",
            "if r8 == 0 goto 7f;",
            "r1 = r10;",
            "r1 += -256;",
            "r1 += r7;",
            "*(u8 *)(r1 + 1) = 0;",
            "r8 += -1;",
            "r7 += 1;",
            "if r0 > 3 goto 1b;",
            "5:",
            "call 5;",
            "r9 = 7;",
            "if r0 != 4 goto 2b;",
            "6:",
            "goto 3b;",
            "7:",
            "r1 = r10;",
            "r1 += -255;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_in_irreducible_loops_bad
extern "C" fn sum_in_irreducible_loops_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r8 = r6;",
            "r8 &= 255;",
            "r7 = 0;",
            "if r8 == 0 goto 9f;",
            "r8 += -1;",
            "if r6 s< 0 goto 5f;",
            "1:",
            "call 5;",
            "r9 = 0;",
            "if r0 == 1 goto 6f;",
            "2:",
            "call 5;",
            "3:",
            "call 5;",
            "if r0 == 2 goto 4f;",
            "r9 = r0;",
            "r9 &= 7;",
            "r9 += 4;",
            "4:",
            "if r9 > r0 goto 7f;",
            "if r8 == 0 goto 7f;",
            "r1 = r10;",
            "r1 += -256;",
            "r1 += r7;",
            "*(u8 *)(r1 + 1) = 0;",
            "r8 += -1;",
            "r7 += 1;",
            "if r0 > 3 goto 1b;",
            "5:",
            "call 5;",
            "r9 = 7;",
            "if r0 != 4 goto 2b;",
            "6:",
            "goto 3b;",
            "7:",
            "r1 = r10;",
            "r1 += -254;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: walk_to_range
extern "C" fn walk_to_range() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r1 = r0;",
            "r1 &= 31;",
            "r2 = r0;",
            "r2 >>= 63;",
            "r2 += 21844;",
            "r3 = {bytes} ll;",
            "r4 = 0;",
            "1:",
            "if r1 == r2 goto 3f;",
            "r5 = r1;",
            "2:",
            "r0 = *(u8 *)(r3 + 0);",
            "r3 += 1;",
            "r5 += 1;",
            "if r5 != r2 goto 2b;",
            "3:",
            "r4 += 1;",
            "if r4 != 3 goto 1b;",
            "r0 = 0;",
            "exit;",
            bytes = sym bytes,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: walk_to_range_bad
extern "C" fn walk_to_range_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r1 = r0;",
            "r1 &= 31;",
            "r2 = r0;",
            "r2 >>= 63;",
            "r2 += 21845;",
            "r3 = {bytes} ll;",
            "r4 = 0;",
            "1:",
            "if r1 == r2 goto 3f;",
            "r5 = r1;",
            "2:",
            "r0 = *(u8 *)(r3 + 0);",
            "r3 += 1;",
            "r5 += 1;",
            "if r5 != r2 goto 2b;",
            "3:",
            "r4 += 1;",
            "if r4 != 3 goto 1b;",
            "r0 = 0;",
            "exit;",
            bytes = sym bytes,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cond_then_zero
extern "C" fn cond_then_zero() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = 0;",
            "if r6 == 2 goto 1f;",
            "r2 = 1;",
            "1:",
            "if r2 != 0 goto 9f;",
            "r7 = 0;",
            "if r6 == 0 goto 9f;",
            "if r6 != 0 goto 2f;",
            "r7 = 8;",
            "2:",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cond_then_zero_bad
extern "C" fn cond_then_zero_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = 0;",
            "if r6 == 2 goto 1f;",
            "r2 = 1;",
            "1:",
            "if r2 != 0 goto 9f;",
            "r7 = 0;",
            "if r6 == 0 goto 9f;",
            "if r6 != 2 goto 2f;",
            "r7 = 8;",
            "2:",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cond_of_low_half
extern "C" fn cond_of_low_half() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = 0;",
            "if w6 s> -1 goto 1f;",
            "r7 = 100;",
            "1:",
            "call 5;",
            "if w6 s< 0 goto 9f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cond_of_low_half_bad
extern "C" fn cond_of_low_half_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = 0;",
            "if w6 s> -1 goto 1f;",
            "r7 = 100;",
            "1:",
            "call 5;",
            "if w6 s< -1 goto 9f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_of_two_values
extern "C" fn and_of_two_values() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 &= 1;",
            "w6 += -1;",
            "w2 = w6;",
            "w2 &= 255;",
            "if w2 > 7 goto 9f;",
            "r7 = r6;",
            "r7 &= 255;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_of_two_values_bad
extern "C" fn and_of_two_values_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w6 &= 1;",
            "w6 += -1;",
            "w2 = w6;",
            "w2 &= 255;",
            "if w2 > 255 goto 9f;",
            "r7 = r6;",
            "r7 &= 255;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: jump_that_does_not_count
extern "C" fn jump_that_does_not_count() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = 0;",
            "r8 = r10;",
            "r8 += -24;",
            "r9 = r10;",
            "r9 += -256;",
            "1:",
            "r0 = 0;",
            "2:",
            ".byte 0xe5, 0;",
            ".short 2;",
            ".long 0;",
            "r9 += 1;",
            "if r9 == r9 goto 2b;",
            "*(u8 *)(r8 + 0) = r7;",
            "r8 += 8;",
            "if r7 s> r9 goto 1b;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: zero_byte_next_to_spill
extern "C" fn zero_byte_next_to_spill() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "*(u32 *)(r10 - 128) = 5;",
            "*(u8 *)(r10 - 124) = 0;",
            "*(u8 *)(r10 - 123) = r6;",
            "*(u16 *)(r10 - 126) = r6;",
            "r7 = *(u8 *)(r10 - 124);",
            "r1 = r10;",
            "r1 += -1;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: zero_byte_next_to_spill_bad
extern "C" fn zero_byte_next_to_spill_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "*(u32 *)(r10 - 128) = 5;",
            "*(u8 *)(r10 - 124) = 0;",
            "*(u8 *)(r10 - 123) = r6;",
            "*(u16 *)(r10 - 126) = r6;",
            "r7 = *(u8 *)(r10 - 124);",
            "r1 = r10;",
            "r1 += -0;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: other_byte_next_to_spill
extern "C" fn other_byte_next_to_spill() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "*(u32 *)(r10 - 128) = 5;",
            "*(u8 *)(r10 - 124) = 0;",
            "*(u8 *)(r10 - 123) = r6;",
            "r7 = *(u8 *)(r10 - 123);",
            "r1 = r10;",
            "r1 += -1;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arsh_of_range_over_smax
extern "C" fn arsh_of_range_over_smax() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "if r6 > 15 goto 9f;",
            "r7 = r6;",
            "r7 <<= 4;",
            "r7 <<= 56;",
            "r7 s>>= 56;",
            "r7 += 150;",
            "*(u64 *)(r10 - 272) = r6;",
            "r1 = r10;",
            "r1 += -263;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arsh_of_range_over_smax_bad
extern "C" fn arsh_of_range_over_smax_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "if r6 > 15 goto 9f;",
            "r7 = r6;",
            "r7 <<= 4;",
            "r7 <<= 56;",
            "r7 s>>= 56;",
            "r7 += 150;",
            "*(u64 *)(r10 - 272) = r6;",
            "r1 = r10;",
            "r1 += -262;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arsh32_of_range_over_smax
extern "C" fn arsh32_of_range_over_smax() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "if r6 > 15 goto 9f;",
            "w7 = w6;",
            "w7 <<= 4;",
            "w7 <<= 24;",
            "w7 s>>= 24;",
            "w7 += 150;",
            "r1 = r10;",
            "r1 += -263;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arsh32_of_range_over_smax_bad
extern "C" fn arsh32_of_range_over_smax_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "if r6 > 15 goto 9f;",
            "w7 = w6;",
            "w7 <<= 4;",
            "w7 <<= 24;",
            "w7 s>>= 24;",
            "w7 += 150;",
            "r1 = r10;",
            "r1 += -262;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: distance_has_step
extern "C" fn distance_has_step() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 31;",
            "r2 *= 5;",
            "r3 = r6;",
            "r3 >>= 8;",
            "r3 &= 31;",
            "r3 *= 5;",
            "r3 += 200;",
            "r7 = 0;",
            "1:",
            "r7 += 1;",
            "r2 += 5;",
            "if r2 != r3 goto 1b;",
            "r1 = r10;",
            "r1 += -72;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: distance_has_step_bad
extern "C" fn distance_has_step_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 31;",
            "r2 *= 5;",
            "r3 = r6;",
            "r3 >>= 8;",
            "r3 &= 31;",
            "r3 *= 5;",
            "r3 += 200;",
            "r7 = 0;",
            "1:",
            "r7 += 1;",
            "r2 += 5;",
            "if r2 != r3 goto 1b;",
            "r1 = r10;",
            "r1 += -71;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_has_step
extern "C" fn sum_has_step() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 7;",
            "r2 *= 3;",
            "r7 = r6;",
            "r7 >>= 8;",
            "r7 &= 7;",
            "r7 *= 6;",
            "r7 += r2;",
            "if r7 > 20 goto 9f;",
            "r1 = r10;",
            "r1 += -19;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_has_step_bad
extern "C" fn sum_has_step_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 7;",
            "r2 *= 3;",
            "r7 = r6;",
            "r7 >>= 8;",
            "r7 &= 7;",
            "r7 *= 6;",
            "r7 += r2;",
            "if r7 > 20 goto 9f;",
            "r1 = r10;",
            "r1 += -18;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_has_no_step
extern "C" fn sum_has_no_step() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 7;",
            "r2 *= 3;",
            "r7 = r6;",
            "r7 >>= 8;",
            "r7 &= 7;",
            "r7 *= 2;",
            "r7 += r2;",
            "if r7 > 20 goto 9f;",
            "r1 = r10;",
            "r1 += -20;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: negative_product_has_step
extern "C" fn negative_product_has_step() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 7;",
            "r7 *= 3;",
            "r7 += 1;",
            "r7 *= -3;",
            "r7 += 70;",
            "if r7 > 66 goto 9f;",
            "r1 = r10;",
            "r1 += -59;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: negative_product_has_step_bad
extern "C" fn negative_product_has_step_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 &= 7;",
            "r7 *= 3;",
            "r7 += 1;",
            "r7 *= -3;",
            "r7 += 70;",
            "if r7 > 66 goto 9f;",
            "r1 = r10;",
            "r1 += -58;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_of_steps_wraps
extern "C" fn sum_of_steps_wraps() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 7;",
            "r2 *= 3;",
            "r7 = r6;",
            "r7 >>= 8;",
            "r7 &= 1;",
            "r7 *= 3;",
            "r3 = 0xfffffffc ll;",
            "r7 += r3;",
            "w7 += w2;",
            "if r7 > 20 goto 9f;",
            "r1 = r10;",
            "r1 += -20;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: int_goes_to_zero
extern "C" fn int_goes_to_zero() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w2 = w6;",
            "w2 &= 1;",
            "w2 += -6;",
            "w3 = w6;",
            "w3 >>= 1;",
            "w3 &= 1;",
            "w3 += -1;",
            "r7 = 0;",
            "w4 = 0;",
            "1:",
            "w5 = w2;",
            "2:",
            "r7 += 1;",
            "w5 += 1;",
            "if w5 != w3 goto 2b;",
            "w4 += 1;",
            "if w4 != 3 goto 1b;",
            "r1 = r10;",
            "r1 += -19;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: int_goes_to_zero_bad
extern "C" fn int_goes_to_zero_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w2 = w6;",
            "w2 &= 1;",
            "w2 += -6;",
            "w3 = w6;",
            "w3 >>= 1;",
            "w3 &= 1;",
            "w3 += -1;",
            "r7 = 0;",
            "w4 = 0;",
            "1:",
            "w5 = w2;",
            "2:",
            "r7 += 1;",
            "w5 += 1;",
            "if w5 != w3 goto 2b;",
            "w4 += 1;",
            "if w4 != 3 goto 1b;",
            "r1 = r10;",
            "r1 += -18;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: int_goes_through_zero
extern "C" fn int_goes_through_zero() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w2 = w6;",
            "w2 &= 1;",
            "w2 += -9;",
            "w3 = w6;",
            "w3 >>= 1;",
            "w3 &= 1;",
            "w3 += 2000000;",
            "r7 = 0;",
            "1:",
            "r7 += 1;",
            "w2 += 1;",
            "if w2 != w3 goto 1b;",
            "r7 >>= 15;",
            "r1 = r10;",
            "r1 += -62;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: int_goes_through_zero_bad
extern "C" fn int_goes_through_zero_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w2 = w6;",
            "w2 &= 1;",
            "w2 += -9;",
            "w3 = w6;",
            "w3 >>= 1;",
            "w3 &= 1;",
            "w3 += 2000000;",
            "r7 = 0;",
            "1:",
            "r7 += 1;",
            "w2 += 1;",
            "if w2 != w3 goto 1b;",
            "r7 >>= 15;",
            "r1 = r10;",
            "r1 += -61;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: chain_of_sums_then_join
extern "C" fn chain_of_sums_then_join() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 255;",
            "r6 >>= 8;",
            "r1 = r6;",
            "r1 &= 255;",
            "r3 = r2;",
            "r3 += r1;",
            "r6 >>= 8;",
            "r1 = r6;",
            "r1 &= 255;",
            "r4 = r3;",
            "r4 += r1;",
            "r6 >>= 8;",
            "r1 = r6;",
            "r1 &= 255;",
            "r5 = r4;",
            "r5 += r1;",
            "r8 = 0;",
            "if r3 > 100 goto 1f;",
            "r8 = 1;",
            "1:",
            "if r5 > 40 goto 9f;",
            "r7 = r2;",
            "if r3 > r4 goto 9f;",
            "if r8 > r4 goto 9f;",
            "r1 = r10;",
            "r1 += -41;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: chain_of_sums_then_join_bad
extern "C" fn chain_of_sums_then_join_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 255;",
            "r6 >>= 8;",
            "r1 = r6;",
            "r1 &= 255;",
            "r3 = r2;",
            "r3 += r1;",
            "r6 >>= 8;",
            "r1 = r6;",
            "r1 &= 255;",
            "r4 = r3;",
            "r4 += r1;",
            "r6 >>= 8;",
            "r1 = r6;",
            "r1 &= 255;",
            "r5 = r4;",
            "r5 += r1;",
            "r8 = 0;",
            "if r3 > 100 goto 1f;",
            "r8 = 1;",
            "1:",
            "if r5 > 40 goto 9f;",
            "r7 = r2;",
            "if r3 > r4 goto 9f;",
            "if r8 > r4 goto 9f;",
            "r1 = r10;",
            "r1 += -40;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: new_id_at_header
extern "C" fn new_id_at_header() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call 5;",
            "r9 = r0;",
            "r9 >>= 2;",
            "r3 = *(u32 *)(r6 + 8);",
            "r8 = r3;",
            "r3 >>= 26;",
            "r8 &= 0x7fff;",
            "r5 = *(u32 *)(r6 + 76);",
            "r4 = *(u32 *)(r6 + 80);",
            "r2 = r9;",
            "r2 += r3;",
            "r1 = r5;",
            "r1 += r2;",
            "r1 -= r9;",
            "r1 += r9;",
            "r1 -= r9;",
            "r7 = 0;",
            "1:",
            "r0 = r5;",
            "r0 += r8;",
            "if r0 > r4 goto 9f;",
            "if r7 == 0 goto 2f;",
            "r0 = r1;",
            "r0 += 8;",
            "if r0 > r4 goto 9f;",
            "r0 = *(u8 *)(r1 + 7);",
            "2:",
            "r7 += 1;",
            "if r7 < 2 goto 1b;",
            "r0 = r3;",
            "exit;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: new_id_at_header_bad
extern "C" fn new_id_at_header_bad() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call 5;",
            "r9 = r0;",
            "r9 >>= 2;",
            "r3 = *(u32 *)(r6 + 8);",
            "r8 = r3;",
            "r3 >>= 26;",
            "r8 &= 0x7fff;",
            "r5 = *(u32 *)(r6 + 76);",
            "r4 = *(u32 *)(r6 + 80);",
            "r2 = r9;",
            "r2 += r3;",
            "r1 = r5;",
            "r1 += r2;",
            "r1 -= r9;",
            "r1 += r9;",
            "r1 -= r9;",
            "r7 = 0;",
            "1:",
            "r0 = r5;",
            "r0 += r8;",
            "if r0 > r4 goto 9f;",
            "if r7 == 0 goto 2f;",
            "r0 = *(u8 *)(r1 + 7);",
            "2:",
            "r7 += 1;",
            "if r7 < 2 goto 1b;",
            "r0 = r3;",
            "exit;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: join_of_widened_state_is_refined
extern "C" fn join_of_widened_state_is_refined() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 76);",
            "r3 = *(u32 *)(r1 + 80);",
            "r4 = r2;",
            "r4 += 16;",
            "if r4 > r3 goto 9f;",
            "r5 = 0;",
            "r6 = 0;",
            "r7 = 0;",
            "goto 3f;",
            "1:",
            "r2 += 1;",
            "goto 3f;",
            "2:",
            "r2 += 16;",
            "r4 = r2;",
            "r4 += 16;",
            "if r4 > r3 goto +0;",
            "3:",
            "r1 = r10;",
            "r1 += -480;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "r5 += r0;",
            "r6 += 1;",
            "r7 += 12;",
            "if r6 >= 40 goto 8f;",
            "if r6 >= 2 goto 2b;",
            "goto 1b;",
            "8:",
            "if r2 > r3 goto 9f;",
            "r0 = r5;",
            "exit;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: near_pointer_keeps_range
extern "C" fn near_pointer_keeps_range() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 8);",
            "r2 &= 255;",
            "r5 = *(u32 *)(r1 + 80);",
            "r9 = *(u32 *)(r1 + 76);",
            "r9 += r2;",
            "r8 = r9;",
            "r8 += 8;",
            "if r8 > r5 goto 9f;",
            "r4 = 1000 ll;",
            "r8 = r9;",
            "r8 += r4;",
            "if r2 > 100 goto 9f;",
            "r8 -= r4;",
            "r0 = *(u8 *)(r8 + 7);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: near_pointer_keeps_range_bad
extern "C" fn near_pointer_keeps_range_bad() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 8);",
            "r2 &= 255;",
            "r5 = *(u32 *)(r1 + 80);",
            "r9 = *(u32 *)(r1 + 76);",
            "r9 += r2;",
            "r8 = r9;",
            "r8 += 8;",
            "if r8 > r5 goto 9f;",
            "r4 = 1000 ll;",
            "r8 = r9;",
            "r8 += r4;",
            "if r2 > 100 goto 9f;",
            "r8 -= r4;",
            "r0 = *(u8 *)(r8 + 8);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: past_64k_keeps_range
extern "C" fn past_64k_keeps_range() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 8);",
            "r2 &= 255;",
            "r5 = *(u32 *)(r1 + 80);",
            "r9 = *(u32 *)(r1 + 76);",
            "r9 += r2;",
            "r8 = r9;",
            "r8 += 8;",
            "if r8 > r5 goto 9f;",
            "r4 = 70000 ll;",
            "r8 = r9;",
            "r8 += r4;",
            "if r2 > 100 goto 9f;",
            "r8 -= r4;",
            "r0 = *(u8 *)(r8 + 7);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: past_64k_keeps_range_bad
extern "C" fn past_64k_keeps_range_bad() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 8);",
            "r2 &= 255;",
            "r5 = *(u32 *)(r1 + 80);",
            "r9 = *(u32 *)(r1 + 76);",
            "r9 += r2;",
            "r8 = r9;",
            "r8 += 8;",
            "if r8 > r5 goto 9f;",
            "r4 = 70000 ll;",
            "r8 = r9;",
            "r8 += r4;",
            "if r2 > 100 goto 9f;",
            "r8 -= r4;",
            "r0 = *(u8 *)(r8 + 8);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: before_64k_keeps_range
extern "C" fn before_64k_keeps_range() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 8);",
            "r2 &= 255;",
            "r5 = *(u32 *)(r1 + 80);",
            "r9 = *(u32 *)(r1 + 76);",
            "r9 += r2;",
            "r8 = r9;",
            "r8 += 8;",
            "if r8 > r5 goto 9f;",
            "r4 = -70000 ll;",
            "r8 = r9;",
            "r8 += r4;",
            "if r2 > 100 goto 9f;",
            "r8 -= r4;",
            "r0 = *(u8 *)(r8 + 7);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_pointer_loses_range
extern "C" fn far_pointer_loses_range() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 8);",
            "r2 &= 255;",
            "r5 = *(u32 *)(r1 + 80);",
            "r9 = *(u32 *)(r1 + 76);",
            "r9 += r2;",
            "r8 = r9;",
            "r8 += 8;",
            "if r8 > r5 goto 9f;",
            "r4 = 0x7fffffffffffffc0 ll;",
            "r8 = r9;",
            "r8 += r4;",
            "if r2 > 100 goto 9f;",
            "r8 -= r4;",
            "r0 = *(u8 *)(r8 + 100);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_copy_gets_no_range
extern "C" fn far_copy_gets_no_range() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 8);",
            "r2 &= 255;",
            "r5 = *(u32 *)(r1 + 80);",
            "r9 = *(u32 *)(r1 + 76);",
            "r9 += r2;",
            "r4 = 0x7fffffffffffffc0 ll;",
            "r9 += r4;",
            "r8 = r9;",
            "r9 -= r4;",
            "r9 += 8;",
            "if r9 > r5 goto 9f;",
            "if r2 > 100 goto 9f;",
            "*(u64 *)(r10 - 8) = r9;",
            "r8 -= r4;",
            "r0 = *(u8 *)(r8 + 100);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_for_taken_branch
extern "C" fn range_for_taken_branch() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "call 5;",
            "r2 = r0;",
            "r7 = *(u32 *)(r9 + 76);",
            "r8 = *(u32 *)(r9 + 80);",
            "r3 = r2;",
            "r3 *= 3;",
            "*(u64 *)(r10 - 40) = r2;",
            "if r3 > 20000 goto 9f;",
            "r4 = r3;",
            "r4 *= 2;",
            "r2 = r3;",
            "r2 *= 3;",
            "if r4 > 2000 goto 9f;",
            "if r2 < 30 goto 9f;",
            "r5 = *(u8 *)(r9 + 48);",
            "r6 = *(u8 *)(r9 + 48 + 1);",
            "r0 = r3;",
            "r0 += r5;",
            "*(u64 *)(r10 - 8) = r0;",
            "r1 = r3;",
            "r1 += r6;",
            "*(u64 *)(r10 - 16) = r1;",
            "r3 = r1;",
            "r3 /= 2;",
            "*(u64 *)(r10 - 24) = r3;",
            "r1 -= r0;",
            "if r1 s> 0 goto 9f;",
            "r0 -= r3;",
            "if r0 s> 20 goto 9f;",
            "r5 *= 2;",
            "r5 += r4;",
            "r7 += r5;",
            "r6 *= 3;",
            "r6 += r2;",
            "r6 /= 5;",
            "if r7 < r8 goto 1f;",
            "goto 9f;",
            "1:",
            "r0 = *(u8 *)(r7 + 0);",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 += r1;",
            "r1 = *(u64 *)(r10 - 24);",
            "r0 += r1;",
            "r1 = *(u64 *)(r10 - 40);",
            "r0 += r1;",
            "r0 += r6;",
            "r0 += r4;",
            "r0 += r2;",
            "exit;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_for_taken_branch_bad
extern "C" fn range_for_taken_branch_bad() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "call 5;",
            "r2 = r0;",
            "r7 = *(u32 *)(r9 + 76);",
            "r8 = *(u32 *)(r9 + 80);",
            "r3 = r2;",
            "r3 *= 3;",
            "*(u64 *)(r10 - 40) = r2;",
            "if r3 > 20000 goto 9f;",
            "r4 = r3;",
            "r4 *= 2;",
            "r2 = r3;",
            "r2 *= 3;",
            "if r4 > 2000 goto 9f;",
            "if r2 < 30 goto 9f;",
            "r5 = *(u8 *)(r9 + 48);",
            "r6 = *(u8 *)(r9 + 48 + 1);",
            "r0 = r3;",
            "r0 += r5;",
            "*(u64 *)(r10 - 8) = r0;",
            "r1 = r3;",
            "r1 += r6;",
            "*(u64 *)(r10 - 16) = r1;",
            "r3 = r1;",
            "r3 /= 2;",
            "*(u64 *)(r10 - 24) = r3;",
            "r1 -= r0;",
            "if r1 s> 0 goto 9f;",
            "r0 -= r3;",
            "if r0 s> 20 goto 9f;",
            "r5 *= 2;",
            "r5 += r4;",
            "r7 += r5;",
            "r6 *= 3;",
            "r6 += r2;",
            "r6 /= 5;",
            "if r7 < r8 goto 1f;",
            "goto 9f;",
            "1:",
            "r0 = *(u8 *)(r7 + 500);",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 += r1;",
            "r1 = *(u64 *)(r10 - 24);",
            "r0 += r1;",
            "r1 = *(u64 *)(r10 - 40);",
            "r0 += r1;",
            "r0 += r6;",
            "r0 += r4;",
            "r0 += r2;",
            "exit;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_pointers_share_no_id
extern "C" fn far_pointers_share_no_id() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "r7 = 0;",
            "*(u64 *)(r10 - 8) = 0;",
            "*(u64 *)(r10 - 16) = 0;",
            "*(u64 *)(r10 - 32) = -16;",
            "call 5;",
            "r4 = 0x4000000000000010 ll;",
            "if r0 > r4 goto 9f;",
            "r1 = *(u64 *)(r10 - 32);",
            "r0 &= r1;",
            "*(u64 *)(r10 - 24) = r0;",
            "r9 = *(u32 *)(r6 + 76);",
            "r9 += 100;",
            "r9 += r0;",
            "r9 += r0;",
            "r8 = r9;",
            "r8 += -200;",
            "1:",
            "r0 = *(u32 *)(r6 + 8);",
            "if r0 == 0 goto 2f;",
            "r2 = *(u64 *)(r10 - 24);",
            "if r2 != 48 goto 9f;",
            "*(u64 *)(r10 - 40) = r8;",
            "*(u64 *)(r10 - 40) = r9;",
            "r7 = *(u64 *)(r10 - 8);",
            "r0 = *(u64 *)(r10 - 16);",
            "*(u64 *)(r10 - 8) = r0;",
            "*(u64 *)(r10 - 16) = 1000;",
            "r1 = *(u64 *)(r10 - 32);",
            "r1 s>>= 1;",
            "*(u64 *)(r10 - 32) = r1;",
            "call 5;",
            "r4 = 0x4000000000000010 ll;",
            "if r0 > r4 goto 9f;",
            "r1 = *(u64 *)(r10 - 32);",
            "r0 &= r1;",
            "*(u64 *)(r10 - 24) = r0;",
            "r9 = *(u32 *)(r6 + 76);",
            "r9 += 100;",
            "r9 += r0;",
            "r9 += r0;",
            "r8 = r9;",
            "r8 += -200;",
            "goto 1b;",
            "2:",
            "r1 = r10;",
            "r1 += -48;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cond_tells_what_is_checked
extern "C" fn cond_tells_what_is_checked() {
    unsafe {
        core::arch::asm!(
            "r5 = *(u32 *)(r1 + 76);",
            "r4 = *(u32 *)(r1 + 80);",
            "r8 = *(u32 *)(r1 + 8);",
            "r3 = r8;",
            "r3 &= 127;",
            "if r8 > 1000 goto 1f;",
            "r0 = r5;",
            "r0 += 54;",
            "if r0 > r4 goto 9f;",
            "r7 = 1;",
            "r5 += r3;",
            "goto 2f;",
            "1:",
            "r0 = r5;",
            "r0 += 14;",
            "if r0 > r4 goto 9f;",
            "r7 = 0;",
            "r5 += r3;",
            "2:",
            "if r7 == 0 goto 9f;",
            "if r3 > 53 goto 9f;",
            "r0 = *(u8 *)(r5 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cond_tells_what_is_checked_bad
extern "C" fn cond_tells_what_is_checked_bad() {
    unsafe {
        core::arch::asm!(
            "r5 = *(u32 *)(r1 + 76);",
            "r4 = *(u32 *)(r1 + 80);",
            "r8 = *(u32 *)(r1 + 8);",
            "r3 = r8;",
            "r3 &= 127;",
            "if r8 > 1000 goto 1f;",
            "r0 = r5;",
            "r0 += 54;",
            "if r0 > r4 goto 9f;",
            "r7 = 1;",
            "r5 += r3;",
            "goto 2f;",
            "1:",
            "r0 = r5;",
            "r0 += 14;",
            "if r0 > r4 goto 9f;",
            "r7 = 0;",
            "r5 += r3;",
            "2:",
            "if r7 == 0 goto 9f;",
            "if r3 > 54 goto 9f;",
            "r0 = *(u8 *)(r5 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: paths_have_an_equation
extern "C" fn paths_have_an_equation() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r8 &= 255;",
            "call 5;",
            "if r0 > 5 goto 1f;",
            "r7 = r6;",
            "goto 2f;",
            "1:",
            "r7 = r6;",
            "2:",
            "if r6 > 7 goto 9f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: one_path_has_no_equation
extern "C" fn one_path_has_no_equation() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r6 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r8 &= 255;",
            "call 5;",
            "if r0 > 5 goto 1f;",
            "r7 = r8;",
            "goto 2f;",
            "1:",
            "r7 = r6;",
            "2:",
            "if r6 > 7 goto 9f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shifts_extend_twice
extern "C" fn shifts_extend_twice() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w2 = w6;",
            "w2 <<= 24;",
            "w2 s>>= 24;",
            "w7 = w6;",
            "w7 <<= 24;",
            "w7 s>>= 24;",
            "if r2 > 100 goto 9f;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shifts_extend_twice_bad
extern "C" fn shifts_extend_twice_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w2 = w6;",
            "w2 <<= 24;",
            "w2 s>>= 24;",
            "w7 = w6;",
            "w7 <<= 24;",
            "w7 s>>= 24;",
            "if r2 > 100 goto 9f;",
            "r1 = r10;",
            "r1 += -100;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shifts_extend_what_is_tested
extern "C" fn shifts_extend_what_is_tested() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 <<= 16;",
            "w7 s>>= 16;",
            "w2 = w6;",
            "if w2 s> 100 goto 9f;",
            "if w2 s< 3 goto 9f;",
            "r1 = r10;",
            "r1 += -101;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shifts_extend_what_is_tested_bad
extern "C" fn shifts_extend_what_is_tested_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w7 = w6;",
            "w7 <<= 16;",
            "w7 s>>= 16;",
            "w2 = w6;",
            "if w2 s> 100 goto 9f;",
            "if w2 s< 3 goto 9f;",
            "r1 = r10;",
            "r1 += -100;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shifts_differ
extern "C" fn shifts_differ() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "w2 = w6;",
            "w2 <<= 16;",
            "w2 s>>= 16;",
            "w7 = w6;",
            "w7 <<= 24;",
            "w7 s>>= 24;",
            "if r2 > 200 goto 9f;",
            "r1 = r10;",
            "r1 += -128;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: extend_to_64_and_32
extern "C" fn extend_to_64_and_32() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = (s8)r6;",
            "w2 = (s8)w6;",
            "if w2 s> 3 goto 9f;",
            "r7 += 128;",
            "r1 = r10;",
            "r1 += -132;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: extend_to_64_and_32_bad
extern "C" fn extend_to_64_and_32_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = (s8)r6;",
            "w2 = (s8)w6;",
            "if w2 s> 3 goto 9f;",
            "r7 += 128;",
            "r1 = r10;",
            "r1 += -131;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: extend_known_sign
extern "C" fn extend_known_sign() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 65535;",
            "r7 = (s16)r6;",
            "if r2 s> 100 goto 9f;",
            "r1 = r10;",
            "r1 += -128;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: extend_known_sign_bad
extern "C" fn extend_known_sign_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 65535;",
            "r7 = (s16)r6;",
            "if r2 s> 100 goto 9f;",
            "r1 = r10;",
            "r1 += -100;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_strides
extern "C" fn two_strides() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 80);",
            "r5 = *(u32 *)(r1 + 8);",
            "r1 = *(u32 *)(r1 + 76);",
            "r3 = 50;",
            "1:",
            "r4 = r1;",
            "r4 += 8;",
            "if r4 > r2 goto 9f;",
            "if r5 == 7 goto 2f;",
            "r5 = *(u8 *)(r1 + 1);",
            "r5 &= 31;",
            "r5 += 1;",
            "r5 <<= 3;",
            "r4 = r1;",
            "r4 += r5;",
            "2:",
            "r5 = *(u8 *)(r1 + 0);",
            "r1 = r4;",
            "r3 += -1;",
            "if r3 != 0 goto 1b;",
            "r1 += 16;",
            "if r1 > r2 goto 9f;",
            "r0 = *(u8 *)(r4 + 15);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_strides_bad
extern "C" fn two_strides_bad() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 80);",
            "r5 = *(u32 *)(r1 + 8);",
            "r1 = *(u32 *)(r1 + 76);",
            "r3 = 50;",
            "1:",
            "r4 = r1;",
            "r4 += 8;",
            "if r4 > r2 goto 9f;",
            "if r5 == 7 goto 2f;",
            "r5 = *(u8 *)(r1 + 1);",
            "r5 &= 31;",
            "r5 += 1;",
            "r5 <<= 3;",
            "r4 = r1;",
            "r4 += r5;",
            "2:",
            "r5 = *(u8 *)(r1 + 0);",
            "r1 = r4;",
            "r3 += -1;",
            "if r3 != 0 goto 1b;",
            "r1 += 16;",
            "if r1 > r2 goto 9f;",
            "r0 = *(u8 *)(r4 + 16);",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: size_goes_with_cond
extern "C" fn size_goes_with_cond() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 8);",
            "r4 = 8;",
            "r5 = 0;",
            "if r2 > 9 goto 1f;",
            "r4 = 4096;",
            "r5 = 1;",
            "1:",
            "if r5 != 0 goto 9f;",
            "r2 = 0;",
            "r3 = {words} ll;",
            "call 26;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: size_goes_with_range
extern "C" fn size_goes_with_range() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 8);",
            "r4 = 8;",
            "r5 = 0;",
            "if r2 > 9 goto 1f;",
            "r5 = r2;",
            "r5 += 1;",
            "r4 = r5;",
            "r4 *= 4096;",
            "r4 += 8;",
            "1:",
            "if r5 != 0 goto 9f;",
            "r2 = 0;",
            "r3 = {words} ll;",
            "call 26;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_callee
extern "C" fn live_callee() {
    unsafe {
        core::arch::asm!(
            "r0 = 7;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_of_no_run
extern "C" fn callee_of_no_run() {
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: call_that_no_run_gets_to
extern "C" fn call_that_no_run_gets_to() {
    unsafe {
        core::arch::asm!(
            "call {live_callee};",
            "call 5;",
            "r6 = r0;",
            "r6 &= 15;",
            "r7 = r0;",
            "r7 >>= 8;",
            "r7 &= 15;",
            "r8 = r0;",
            "r8 >>= 16;",
            "r8 &= 15;",
            "r0 = 0;",
            "if r6 > 9 goto 9f;",
            "if r7 > 9 goto 9f;",
            "if r8 > 9 goto 9f;",
            "r1 = r6;",
            "r1 -= r7;",
            "if r1 s< 1 goto 9f;",
            "r2 = r7;",
            "r2 -= r8;",
            "if r2 s< 1 goto 9f;",
            "r3 = r8;",
            "r3 -= r6;",
            "if r3 s< 1 goto 9f;",
            "r4 = r8;",
            "r4 -= r6;",
            "r9 = r1;",
            "r9 += r2;",
            "r9 += r3;",
            "r9 += r4;",
            "r9 += r6;",
            "r9 += r7;",
            "r9 += r8;",
            "*(u64 *)(r10 - 8) = r9;",
            "r1 = r10;",
            "r1 += -8;",
            "call {callee_of_no_run};",
            "r0 = 0;",
            "9:",
            "exit;",
            live_callee = sym live_callee,
            callee_of_no_run = sym callee_of_no_run,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pointer_walks_to_pointer
extern "C" fn pointer_walks_to_pointer() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 3;",
            "r2 += r10;",
            "r2 += -128;",
            "r6 >>= 8;",
            "r6 &= 3;",
            "r6 += 4;",
            "r3 = r10;",
            "r3 += -128;",
            "r3 += r6;",
            "r7 = 0;",
            "1:",
            "if r2 == r3 goto 2f;",
            "*(u8 *)(r2 + 0) = 0;",
            "r2 += 1;",
            "r7 += 1;",
            "goto 1b;",
            "2:",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pointer_walks_to_pointer_bad
extern "C" fn pointer_walks_to_pointer_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 3;",
            "r2 += r10;",
            "r2 += -128;",
            "r6 >>= 8;",
            "r6 &= 3;",
            "r6 += 4;",
            "r3 = r10;",
            "r3 += -128;",
            "r3 += r6;",
            "r7 = 0;",
            "1:",
            "if r2 == r3 goto 2f;",
            "*(u8 *)(r2 + 0) = 0;",
            "r2 += 1;",
            "r7 += 1;",
            "goto 1b;",
            "2:",
            "r1 = r10;",
            "r1 += -7;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pointer_starts_after_end
extern "C" fn pointer_starts_after_end() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 7;",
            "r2 += r10;",
            "r2 += -128;",
            "r6 >>= 8;",
            "r6 &= 3;",
            "r6 += 4;",
            "r3 = r10;",
            "r3 += -128;",
            "r3 += r6;",
            "r7 = 0;",
            "1:",
            "if r2 == r3 goto 2f;",
            "*(u8 *)(r2 + 0) = 0;",
            "r2 += 1;",
            "r7 += 1;",
            "goto 1b;",
            "2:",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pointer_walks_to_other_object
extern "C" fn pointer_walks_to_other_object() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r2 = r6;",
            "r2 &= 3;",
            "r2 += r10;",
            "r2 += -128;",
            "r6 >>= 8;",
            "r6 &= 3;",
            "r6 += 4;",
            "r3 = {words} ll;",
            "r3 += -128;",
            "r3 += r6;",
            "r7 = 0;",
            "1:",
            "if r2 == r3 goto 2f;",
            "*(u8 *)(r2 + 0) = 0;",
            "r2 += 1;",
            "r7 += 1;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_trips
extern "C" fn two_trips() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r8 = 0;",
            "1:",
            "r7 = 0;",
            "2:",
            "call 7;",
            "if r0 > 2 goto 3f;",
            "r8 += r0;",
            "r7 += 1;",
            "if r7 != 20 goto 2b;",
            "3:",
            "call 7;",
            "if r0 > 1 goto 4f;",
            "r8 += r0;",
            "4:",
            "r6 += 1;",
            "if r6 != 13 goto 1b;",
            "r0 = 0;",
            "if r8 <= 533 goto 9f;",
            "r0 = *(u64 *)(r10 + 0);",
            "9:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_trips_bad
extern "C" fn two_trips_bad() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r8 = 0;",
            "1:",
            "r7 = 0;",
            "2:",
            "call 7;",
            "if r0 > 2 goto 3f;",
            "r8 += r0;",
            "r7 += 1;",
            "if r7 != 20 goto 2b;",
            "3:",
            "call 7;",
            "if r0 > 1 goto 4f;",
            "r8 += r0;",
            "4:",
            "r6 += 1;",
            "if r6 != 13 goto 1b;",
            "r0 = 0;",
            "if r8 <= 532 goto 9f;",
            "r0 = *(u64 *)(r10 + 0);",
            "9:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: steps_one_walk
extern "C" fn steps_one_walk() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r6;",
            "*(u64 *)(r1 + 0) = 0;",
            "*(u64 *)(r10 - 72) = r6;",
            "call 7;",
            "if r0 == 0 goto 3f;",
            "r6 = r0;",
            "r6 = *(u64 *)(r10 - 72);",
            "3:",
            "r6 += 8;",
            "if r6 != 64 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: steps_wrong_guess
extern "C" fn steps_wrong_guess() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r6;",
            "*(u64 *)(r1 + 0) = 0;",
            "*(u64 *)(r10 - 72) = r6;",
            "call 7;",
            "if r0 == 0 goto 3f;",
            "r6 += 16;",
            "if r0 == 1 goto 3f;",
            "r6 = r0;",
            "r6 = *(u64 *)(r10 - 72);",
            "3:",
            "r6 += 8;",
            "if r6 != 64 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: steps_by_alias
extern "C" fn steps_by_alias() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r6;",
            "*(u64 *)(r1 + 0) = 0;",
            "*(u64 *)(r10 - 72) = r6;",
            "call 7;",
            "if r0 == 0 goto 3f;",
            "r1 = r10;",
            "r1 += -72;",
            "r2 = 56;",
            "lock *(u64 *)(r1 + 0) += r2;",
            "r6 = r0;",
            "r6 = *(u64 *)(r10 - 72);",
            "3:",
            "r6 += 8;",
            "if r6 != 64 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: steps_of_a_constant
extern "C" fn steps_of_a_constant() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "if r7 != 1 goto 2f;",
            "r0 = r6;",
            "2:",
            "r6 += 256;",
            "r6 = (s8)r6;",
            "r7 += 1;",
            "if r7 < 10 goto 1b;",
            "r0 = r6;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: wrong_step_of_a_constant
extern "C" fn wrong_step_of_a_constant() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r1 = -100;",
            "1:",
            "if r6 != 1 goto +2;",
            "w3 = w1;",
            "r0 = r3;",
            "r1 += 1;",
            "r7 = 0;",
            "2:",
            "r1 += -1;",
            "r7 += 1;",
            "if r7 > 3 goto 3f;",
            "r1 += 1;",
            "goto 2b;",
            "3:",
            "r6 += 1;",
            "if r6 < 100 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: wrong_step_of_the_counter
extern "C" fn wrong_step_of_the_counter() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "r6 += 2;",
            "r7 = 0;",
            "2:",
            "r6 += -1;",
            "r7 += 1;",
            "if r7 > 3 goto 3f;",
            "r6 += 1;",
            "goto 2b;",
            "3:",
            "if r6 < 100 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_of_map_value
extern "C" fn rest_of_map_value() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 63;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = 64;",
            "r2 -= r6;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_of_map_value_bad
extern "C" fn rest_of_map_value_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 63;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = 65;",
            "r2 -= r6;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_of_stack
extern "C" fn rest_of_stack() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 63;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r6;",
            "r2 = 64;",
            "r2 -= r6;",
            "r3 = 0;",
            "call 113;",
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
// BPF_NAKED: rest_of_stack_bad
extern "C" fn rest_of_stack_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 63;",
            "r1 = r10;",
            "r1 += -64;",
            "r1 += r6;",
            "r2 = 65;",
            "r2 -= r6;",
            "r3 = 0;",
            "call 113;",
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
// BPF_NAKED: rest_is_changed_bad
extern "C" fn rest_is_changed_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 63;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = 64;",
            "r2 -= r6;",
            "r7 &= 1;",
            "r2 += r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_on_one_path_bad
extern "C" fn rest_on_one_path_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 63;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = 64;",
            "r2 -= r6;",
            "if r7 & 64 goto +3;",
            "r2 = r7;",
            "r2 &= 63;",
            "r2 += 1;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: end_is_tested
extern "C" fn end_is_tested() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 255;",
            "r7 &= 255;",
            "r2 = r6;",
            "r2 += r7;",
            "if r2 > 64 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: end_is_tested_bad
extern "C" fn end_is_tested_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 255;",
            "r7 &= 255;",
            "r2 = r6;",
            "r2 += r7;",
            "if r2 > 65 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_is_tested
extern "C" fn rest_is_tested() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 63;",
            "r7 &= 255;",
            "r2 = 64;",
            "r2 -= r6;",
            "if r7 > r2 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_is_tested_bad
extern "C" fn rest_is_tested_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 63;",
            "r7 &= 255;",
            "r2 = 65;",
            "r2 -= r6;",
            "if r7 > r2 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_is_tested_32
extern "C" fn rest_is_tested_32() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 63;",
            "r7 &= 255;",
            "r2 = 64;",
            "r2 -= r6;",
            "if w2 < w7 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_bounds_len
extern "C" fn rest_bounds_len() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 63;",
            "r2 = 64;",
            "r2 -= r6;",
            "if r7 > r2 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_bounds_len_bad
extern "C" fn rest_bounds_len_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 63;",
            "r2 = 65;",
            "r2 -= r6;",
            "if r7 > r2 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_wraps_bad
extern "C" fn rest_wraps_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 127;",
            "r7 &= 255;",
            "r2 = 64;",
            "r2 -= r6;",
            "if r7 > r2 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_wraps_32_bad
extern "C" fn rest_wraps_32_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 127;",
            "r7 &= 255;",
            "r2 = 64;",
            "r2 -= r6;",
            "if w7 > w2 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_is_signed
extern "C" fn rest_is_signed() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 127;",
            "r7 &= 255;",
            "r2 = 64;",
            "r2 -= r6;",
            "if r7 s> r2 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_is_signed_le
extern "C" fn rest_is_signed_le() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 127;",
            "r7 &= 255;",
            "r2 = 65;",
            "r2 -= r6;",
            "if r2 s<= r7 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_is_signed_le_bad
extern "C" fn rest_is_signed_le_bad() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "call 5;",
            "r7 = r0;",
            "r6 &= 127;",
            "r7 &= 255;",
            "r2 = 66;",
            "r2 -= r6;",
            "if r2 s<= r7 goto 9f;",
            "r1 = {words} ll;",
            "r1 += r6;",
            "r2 = r7;",
            "r3 = 0;",
            "call 113;",
            "9:",
            "r0 = 0;",
            "exit;",
            words = sym words,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rest_of_packet_bad
extern "C" fn rest_of_packet_bad() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "r7 = *(u32 *)(r1 + 80);",
            "r1 = *(u32 *)(r1 + 76);",
            "r6 &= 63;",
            "r1 += r6;",
            "r2 = r1;",
            "r2 += 1;",
            "if r2 > r7 goto 1f;",
            "r2 = 64;",
            "r2 -= r6;",
            "r3 = 0;",
            "r4 = 0;",
            "r5 = 0;",
            "call 28;",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

bpf_object!("GPL");
