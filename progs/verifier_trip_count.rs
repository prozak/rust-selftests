// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/verifier_trip_count.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_trip_count.rs
// (include!d below): global_noop_counter, no_widen_dynptr_kfunc_arg, loop_takes_reference_once.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_trip_count` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: simple_loop1 indirect_write_deletes_equation global_noop_counter global_call_deletes_equation simple_loop2 meet_agrees meet_disagrees carry_step_1 carry_step_3 carry_step_0 carry_ends_loop low_half_wraps_with_carry low_half_is_not_above phi_operands_have_no_defs entry_state_join expr_chain alu_ops_exprs store_load_exprs nested_loop1 nested_loop_hdr_backedge1 nested_loop_hdr_backedge2 nested_loops_shared_header nested_loops_outer_latch_true_branch_to_inner pre_lt post_lt pre_le post_le pre_gt post_gt pre_ge post_ge pre_slt post_slt pre_sle post_sle pre_sgt post_sgt pre_sge post_sge pre_ne post_ne pre_ne_down post_ne_down pre_lt_round pre_le_round pre_gt_round pre_ge_round pre_slt_round pre_sle_round pre_sgt_round pre_sge_round pre_le_eq pre_ge_eq pre_sle_eq pre_sge_eq pre_lt_sign pre_gt_sign pre_lt_false pre_le_false pre_gt_false pre_ge_false pre_slt_false pre_sle_false pre_sgt_false pre_sge_false pre_ne_false pre_lt_dir pre_le_dir pre_lt_dir_high pre_gt_dir pre_ge_dir pre_slt_dir pre_sle_dir pre_sgt_dir pre_sge_dir pre_lt_wrap pre_le_wrap pre_gt_wrap pre_ge_wrap pre_slt_wrap pre_sle_wrap pre_sgt_wrap pre_sge_wrap pre_le_count_ovf pre_ge_count_ovf pre_sle_count_ovf pre_sge_count_ovf pre_ne_rem pre_ne_rem_down pre_ne_wrap_up pre_ne_wrap_down pre_lt_u32_max pre_lt_max_trips pre_lt_too_long pre_lt_step_max pre_gt_step_min pre_ne_step_min pre_lt_zero_step post32_slt post32_sle post32_sgt post32_sge post32_lt post32_le post32_gt post32_ge post32_ne post32_ne_to_m1 post32_ne_to_0 post32_ne_to_m1_2 post32_ne_miss post32_ne_around post32_ge_away post32_ge_away_miss post32_jump_wide post32_zext_gt_wide post32_slt_max post32_slt_wrap post32_sgt_wrap post32_lt_wrap range_lt range_le range_gt range_ge range_slt range_ne_up range_ne_down range_ne_signed range_post_lt range32_slt range32_jump range_post_lt_crosses_0 range_first_after_bound range_long range_first_wraps_s64 range_first_wraps_u32 range_first_wraps_s32 range_lt_wrap range_le_wrap range_gt_wrap range_ge_wrap range_lt_near_max range_lt_near_max_wrap range32_add_wrap range32_ne_far range32_first_is_wide range_lt_dir range_le_dir range_lt_dir_any_first range32_ge_away range32_ge_min range32_le_max range32_zext_sgt_neg range32_zext_slt_wide range32_zext_slt_bit31 range_gt_dir range_ge_dir range_ne_step2 range_ne_step2_bounds range_ne_behind range_ne_mul24 range_ne_mul12 range_ne_first_mul12 range_ne_mul3_plus_range range_ne_mul3_crosses_s64 range_ne_shl1_down range_ne_first_mul24 range_lt_overshoot range_lt_overshoot_crosses_0 range_ne_align8 range32_ne_mul24 range32_ne_mul24_wide sext32_iv sext32_iv_oob sext32_iv_wraps sext32_iv_unsigned_bound zext32_copy_below_0 zext32_iv_below_0 zext32_copy_above_u32_max zext32_copy_above_u32_max_const zext32_copy_wide_step backedges_ne_is_last backedges_ne_is_not_last backedges_end_then_wrap backedges_wrap_then_end backedges_wrap_up_then_end backedges_away_then_again backedges_low32_and_64 backedges_pointer_wraps backedges_same_test backedges_other_bound backedges_other_first backedges_other_op backedges_other_width backedges_no_count backedges_17 backedges_first_is_a_range backedges_two_variables backedges_bound1_is_precise backedges_bound0_is_precise post_cond_jlt mark_bound_precise mark_base_precise eval_expr_small_spill_bound eval_expr_small_spill_bound_fits no_widen_small_spill_counter widen_full_spill_counter widen_acquire_release_counter widen_any_small_spill_leaf widen_any_unallocated_slot widen_any_zero_spill widen_any_misc_slot probe_read_stack widened_reg_is_not_linked kfunc_implicit_arg_in_a_loop kfunc_root widen_subprog_probe_read stack_address_as_a_number widen_overflowing_range eval_expr_unallocated_stack_bound bound_in_rodata bound_in_data post_cond_jlt_with_base latch_base_differs_from_step add_add sub two_shifts_by_32 rsh32_by_reg_32 lsh32_by_reg_32 lsh_by_16 rsh_by_33 arsh_by_32 post_cond_jle post_cond_jge pre_cond_jge post_cond_jne post_cond_jne_neg_step clamp_dependent_overshoot clamp_dependent_overshoot32 pre_cond_je1 post_cond_jne32 post_cond_jne32_overflow post_cond_jne32_full_range post_cond_jne32_base_mismatch post_cond_jne32_neg_step post_cond_jne32_signed_boundary pre_cond_je32 post_cond_alu32_jmp64 post_cond_alu64_jmp32 post_cond_alu32_jmp64_bounded post_cond_alu64_jmp32_bounded one_backedge_two_exits returns_zero loop_around_301_exits correlated_regs nested_loops_precise_var1 nested_loop_with_two_exits exit_loop_into_loop_header enter_nested_loop_from_side nested_irreducible_loop nested_irreducible_loop2 widen_nonconst_base widen_nonconst_base_refined sibling_inner_loops uninit_slot_counter conditional_assignment_on_second_iteration changing_latch_bound conditional_stack_pointer_assignment no_widen_any_map_origin any_stack_origin_callee no_widen_any_stack_origin scrub_slot_callee clamp_callee_state_pruning clamp_nested_loop_state_pruning clamp_nested_unrolled_loop_state_pruning partial_spill32_inc partial_spill16_inc partial_spill32_inc_in_nested_loop partial_spill32_two_slots partial_spill32_flag partial_spill32_copy_of_counter partial_spill32_copy_of_invariant partial_spill32_dead_at_the_head partial_spill32_unknown spill32_inc spill32_second_load spill32_add64 spill32_first_is_a_range spill32_first_is_a_range_pre spill32_first_is_precise spill32_first_is_64bit sext32_iv_hi32_dead sext32_iv_hi32_dead_oob spill32_is_a_stack_offset spill32_unknown_is_a_stack_offset spill32_large_step spill32_sext_load spill32_other_slot conditional_scalar_assignment_gcd and_clears_a_bit and_on_the_right and_0_or_64 zext32_or_nothing and_64_to_127 rsh_on_one_path rsh_then_and lsh_grows same_constant same_wide_constant pointer_is_not_scalar index_tested_after_the_add low_32_bits_of_the_index_tested index_is_constant index_is_constant_that_the_add_refuses index_is_empty outermost_common_base innermost_common_base masked_copy_tested masked_copy_tested_256_is_0 scaled_index_tested_after_the_add scaled_index_tested_after_the_add_oob scaled_index_in_the_other_branch scaled_index_is_32bit scaled_index_is_32bit_and_wraps scalar_is_evaluated scalar_is_evaluated_oob leader_plus_constant leader_plus_constant_oob shifted_index remainder_of_low_32_bits operand_has_a_leader_but_no_value bound_of_loop_above_a_32bit_spill zero_extension_of_low_8_bits two_partial_spills_of_one_value step_of_the_address_base dividend_tested operand_is_overwritten pointer_minus_index pointer_minus_index_oob offset_of_pointer_is_not_scalar product_of_pointer scaled_index_that_the_add_refuses clamp callee_tests_memory_of_caller store_and_clamp callee_writes_memory_of_caller callee_writes_memory_of_caller_oob store_and_test callee_tests_what_it_stored store_next_and_clamp callee_writes_next_field store_alias_and_clamp callee_writes_through_alias callee_writes_through_alias_oob clamp_through_r0 callee_has_the_address_in_r0 append callback_tests_slot_of_caller append_stale callback_tests_stale_copy_of_slot base_plus_index_at_loop_header base_plus_index_at_loop_entry_only base_plus_index_on_backedge_only sign_extension_that_fits copies_get_the_32_bit_range copy_refined_by_jump_with_dead_branch congruent_phis phis_with_other_delta_on_one_path phis_not_linked_on_one_of_three_edges congruent_phis_of_zext32 empty_intersection var_off_dont_overlap spill_32_bits_fill_64_take_low_half spill_32_bits_on_two_paths_fill_64_take_low_half spill_64_bits_fill_32 slot_written_through_a_slice copy_of_a_fill_from_a_slice_buffer slice_buffer_at_two_offsets slice_of_0_bytes_at_variable_offset __kfunc_btf_root linked_at_loop_header linked_at_loop_entry_only irreducible_loop irreducible_loop_fallthrough_pred irreducible_loop_next_bb irreducible_loop_secondary_entry natural_loop_in_irreducible_loop natural_loop_is_secondary_entry added_edge break_pkt_pointers_id widen_stack_spill widen_stack_spill_nested nested_loop_exit_clobbers_reg nested_loop_exit_preserves_reg widen_byte_stack_store widen_stack_fill no_widen_stack_fill_any no_widen_dynptr_kfunc_arg ptr_stack ptr_stack_callee ptr_stack_other_frame ptr_first_is_below_or_at_fp ptr_first_offset_is_wide ptr_bound_offset_is_wide ptr_const_crosses_fp ptr_ne_mul21 ptr_map_value_jmp32 ptr_map_value_alu32_latch ptr_map_value_alu32_latch2 ptr_map_value_alu32_non_latch ptr_packet_meta_other_origin ptr_map_value_two_lookups ptr_map_value_two_lookups_inner_map ptr_map_value ptr_map_value_other_map ptr_mem ptr_mem_other_reservation ptr_buf ptr_buf_other_load ptr_vs_scalar_no_widen no_widen_maybe_null nested_terminating_prune nested_loop_backedge_to_outer_header post_cond_ivar_src dominating_exit_bounds_count post_cond_jlt32_copy index_loaded_in_previous_iteration first_iteration_loads_less loop_takes_reference_every_time loop_takes_reference_once clamp_released_pointer clamp_invalidated_pkt_pointer clamp_pkt_pointer_keeps_no_range clamp_pkt_pointer_keeps_range_of_entry widen_pkt_pointer_step_lowers_umax widen_pkt_pointer_step_lowers_umax_down widen_pkt_pointer_negative_offset clamp_pkt_pointer_step_lowers_umax union_pkt_pointer_var_off_lowers_umax widen_pkt_pointer_keeps_valid_bytes widen_pkt_pointer_beyond_pkt_end sum_of_low_bits sum_of_low_bits_bad start_and_bound_are_ranges index_wraps_around infeasible_state_subsumes_nothing trip_index_does_not_jump_ahead trip_index_stops_at_s64_max ring_index_is_bounded_by_mask ring_index_is_too_large long_chain_of_sums log_of_nested_loops sum_with_product_that_wraps sum_with_product_that_wraps_above path_sensitive_does_not_skip_a_ring path_sensitive_does_not_skip_a_sum each_entry_has_its_threshold each_entry_has_its_threshold_bad threshold_after_inner_loop unknown_sum_body_once known_sum_three_trips

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

// (from the hand file)
// RUSTC_OPT_LEVEL: s

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    simple_loop1:
        __success,
        __log_level("2"),
        __msg("loop at 1 has trip count 11{{$}}");
    indirect_write_deletes_equation:
        __success,
        __log_level("2"),
        __msg("loop at 2 has trip count 11{{$}}");
    global_call_deletes_equation:
        __success,
        __log_level("2"),
        __msg("loop at 3 has trip count 3{{$}}");
    simple_loop2:
        __success,
        __log_level("2"),
        __msg("loop at 2 has trip count 11{{$}}");
    meet_agrees:
        __success,
        __log_level("2"),
        __msg("loop at 2 has trip count 3{{$}}");
    meet_disagrees:
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("loop at 1 has no trip count");
    carry_step_1:
        __not_msg("has no trip count"),
        __msg("has trip count 34{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    carry_step_3:
        __not_msg("has no trip count"),
        __msg("has trip count 34{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    carry_step_0:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    carry_ends_loop:
        __not_msg("has no trip count"),
        __msg("has trip count 34{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    low_half_wraps_with_carry:
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count"),
        __not_msg("has no trip count");
    low_half_is_not_above:
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count"),
        __not_msg("has no trip count");
    phi_operands_have_no_defs:
        __success,
        __log_level("2"),
        __msg("loop at 3 has trip count 10{{$}}");
    entry_state_join:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 2: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}10{{[,)]}}{{.*}}R1={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}7,smax={{([a-z0-9]+=)*}}42{{[,)]}}");
    expr_chain:
        __log_level("2"),
        __msg("loop at 1 has trip count 2{{$}}");
    alu_ops_exprs:
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count");
    store_load_exprs:
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count");
    nested_loop1:
        __success,
        __log_level("2"),
        __msg("loop at 1 has trip count 2{{$}}");
    nested_loop_hdr_backedge1:
        __success,
        __msg("loop at 1"),
        __msg_next("  backedge from 4{{$}}"),
        __msg_next("  first exit to 7"),
        __msg_next("loop at 4, nested in 1"),
        __msg_next("  backedge from 6, latch at 4"),
        __msg_next("  first exit to 1"),
        __msg("to 4: {{.*}}R7={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}2{{[,)]}}"),
        __log_level("2");
    nested_loop_hdr_backedge2:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("loop at 2{{$}}"),
        __msg_next("  backedge from 4{{$}}"),
        __msg_next("  first exit to 6"),
        __msg_next("loop at 3, nested in 2"),
        __msg_next("  backedge from 5, latch at 5"),
        __msg_next("  first exit to 2"),
        __msg("loop at 3 has trip count 2{{$}}");
    nested_loops_shared_header:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("loop at 3{{$}}"),
        __msg("loop at 3 has no trip count");
    nested_loops_outer_latch_true_branch_to_inner:
        __success,
        __log_level("2"),
        __msg("loop at 5 has trip count 5{{$}}"),
        __msg("loop at 1 has trip count 10{{$}}"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post_lt:
        __not_msg("has no trip count"),
        __msg("has trip count 3{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_le:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post_le:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_gt:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post_gt:
        __not_msg("has no trip count"),
        __msg("has trip count 3{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ge:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post_ge:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_slt:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post_slt:
        __not_msg("has no trip count"),
        __msg("has trip count 3{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sle:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post_sle:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sgt:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post_sgt:
        __not_msg("has no trip count"),
        __msg("has trip count 3{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sge:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post_sge:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ne:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post_ne:
        __not_msg("has no trip count"),
        __msg("has trip count 3{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ne_down:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post_ne_down:
        __not_msg("has no trip count"),
        __msg("has trip count 3{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt_round:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_le_round:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_gt_round:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ge_round:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_slt_round:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sle_round:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sgt_round:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sge_round:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_le_eq:
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ge_eq:
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sle_eq:
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sge_eq:
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt_sign:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_gt_sign:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt_false:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_le_false:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_gt_false:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ge_false:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_slt_false:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sle_false:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sgt_false:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sge_false:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ne_false:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt_dir:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_le_dir:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt_dir_high:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_gt_dir:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ge_dir:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_slt_dir:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sle_dir:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sgt_dir:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sge_dir:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_le_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_gt_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ge_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_slt_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sle_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sgt_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sge_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_le_count_ovf:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ge_count_ovf:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sle_count_ovf:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_sge_count_ovf:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ne_rem:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ne_rem_down:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ne_wrap_up:
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ne_wrap_down:
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt_u32_max:
        __not_msg("has no trip count"),
        __msg("has trip count 4294967296{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt_max_trips:
        __not_msg("has no trip count"),
        __msg("has trip count 4294967297{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt_too_long:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt_step_max:
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_gt_step_min:
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_ne_step_min:
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    pre_lt_zero_step:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_slt:
        __not_msg("has no trip count"),
        __msg("has trip count"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_sle:
        __not_msg("has no trip count"),
        __msg("has trip count"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_sgt:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_sge:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_lt:
        __not_msg("has no trip count"),
        __msg("has trip count"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_le:
        __not_msg("has no trip count"),
        __msg("has trip count"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_gt:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_ge:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_ne:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_ne_to_m1:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_ne_to_0:
        __not_msg("has no trip count"),
        __msg("has trip count"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_ne_to_m1_2:
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_ne_miss:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_ne_around:
        __not_msg("has no trip count"),
        __msg("has trip count 4294967293{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_ge_away:
        __not_msg("has no trip count"),
        __msg("has trip count"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_ge_away_miss:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_jump_wide:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_zext_gt_wide:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_slt_max:
        __not_msg("has no trip count"),
        __msg("has trip count 3{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_slt_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_sgt_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post32_lt_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ");
    range_lt:
        __retval("7"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}1,smax={{([a-z0-9]+=)*}}13{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 7{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_le:
        __retval("6"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}11{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_gt:
        __retval("7"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}2,smax={{([a-z0-9]+=)*}}14{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 7{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_ge:
        __retval("7"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}2,smax={{([a-z0-9]+=)*}}14{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 7{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_slt:
        __retval("7"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-5,smax={{([a-z0-9]+=)*}}8{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 7{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_up:
        __retval("7"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}6{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 7{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_down:
        __retval("7"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}4,smax={{([a-z0-9]+=)*}}10{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 7{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_signed:
        __retval("7"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-3,smax={{([a-z0-9]+=)*}}3{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 7{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_post_lt:
        __retval("6"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}3,smax={{([a-z0-9]+=)*}}14{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range32_slt:
        __retval("7"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-5,smax={{([a-z0-9]+=)*}}0xffffffff{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 7{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range32_jump:
        __retval("6"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}3,smax={{([a-z0-9]+=)*}}14{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_post_lt_crosses_0:
        __retval("6"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-1,smax={{([a-z0-9]+=)*}}4{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_first_after_bound:
        __retval("6"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}100{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_long:
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}0x7fffffff{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("loop at {{[0-9]+}} has trip count 2147483{{[0-9]+}}{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_first_wraps_s64:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_first_wraps_u32:
        __not_msg("has no trip count"),
        __msg("has trip count"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_first_wraps_s32:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_lt_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_le_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_gt_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_ge_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_lt_near_max:
        __retval("4"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-27,smax={{([a-z0-9]+=)*}}-1{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_lt_near_max_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range32_add_wrap:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range32_ne_far:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range32_first_is_wide:
        __not_msg("has no trip count"),
        __msg("has trip count 11{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_lt_dir:
        __retval("7"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-2,smax={{([a-z0-9]+=)*}}10{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 7{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_le_dir:
        __retval("7"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-2,smax={{([a-z0-9]+=)*}}10{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 7{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_lt_dir_any_first:
        __retval("1"),
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range32_ge_away:
        __not_msg("has no trip count"),
        __msg("has trip count 17{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range32_ge_min:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range32_le_max:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range32_zext_sgt_neg:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range32_zext_slt_wide:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range32_zext_slt_bit31:
        __msg("has trip count 32{{$}}"),
        __success,
        __log_level("2");
    range_gt_dir:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_ge_dir:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_step2:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_step2_bounds:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_behind:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_mul24:
        __retval("6"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}120{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_mul12:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_first_mul12:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_mul3_plus_range:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_mul3_crosses_s64:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_shl1_down:
        __retval("5"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}2,smax={{([a-z0-9]+=)*}}10{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_first_mul24:
        __retval("6"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}44,smax={{([a-z0-9]+=)*}}84{{[,)]}}"),
        __msg("has trip count 6{{$}}"),
        __success,
        __log_level("2");
    range_lt_overshoot:
        __retval("5"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}1,smax={{([a-z0-9]+=)*}}33{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_lt_overshoot_crosses_0:
        __retval("1"),
        __not_msg("has no trip count"),
        __msg("has trip count 10{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range_ne_align8:
        __retval("6"),
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range32_ne_mul24:
        __retval("5"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}96{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    range32_ne_mul24_wide:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    sext32_iv:
        __success,
        __retval("8"),
        __not_msg("has no trip count"),
        __msg("has trip count 8{{$}}"),
        __not_msg("has no trip count"),
        __log_level("2");
    sext32_iv_oob:
        __failure,
        __msg("R5 !read_ok"),
        __log_level("2");
    sext32_iv_wraps:
        __failure,
        __msg("R5 !read_ok"),
        __log_level("2");
    sext32_iv_unsigned_bound:
        __failure,
        __msg("R5 !read_ok"),
        __log_level("2");
    zext32_copy_below_0:
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-1000,smax={{([a-z0-9]+=)*}}3{{[,)]}}"),
        __failure,
        __msg("R5 !read_ok"),
        __log_level("2");
    zext32_iv_below_0:
        __success,
        __retval("0"),
        __msg("has trip count 2{{$}}"),
        __log_level("2");
    zext32_copy_above_u32_max:
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0xfffffff0,smax={{([a-z0-9]+=)*}}0x100000000{{[,)]}}"),
        __failure,
        __msg("R5 !read_ok"),
        __log_level("2");
    zext32_copy_above_u32_max_const:
        __failure,
        __msg("R5 !read_ok"),
        __log_level("2");
    zext32_copy_wide_step:
        __failure,
        __msg("R5 !read_ok"),
        __log_level("2");
    backedges_ne_is_last:
        __retval("6"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}5{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_ne_is_not_last:
        __not_msg("has no trip count"),
        __msg("has trip count 100{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_end_then_wrap:
        __retval("4"),
        __msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_wrap_then_end:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_wrap_up_then_end:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_away_then_again:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_low32_and_64:
        __retval("5"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}6{{[,)]}}"),
        __msg("has trip count 7{{$}}"),
        __success,
        __log_level("2");
    backedges_pointer_wraps:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_same_test:
        __retval("6"),
        __msg("has trip count 6{{$}}"),
        __success,
        __log_level("2");
    backedges_other_bound:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_other_first:
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_other_op:
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_other_width:
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_no_count:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_17:
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_first_is_a_range:
        __retval("6"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}5{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_two_variables:
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    backedges_bound1_is_precise:
        __msg("has trip count 5{{$}}"),
        __success,
        __log_level("2");
    backedges_bound0_is_precise:
        __msg("has trip count 5{{$}}"),
        __success,
        __log_level("2");
    post_cond_jlt:
        __success,
        __log_level("2"),
        __msg("to 1: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}9{{[,)]}}"),
        __msg("loop at 1 has trip count 10{{$}}"),
        __msg("processed 4 insns");
    mark_bound_precise:
        __failure,
        __log_level("2"),
        __msg("invalid variable-offset read from stack R2");
    mark_base_precise:
        __failure,
        __log_level("2"),
        __msg("invalid variable-offset read from stack R2");
    eval_expr_small_spill_bound:
        __success,
        __log_level("2"),
        __msg("loop at 3 has no trip count");
    eval_expr_small_spill_bound_fits:
        __success,
        __log_level("2"),
        __msg("loop at 3 has no trip count");
    no_widen_small_spill_counter:
        __success,
        __log_level("2"),
        __msg("has no trip count");
    widen_full_spill_counter:
        __success,
        __log_level("2"),
        __msg("to 2: {{.*}}fp-8={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}5,smax={{([a-z0-9]+=)*}}14{{[,)]}}");
    widen_acquire_release_counter:
        __success,
        __log_level("2"),
        __msg("to 2: {{.*}}fp-8={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}5,smax={{([a-z0-9]+=)*}}14{{[,)]}}");
    widen_any_small_spill_leaf:
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("to 6: R6=scalar(smax={{[^)]*}}var_off=(0x0; 0xffffffffffffff01)) "),
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count");
    widen_any_unallocated_slot:
        __success,
        __retval("7"),
        __log_level("2"),
        __msg("to 1: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}2{{[,)]}}"),
        __msg("3: (79) r0 = *(u64 *)(r10 -8)         ; R0=scalar() R10=fp0 loop_stack=1");
    widen_any_zero_spill:
        __success,
        __retval("7"),
        __log_level("2"),
        __msg("to 2: {{.*}}fp-8={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}7{{[,)]}}");
    widen_any_misc_slot:
        __success,
        __retval("7"),
        __log_level("2"),
        __msg("to 2: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}2{{[,)]}}"),
        __msg("3: (79) r1 = *(u64 *)(r10 -8)         ; R1=scalar() R10=fp0 fp-8=m???????");
    widened_reg_is_not_linked:
        __failure,
        __msg("R9 !read_ok");
    kfunc_implicit_arg_in_a_loop:
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("loop at 1 has trip count 4{{$}}");
    widen_subprog_probe_read:
        __success,
        __log_level("2"),
        __msg("to 4: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}9{{[,)]}}");
    stack_address_as_a_number:
        __success,
        __log_level("2"),
        __msg("loop at 2 has trip count 10{{$}}");
    widen_overflowing_range:
        __success,
        __log_level("2"),
        __msg("to 4: {{.*}}R1={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}9{{[,)]}}{{.*}}R6=scalar(var_off=(0x1; 0xfffffffffffffffe))"),
        __msg("loop at 4 has trip count 10{{$}}"),
        __flag("BPF_F_TEST_STATE_FREQ");
    eval_expr_unallocated_stack_bound:
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("loop at 1 has no trip count");
    bound_in_rodata:
        __success,
        __retval("10"),
        __log_level("2"),
        __msg("loop at 3 has trip count 10{{$}}");
    bound_in_data:
        __success,
        __retval("10"),
        __log_level("2"),
        __msg("loop at 3 has trip count 16{{$}}");
    post_cond_jlt_with_base:
        __success,
        __log_level("2"),
        __msg("to 3: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}2,smax={{([a-z0-9]+=)*}}9{{[,)]}}"),
        __msg("3: R0=scalar(smin=umin=smin32=umin32=2,smax=umax=smax32=umax32=9,{{.*}})"),
        __msg("loop at 3 has trip count 8{{$}}"),
        __msg("processed 5 insns");
    latch_base_differs_from_step:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("loop at 1 has trip count 4{{$}}");
    add_add:
        __success,
        __retval("16"),
        __log_level("2"),
        __msg("loop at 1 has trip count 8{{$}}");
    sub:
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("loop at 1 has trip count 8{{$}}");
    two_shifts_by_32:
        __success,
        __retval("16"),
        __log_level("2"),
        __msg("loop at 1 has trip count 8{{$}}");
    rsh32_by_reg_32:
        __failure,
        __msg("R9 !read_ok");
    lsh32_by_reg_32:
        __failure,
        __msg("R9 !read_ok");
    lsh_by_16:
        __failure,
        __msg("R9 !read_ok");
    rsh_by_33:
        __failure,
        __msg("R9 !read_ok");
    arsh_by_32:
        __failure,
        __msg("R9 !read_ok");
    post_cond_jle:
        __success,
        __log_level("2"),
        __msg("to 1: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}10{{[,)]}}"),
        __msg("1: R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=10,{{.*}})"),
        __msg("loop at 1 has trip count 11{{$}}"),
        __msg("processed 4 insns");
    post_cond_jge:
        __success,
        __log_level("2"),
        __msg("to 1: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}9{{[,)]}}"),
        __msg("1: R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=9,{{.*}})"),
        __msg("loop at 1 has trip count 10{{$}}"),
        __msg("processed 5 insns");
    pre_cond_jge:
        __success,
        __log_level("2"),
        __msg("to 1: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}10{{[,)]}}"),
        __msg("1: R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=10,{{.*}})"),
        __msg("loop at 1 has trip count 11{{$}}"),
        __msg("processed 5 insns");
    post_cond_jne:
        __success,
        __log_level("2"),
        __msg("1: R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=2,{{.*}})"),
        __msg("1: (07) r0 += 1                       ; R0=scalar(smin=umin=smin32=umin32=1,smax=umax=smax32=umax32=3,{{.*}})"),
        __msg("2: (55) if r0 != 0x3 goto pc-2"),
        __msg("3: (95) exit"),
        __msg("processed 4 insns");
    post_cond_jne_neg_step:
        __success,
        __log_level("2"),
        __msg("to 1: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}1,smax={{([a-z0-9]+=)*}}3{{[,)]}}"),
        __msg("1: R0=scalar(smin=umin=smin32=umin32=1,smax=umax=smax32=umax32=3,var_off=(0x0; 0x3)) R10=fp0 loop_stack=1"),
        __msg("loop at 1 has trip count 3{{$}}"),
        __msg("processed 4 insns");
    clamp_dependent_overshoot:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 2: {{.*}}R1={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}4{{[,)]}}{{.*}}R3={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}4{{[,)]}}"),
        __msg("from 3 to 4: R1=4 R3=5"),
        __msg("from 6 to 2: pruned"),
        __msg("loop at 2 has trip count 5{{$}}");
    clamp_dependent_overshoot32:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 2: {{.*}}R1={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}4{{[,)]}}{{.*}}R3={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}4{{[,)]}}"),
        __msg("from 3 to 4: R1=4 R3=5"),
        __msg("from 6 to 2: pruned"),
        __msg("loop at 2 has trip count 5{{$}}");
    pre_cond_je1:
        __success,
        __log_level("2"),
        __msg("1: R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=3,{{.*}})"),
        __msg("1: (15) if r0 == 0x3 goto pc+2"),
        __msg("1: R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=2,{{.*}})"),
        __msg("2: (07) r0 += 1                       ; R0=scalar(smin=umin=smin32=umin32=1,smax=umax=smax32=umax32=3,{{.*}})"),
        __msg("3: (05) goto pc-3"),
        __msg("from 1 to 4: R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=3,{{.*}}step=0+3)"),
        __msg("4: (95) exit"),
        __msg("processed 5 insns");
    post_cond_jne32:
        __success,
        __log_level("2"),
        __msg("1: R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=2,{{.*}})"),
        __msg("1: (04) w0 += 1                       ; R0=scalar(smin=umin=smin32=umin32=1,smax=umax=smax32=umax32=3,{{.*}})"),
        __msg("2: (56) if w0 != 0x3 goto pc-2"),
        __msg("3: (95) exit"),
        __msg("processed 4 insns");
    post_cond_jne32_overflow:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("entering loop 1"),
        __msg("to 1: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}2,smax={{([a-z0-9]+=)*}}0xffffffff{{[,)]}}"),
        __msg("1: R0=scalar(smin=umin=2,smax=umax=0xffffffff,smin32=-1,smax32=2,{{.*}})"),
        __msg("loop at 1 has trip count 2{{$}}");
    post_cond_jne32_full_range:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 2: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}0xffffffff{{[,)]}}"),
        __msg("loop at 2 has trip count 1431655767{{$}}");
    post_cond_jne32_base_mismatch:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 1: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-6,smax={{([a-z0-9]+=)*}}0xfffffff7{{[,)]}}"),
        __msg("loop at 1 has trip count 2{{$}}");
    post_cond_jne32_neg_step:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 1: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}0xffffffff{{[,)]}}"),
        __msg("loop at 1 has trip count 2{{$}}");
    post_cond_jne32_signed_boundary:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("2: R0=scalar(umin=3,umax=0x8000000000000001,"),
        __msg("loop at 2 has trip count 2{{$}}");
    pre_cond_je32:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 1: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}3{{[,)]}}"),
        __msg("loop at 1 has trip count 4{{$}}"),
        __msg("4: R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=3,{{.*}}step=0+3)");
    post_cond_alu32_jmp64:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("loop at 4 has no trip count");
    post_cond_alu64_jmp32:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("loop at 2 has no trip count");
    post_cond_alu32_jmp64_bounded:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 3: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0xfffffffc,smax={{([a-z0-9]+=)*}}0xfffffffe{{[,)]}}"),
        __msg("loop at 3 has trip count 3{{$}}");
    post_cond_alu64_jmp32_bounded:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 1: {{.*}}R0={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-6,smax={{([a-z0-9]+=)*}}-2{{[,)]}}"),
        __msg("loop at 1 has trip count 3{{$}}");
    one_backedge_two_exits:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("loop at 1 has trip count 3{{$}}");
    loop_around_301_exits:
        __success,
        __log_level("2"),
        __msg("loop at 2 has trip count 4{{$}}");
    correlated_regs:
        __success,
        __log_level("2"),
        __msg("11: R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=7,var_off=(0x0; 0x7)) R1=scalar(smin=smin32=0,smax=umax=smax32=umax32=14,var_off=(0x0; 0xe),step=0+2)"),
        __msg("16: (a5) if r0 < 0x8 goto pc-6"),
        __not_msg("{{^}}11:"),
        __msg("exiting loop 11"),
        __msg("17: (95) exit");
    nested_loops_precise_var1:
        __success,
        __log_level("2"),
        __msg("19: (72) *(u8 *)(r4 +0) = 1           ; R4=map_value(id={{.*}},map=map,ks=4,vs=1024,imm=16)"),
        __not_msg("19: "),
        __msg("processed 57 insns");
    nested_loop_with_two_exits:
        __success,
        __log_level("2"),
        __msg("loop at 6 has trip count 100{{$}}"),
        __msg("loop at 4 has trip count 100{{$}}"),
        __msg("loop at 2 has trip count 100{{$}}"),
        __msg("processed 14 insns");
    exit_loop_into_loop_header:
        __success,
        __log_level("2"),
        __msg("loop at 4 has trip count 10{{$}}");
    enter_nested_loop_from_side:
        __log_level("2"),
        __msg("loop at 5"),
        __msg("loop at 6, nested in 5"),
        __msg("loop at 11, irreducible"),
        __msg("loop at 12, nested in 11"),
        __not_msg("has no trip count"),
        __msg("loop at 12 has trip count 3{{$}}"),
        __not_msg("has no trip count"),
        __msg("loop at 11 has trip count 4{{$}}"),
        __not_msg("has no trip count");
    nested_irreducible_loop:
        __success,
        __log_level("2"),
        __msg("loop at 1{{$}}"),
        __msg("loop at 5, nested in 1, irreducible"),
        __msg("loop at 11, nested in 5"),
        __msg("to 11: {{.*}}R9={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}2{{[,)]}}");
    nested_irreducible_loop2:
        __success,
        __log_level("2"),
        __msg("loop at 1 has trip count 4{{$}}");
    widen_nonconst_base:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 4: {{.*}}R7={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}18{{[,)]}}"),
        __msg("R7=scalar(smin=smin32=0,smax=umax=smax32=umax32=18,var_off=(0x0; 0x1e))");
    widen_nonconst_base_refined:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("5: R7=scalar({{.*}}smax=umax=smax32=umax32=20,var_off=(0x0; 0x1c))"),
        __msg("loop at 5 has trip count 3{{$}}");
    sibling_inner_loops:
        __success,
        __log_level("2"),
        __msg("to 1: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}3{{[,)]}}"),
        __msg("to 2: {{.*}}R7={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}2{{[,)]}}"),
        __msg("exiting loop 2"),
        __msg("entering loop 4"),
        __msg("to 4: {{.*}}R7={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}1,smax={{([a-z0-9]+=)*}}3{{[,)]}}");
    uninit_slot_counter:
        __success,
        __log_level("2"),
        __msg("has no trip count");
    conditional_assignment_on_second_iteration:
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("2: {{.*}}R7=scalar(smin=umin=smin32=umin32=5,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)"),
        __msg("7: R7=scalar(smin=umin=smin32=umin32=5,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)"),
        __msg("invalid read from stack R10 off=0 size=8");
    changing_latch_bound:
        __success,
        __log_level("2"),
        __msg("loop at 2 has trip count 100{{$}}");
    conditional_stack_pointer_assignment:
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("to 7: {{.*}}R7={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-16,smax={{([a-z0-9]+=)*}}-8{{[,)]}}"),
        __msg("7: {{.*}}R7=fp(smin=smin32=-16,smax=smax32=-8,"),
        __msg("12: R7=fp(smin=smin32=-16,smax=smax32=-8,");
    no_widen_any_map_origin:
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("loop at 17 has trip count 3{{$}}");
    no_widen_any_stack_origin:
        __success,
        __retval("0"),
        __log_level("2"),
        __not_msg("has no trip count");
    clamp_callee_state_pruning:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 3: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}9{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 10{{$}}"),
        __not_msg("has no trip count");
    clamp_nested_loop_state_pruning:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 3: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}9{{[,)]}}"),
        __msg("to 4: {{.*}}R7={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}2{{[,)]}}");
    clamp_nested_unrolled_loop_state_pruning:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 3: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}9{{[,)]}}"),
        __msg("loop at 5 has trip count 2{{$}}");
    partial_spill32_inc:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 10{{$}}"),
        __not_msg("has no trip count");
    partial_spill16_inc:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 10{{$}}"),
        __not_msg("has no trip count");
    partial_spill32_inc_in_nested_loop:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 10{{$}}"),
        __not_msg("has no trip count");
    partial_spill32_two_slots:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 10{{$}}"),
        __not_msg("has no trip count");
    partial_spill32_flag:
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}0xf423f{{[,)]}}"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 1000000{{$}}"),
        __not_msg("has no trip count");
    partial_spill32_copy_of_counter:
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}0xf423f{{[,)]}}"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 1000000{{$}}"),
        __not_msg("has no trip count");
    partial_spill32_copy_of_invariant:
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}0xf423f{{[,)]}}"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 1000000{{$}}"),
        __not_msg("has no trip count");
    partial_spill32_dead_at_the_head:
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}0xf423f{{[,)]}}"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 1000000{{$}}"),
        __not_msg("has no trip count");
    partial_spill32_unknown:
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}0xf423f{{[,)]}}"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 1000000{{$}}"),
        __not_msg("has no trip count");
    spill32_inc:
        __retval("5"),
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    spill32_second_load:
        __retval("5"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}fp-8={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}4{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    spill32_add64:
        __retval("5"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}fp-8={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}4{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    spill32_first_is_a_range:
        __retval("6"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}fp-8={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}5{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 6{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    spill32_first_is_a_range_pre:
        __retval("7"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}fp-8={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}6{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 7{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    spill32_first_is_precise:
        __msg("has trip count 5{{$}}"),
        __success,
        __log_level("2");
    spill32_first_is_64bit:
        __retval("5"),
        __not_msg("has no trip count"),
        __msg("to {{[0-9]+}}: {{.*}}fp-8={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}4{{[,)]}}"),
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    sext32_iv_hi32_dead:
        __success,
        __retval("8"),
        __msg("to {{[0-9]+}}: {{.*}}fp-16={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}7{{[,)]}}"),
        __msg("has trip count 8{{$}}"),
        __log_level("2");
    sext32_iv_hi32_dead_oob:
        __failure,
        __msg("R5 !read_ok"),
        __log_level("2");
    spill32_is_a_stack_offset:
        __msg("to {{[0-9]+}}: {{.*}}fp-8={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}24{{[,)]}}"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count");
    spill32_unknown_is_a_stack_offset:
        __msg("to {{[0-9]+}}: {{.*}}fp-8={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}0xffffffff{{[,)]}}"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 1000000{{$}}"),
        __not_msg("has no trip count");
    spill32_large_step:
        __not_msg("has no trip count"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count");
    spill32_sext_load:
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    spill32_other_slot:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    conditional_scalar_assignment_gcd:
        __success,
        __retval("1"),
        __log_level("2"),
        __msg("r7 += 1 {{.*}}step=1+6)"),
        __msg("r8 += 1 {{.*}}step=1+9)"),
        __msg("to 9: {{.*}}R7={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}1,smax={{([a-z0-9]+=)*}}28{{[,)]}}"),
        __msg("9: {{.*}}R7=scalar({{.*}},step=1+3)"),
        __msg("14: R7=scalar({{.*}},step=1+3)");
    and_clears_a_bit:
        __not_msg("has no trip count"),
        __msg("R7=scalar({{.*}}var_off=(0x0; 0xff))"),
        __not_msg("has no trip count"),
        __msg("has trip count 8{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    and_on_the_right:
        __not_msg("has no trip count"),
        __msg("R7=scalar({{.*}}var_off=(0x0; 0xff))"),
        __not_msg("has no trip count"),
        __msg("has trip count 8{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    and_0_or_64:
        __not_msg("has no trip count"),
        __msg("R7=scalar({{.*}}var_off=(0x0; 0x40))"),
        __not_msg("has no trip count"),
        __msg("has trip count 8{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    zext32_or_nothing:
        __not_msg("has no trip count"),
        __msg("R7=scalar({{.*}}var_off=(0x0; 0xffffffffffffff))"),
        __not_msg("has no trip count"),
        __msg("has trip count 8{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    and_64_to_127:
        __msg("to {{[0-9]+}}: {{.*}}R7={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}64,smax={{([a-z0-9]+=)*}}127{{[,)]}}"),
        __success,
        __log_level("2");
    rsh_on_one_path:
        __not_msg("has no trip count"),
        __msg("R7=scalar({{.*}}var_off=(0x0; 0xff))"),
        __not_msg("has no trip count"),
        __msg("has trip count 8{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    rsh_then_and:
        __not_msg("has no trip count"),
        __msg("R7=scalar({{.*}}var_off=(0x0; 0xff))"),
        __not_msg("has no trip count"),
        __msg("has trip count 8{{$}}"),
        __not_msg("has no trip count"),
        __success,
        __log_level("2");
    lsh_grows:
        __msg("R7=scalar() "),
        __success,
        __log_level("2");
    same_constant:
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}7{{[,)]}}"),
        __success,
        __log_level("2");
    same_wide_constant:
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}7{{[,)]}}"),
        __success,
        __log_level("2");
    pointer_is_not_scalar:
        __failure;
    index_tested_after_the_add:
        __success,
        __retval("0");
    low_32_bits_of_the_index_tested:
        __failure,
        __msg("R1 unbounded memory access");
    index_is_constant:
        __success,
        __retval("0");
    index_is_constant_that_the_add_refuses:
        __failure,
        __msg("dynptr has to be at a constant offset");
    index_is_empty:
        __success,
        __retval("0"),
        __flag("BPF_F_TEST_REG_INVARIANTS");
    outermost_common_base:
        __success,
        __retval("0");
    innermost_common_base:
        __failure,
        __msg("unbounded min value");
    masked_copy_tested:
        __success,
        __retval("0");
    masked_copy_tested_256_is_0:
        __failure,
        __msg("invalid access to map value");
    scaled_index_tested_after_the_add:
        __success,
        __retval("0");
    scaled_index_tested_after_the_add_oob:
        __failure,
        __msg("invalid access to map value");
    scaled_index_in_the_other_branch:
        __failure,
        __msg("invalid access to map value");
    scaled_index_is_32bit:
        __success,
        __retval("0");
    scaled_index_is_32bit_and_wraps:
        __failure;
    scalar_is_evaluated:
        __success,
        __retval("0");
    scalar_is_evaluated_oob:
        __failure;
    leader_plus_constant:
        __success,
        __retval("0");
    leader_plus_constant_oob:
        __failure,
        __msg("invalid access to map value");
    shifted_index:
        __success,
        __retval("0");
    remainder_of_low_32_bits:
        __failure,
        __msg("invalid access to map value");
    operand_has_a_leader_but_no_value:
        __failure,
        __msg("R1 unbounded memory access");
    bound_of_loop_above_a_32bit_spill:
        __failure,
        __msg("invalid access to map value");
    zero_extension_of_low_8_bits:
        __failure,
        __msg("invalid access to map value");
    two_partial_spills_of_one_value:
        __failure;
    step_of_the_address_base:
        __failure,
        __msg("invalid access to map value");
    dividend_tested:
        __success,
        __retval("0");
    operand_is_overwritten:
        __failure,
        __msg("invalid access to map value");
    pointer_minus_index:
        __success,
        __retval("0");
    pointer_minus_index_oob:
        __failure,
        __msg("R1 min value is");
    offset_of_pointer_is_not_scalar:
        __failure,
        __msg("unbounded min value");
    product_of_pointer:
        __failure,
        __msg("unbounded min value");
    scaled_index_that_the_add_refuses:
        __failure,
        __msg("dynptr has to be at a constant offset");
    callee_tests_memory_of_caller:
        __success,
        __retval("0");
    callee_writes_memory_of_caller:
        __success,
        __retval("0");
    callee_writes_memory_of_caller_oob:
        __failure,
        __msg("invalid access to map value");
    callee_tests_what_it_stored:
        __success,
        __retval("0");
    callee_writes_next_field:
        __success,
        __retval("0");
    callee_writes_through_alias:
        __success,
        __retval("0");
    callee_writes_through_alias_oob:
        __failure,
        __msg("invalid access to map value");
    callee_has_the_address_in_r0:
        __success,
        __retval("0");
    callback_tests_slot_of_caller:
        __success,
        __retval("0");
    callback_tests_stale_copy_of_slot:
        __failure,
        __msg("invalid access to map value");
    base_plus_index_at_loop_header:
        __success,
        __retval("0");
    base_plus_index_at_loop_entry_only:
        __failure,
        __msg("invalid access to map value");
    base_plus_index_on_backedge_only:
        __failure,
        __msg("invalid access to map value");
    sign_extension_that_fits:
        __success,
        __retval("0");
    copies_get_the_32_bit_range:
        __success,
        __retval("0");
    copy_refined_by_jump_with_dead_branch:
        __success,
        __retval("0");
    congruent_phis:
        __success,
        __retval("0");
    phis_with_other_delta_on_one_path:
        __failure,
        __msg("invalid access to map value");
    phis_not_linked_on_one_of_three_edges:
        __failure,
        __msg("R1 unbounded memory access");
    congruent_phis_of_zext32:
        __success,
        __retval("0");
    empty_intersection:
        __success,
        __retval("0"),
        __flag("BPF_F_TEST_REG_INVARIANTS");
    var_off_dont_overlap:
        __success,
        __retval("0");
    spill_32_bits_fill_64_take_low_half:
        __success,
        __retval("0");
    spill_32_bits_on_two_paths_fill_64_take_low_half:
        __success,
        __retval("0");
    spill_64_bits_fill_32:
        __success,
        __retval("0");
    slot_written_through_a_slice:
        __failure,
        __msg("unbounded min value");
    copy_of_a_fill_from_a_slice_buffer:
        __success,
        __retval("0");
    slice_buffer_at_two_offsets:
        __success,
        __retval("0");
    slice_of_0_bytes_at_variable_offset:
        __success,
        __retval("0");
    linked_at_loop_header:
        __success,
        __retval("0");
    linked_at_loop_entry_only:
        __failure;
    irreducible_loop:
        __success,
        __retval("0");
    irreducible_loop_fallthrough_pred:
        __failure,
        __msg("value is outside of the allowed memory range");
    irreducible_loop_next_bb:
        __success,
        __retval("0");
    irreducible_loop_secondary_entry:
        __failure,
        __msg("value is outside of the allowed memory range");
    natural_loop_in_irreducible_loop:
        __success,
        __retval("0");
    natural_loop_is_secondary_entry:
        __failure,
        __msg("invalid access to map value");
    added_edge:
        __failure,
        __msg("value is outside of the allowed memory range");
    break_pkt_pointers_id:
        __failure,
        __msg("R8 min value is outside of the allowed memory range");
    widen_stack_spill:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 2: {{.*}}R2={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}24{{[,)]}}");
    widen_stack_spill_nested:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 2: {{.*}}R2={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}24{{[,)]}}"),
        __msg("to 3: {{.*}}R1={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}1{{[,)]}}");
    nested_loop_exit_clobbers_reg:
        __failure,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("R6=-999"),
        __msg("R1 min value is negative");
    nested_loop_exit_preserves_reg:
        __success,
        __retval("3"),
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("loop at 1 has trip count 3{{$}}");
    widen_byte_stack_store:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to {{[0-9]+}}: {{.*}}R2={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}24{{[,)]}}");
    widen_stack_fill:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 6: {{.*}}R2={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}24{{[,)]}}");
    no_widen_stack_fill_any:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("pass 1");
    no_widen_dynptr_kfunc_arg:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __not_msg("has no trip count");
    ptr_stack:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}-16,smax={{([a-z0-9]+=)*}}-13{{[,)]}}"),
        __msg("has trip count 4{{$}}");
    ptr_stack_other_frame:
        __success,
        __log_level("2"),
        __msg("has no trip count"),
        __flag("BPF_F_TEST_STATE_FREQ");
    ptr_first_is_below_or_at_fp:
        __msg("loop at {{[0-9]+}} has trip count 64{{$}}"),
        __success,
        __log_level("2");
    ptr_first_offset_is_wide:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    ptr_bound_offset_is_wide:
        __msg("has no trip count"),
        __success,
        __log_level("2");
    ptr_const_crosses_fp:
        __msg("loop at {{[0-9]+}} has trip count 8{{$}}"),
        __success,
        __log_level("2");
    ptr_ne_mul21:
        __msg("loop at {{[0-9]+}} has trip count 3{{$}}"),
        __success,
        __log_level("2");
    ptr_map_value_jmp32:
        __success,
        __log_level("2"),
        __msg("has no trip count");
    ptr_map_value_alu32_latch:
        __success,
        __log_level("2"),
        __msg("loop at 11 has no trip count");
    ptr_map_value_alu32_latch2:
        __success,
        __log_level("2"),
        __msg("has no trip count");
    ptr_map_value_alu32_non_latch:
        __success,
        __log_level("2"),
        __msg("loop at 8 has trip count 4{{$}}");
    ptr_packet_meta_other_origin:
        __success,
        __log_level("2"),
        __msg("has no trip count"),
        __flag("BPF_F_TEST_STATE_FREQ");
    ptr_map_value_two_lookups:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}3{{[,)]}}"),
        __msg("has trip count 4{{$}}");
    ptr_map_value_two_lookups_inner_map:
        __success,
        __log_level("2"),
        __msg("has no trip count"),
        __flag("BPF_F_TEST_STATE_FREQ");
    ptr_map_value:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}3{{[,)]}}"),
        __msg("has trip count 4{{$}}");
    ptr_map_value_other_map:
        __success,
        __log_level("2"),
        __msg("has no trip count"),
        __flag("BPF_F_TEST_STATE_FREQ");
    ptr_mem:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}3{{[,)]}}"),
        __msg("has trip count 4{{$}}");
    ptr_mem_other_reservation:
        __success,
        __log_level("2"),
        __msg("has no trip count"),
        __flag("BPF_F_TEST_STATE_FREQ");
    ptr_buf:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __not_msg("has no trip count");
    ptr_buf_other_load:
        __success,
        __log_level("2"),
        __msg("has no trip count"),
        __flag("BPF_F_TEST_STATE_FREQ");
    ptr_vs_scalar_no_widen:
        __success,
        __log_level("2"),
        __msg("has no trip count"),
        __flag("BPF_F_TEST_STATE_FREQ");
    no_widen_maybe_null:
        __success,
        __log_level("2"),
        __msg("loop at 9 has trip count 3{{$}}"),
        __flag("BPF_F_TEST_STATE_FREQ");
    nested_terminating_prune:
        __success,
        __retval("0"),
        __xlated("call unknown"),
        __xlated("..."),
        __xlated("if r0 == 0x2a goto pc+4"),
        __xlated("r8 = 0"),
        __xlated("r8 += 1"),
        __xlated("if r8 < 0x3 goto pc-2"),
        __xlated("goto pc-{{[0-9]+}}"),
        __xlated("r0 = 0"),
        __xlated("exit"),
        __xlated("r0 = 0"),
        __xlated("exit");
    nested_loop_backedge_to_outer_header:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("loop at 1{{$}}"),
        __msg("loop at 4, nested in 1"),
        __msg("entering loop 1"),
        __msg("entering loop 4"),
        __msg("exiting loop 4"),
        __not_msg("entering loop 1"),
        __msg("from 4 to 1: pruned");
    post_cond_ivar_src:
        __success,
        __log_level("2"),
        __msg("to 2: {{.*}}R1={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}9{{[,)]}}"),
        __msg("loop at 2 has trip count 10{{$}}"),
        __flag("BPF_F_TEST_STATE_FREQ");
    dominating_exit_bounds_count:
        __success,
        __log_level("2"),
        __msg("  backedge from 4, latch at 4"),
        __msg("to 2: {{.*}}R1={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}14{{[,)]}}"),
        __msg("loop at 2 has trip count 15{{$}}"),
        __flag("BPF_F_TEST_STATE_FREQ");
    post_cond_jlt32_copy:
        __success,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("to 1: {{.*}}R1={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}198{{[,)]}}"),
        __msg("loop at 1 has trip count 100{{$}}");
    index_loaded_in_previous_iteration:
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("to {{[0-9]+}}: {{.*}}R8={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}0x1869f{{[,)]}}"),
        __msg("has trip count 100000{{$}}");
    first_iteration_loads_less:
        __failure,
        __msg("R1 max value is outside of the allowed memory range");
    loop_takes_reference_every_time:
        __failure,
        __msg("Unreleased reference");
    loop_takes_reference_once:
        __success,
        __retval("0");
    clamp_released_pointer:
        __failure,
        __msg("math between map_value pointer and register with unbounded min value");
    clamp_invalidated_pkt_pointer:
        __failure,
        __msg("math between map_value pointer and register with unbounded min value");
    clamp_pkt_pointer_keeps_no_range:
        __failure,
        __msg("invalid access to packet");
    clamp_pkt_pointer_keeps_range_of_entry:
        __success,
        __retval("0");
    widen_pkt_pointer_step_lowers_umax:
        __failure,
        __msg("invalid access to packet, off=56 size=2, R6(id={{[0-9]+}},off=56,r=56)");
    widen_pkt_pointer_step_lowers_umax_down:
        __failure,
        __msg("invalid access to packet, off=120 size=2, R6(id={{[0-9]+}},off=120,r=120)");
    widen_pkt_pointer_negative_offset:
        __failure,
        __msg("invalid access to packet, off=56 size=2, R5(id={{[0-9]+}},off=56,r=56)");
    clamp_pkt_pointer_step_lowers_umax:
        __failure,
        __msg("invalid access to packet, off=56 size=2, R6(id={{[0-9]+}},off=56,r=56)");
    union_pkt_pointer_var_off_lowers_umax:
        __failure,
        __msg("invalid access to packet, off=56 size=2, R5(id={{[0-9]+}},off=56,r=56)");
    widen_pkt_pointer_keeps_valid_bytes:
        __success,
        __retval("0");
    widen_pkt_pointer_beyond_pkt_end:
        __success,
        __log_level("2"),
        __msg("to {{[0-9]+}}: {{.*}}R6={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}32,smax={{([a-z0-9]+=)*}}96{{[,)]}}"),
        __msg("6: R6=pkt(id={{[0-9]+}},r=0,smin=umin=smin32=umin32=32,smax=umax=smax32=umax32=96");
    sum_of_low_bits:
        __success,
        __log_level("2"),
        __msg("has trip count 100000");
    sum_of_low_bits_bad:
        __failure,
        __msg("invalid read from stack R10 off=0 size=8");
    start_and_bound_are_ranges:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    index_wraps_around:
        __success;
    infeasible_state_subsumes_nothing:
        __failure,
        __msg("invalid read from stack R10 off=0 size=8");
    trip_index_does_not_jump_ahead:
        __failure,
        __msg("invalid read from stack R10 off=0 size=8");
    trip_index_stops_at_s64_max:
        __success;
    ring_index_is_bounded_by_mask:
        __success,
        __log_level("2"),
        __msg("to 2: {{.*}}R7={{[a-z_?0]+[(]([^)]*,)?}}smin={{([a-z0-9]+=)*}}0,smax={{([a-z0-9]+=)*}}31{{[,)]}}"),
        __not_msg("pass 2");
    ring_index_is_too_large:
        __failure,
        __msg("write to stack R1");
    long_chain_of_sums:
        __success;
    log_of_nested_loops:
        __success,
        __log_level("2"),
        __msg("to 2: {{.*}} loop_stack=1,2"),
        __msg("2: (07) r7 += 1 {{.*}} loop_stack=2{{$}}");
    sum_with_product_that_wraps:
        __success;
    sum_with_product_that_wraps_above:
        __failure,
        __msg("write to stack R1");
    path_sensitive_does_not_skip_a_ring:
        __success;
    path_sensitive_does_not_skip_a_sum:
        __success;
    each_entry_has_its_threshold:
        __success,
        __log_level("2"),
        __not_msg("pass 2"),
        __retval("0");
    each_entry_has_its_threshold_bad:
        __failure,
        __msg("invalid access to map value");
    threshold_after_inner_loop:
        __success,
        __log_level("2"),
        __not_msg("pass 2");
    unknown_sum_body_once:
        __success,
        __log_level("4"),
        __msg("processed 12 insns");
    known_sum_three_trips:
        __success,
        __log_level("4"),
        __msg("processed 24 insns");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct xdp_md {
    data: u32,
    data_end: u32,
    data_meta: u32,
    ingress_ifindex: u32,
    rx_queue_index: u32,
    egress_ifindex: u32,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct map_val {
    foo: [i8; 1024],
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct outer_map__inner {
    r#type: *const [i32; 2],
    map_flags: *const [i32; 4096],
    max_entries: *const [i32; 1],
    key: *const i32,
    value: *const map_val,
}

bpf_map! {
    map {
        r#type: *const [i32; 1],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const map_val,
    }
}

bpf_map! {
    small_map {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const u64,
    }
}

bpf_map! {
    map64 {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const [i8; 64],
    }
}

bpf_map! {
    ringbuf {
        r#type: *const [i32; 27],
        max_entries: *const [i32; 4096],
    }
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct outer_map {
    r#type: *const [i32; 12],
    max_entries: *const [i32; 1],
    key: *const i32,
    value: *const i32,
    values: [*const outer_map__inner; 0],
}
unsafe impl Sync for outer_map {}

#[link_section = ".maps"]
#[no_mangle]
static outer_map: outer_map = outer_map {
    r#type: core::ptr::null(),
    max_entries: core::ptr::null(),
    key: core::ptr::null(),
    value: core::ptr::null(),
    values: [],
};

bpf_map! {
    other_map {
        r#type: *const [i32; 1],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const map_val,
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut nr_vals: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut vals: [u64; 64] = [0; 64];

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut data_bound: u32 = 10;

#[link_section = ".data.a1m"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut a1m: [i8; 1048576] = [0; 1048576];

#[no_mangle]
#[allow(non_upper_case_globals)]
static rodata_bound: u32 = 10;

extern "C" {
    fn bpf_stream_print_stack(a0: i32) -> i32;
    fn bpf_dynptr_from_skb(a0: *mut c_void, a1: u64, a2: *mut c_void) -> i32;
    fn bpf_dynptr_slice_rdwr(a0: *mut c_void, a1: u64, a2: *mut c_void, a3: u64) -> *mut c_void;
    fn bpf_dynptr_from_xdp(a0: *mut c_void, a1: u64, a2: *mut c_void) -> i32;
    fn bpf_iter_num_new(a0: *mut c_void, a1: i32, a2: i32) -> i32;
    fn bpf_iter_num_next(a0: *mut c_void) -> *mut c_void;
    fn bpf_iter_num_destroy(a0: *mut c_void);
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: simple_loop1
extern "C" fn simple_loop1() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "loop_0:",
            "if r0 == 10 goto exit_0;",
            "r0 += 1;",
            "goto loop_0;",
            "exit_0:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: indirect_write_deletes_equation
extern "C" fn indirect_write_deletes_equation() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "*(u64 *)(r10 - 8) = r0;",
            "loop_1:",
            "r0 = *(u64 *)(r10 - 8);",
            "if r0 == 10 goto exit_1;",
            "r0 += 1;",
            "*(u64 *)(r10 - 8) = r0;",
            "r1 = r10;",
            "r1 += -8;",
            "*(u64 *)(r1 + 0) = r0;",
            "goto loop_1;",
            "exit_1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: global_call_deletes_equation
extern "C" fn global_call_deletes_equation() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "*(u64 *)(r10 - 8) = r0;",
            "r6 = 0;",
            "1:",
            "r0 = *(u64 *)(r10 - 8);",
            "r0 += 1;",
            "*(u64 *)(r10 - 8) = r0;",
            "r1 = r10;",
            "r1 += -8;",
            "call {global_noop_counter};",
            "r6 += 1;",
            "if r6 < 3 goto 1b;",
            "r0 = 0;",
            "exit;",
            global_noop_counter = sym global_noop_counter,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: simple_loop2
extern "C" fn simple_loop2() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "*(u64 *)(r10 - 8) = r0;",
            "loop_2:",
            "r0 = *(u64 *)(r10 - 8);",
            "if r0 == 10 goto exit_2;",
            "r0 = *(u64 *)(r10 - 8);",
            "r0 += 1;",
            "*(u64 *)(r10 - 8) = r0;",
            "goto loop_2;",
            "exit_2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: meet_agrees
extern "C" fn meet_agrees() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = 0;",
            "1:",
            "if r1 == 2 goto 3f;",
            "if r0 == 7 goto 2f;",
            "r1 += 1;",
            "goto 1b;",
            "2:",
            "r1 += 1;",
            "goto 1b;",
            "3:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: meet_disagrees
extern "C" fn meet_disagrees() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "if r6 == 2 goto 3f;",
            "call 7;",
            "if r0 == 7 goto 1b;",
            "r6 += 1;",
            "goto 1b;",
            "3:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_step_1
extern "C" fn carry_step_1() {
    unsafe {
        core::arch::asm!(
            "r6 = 33 ll;",
            "r7 = 4294967295 ll;",
            "r9 = 0;",
            "1:",
            "r6 <<= 32;",
            "r6 >>= 32;",
            "r6 += r7;",
            "r2 = r6;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "r3 = 1;",
            "if r2 != r6 goto 3f;",
            "r3 = 0;",
            "3:",
            "if r3 != 0 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_step_3
extern "C" fn carry_step_3() {
    unsafe {
        core::arch::asm!(
            "r6 = 100 ll;",
            "r7 = 4294967293 ll;",
            "r9 = 0;",
            "1:",
            "r6 <<= 32;",
            "r6 >>= 32;",
            "r6 += r7;",
            "r2 = r6;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "r3 = 1;",
            "if r2 != r6 goto 3f;",
            "r3 = 0;",
            "3:",
            "if r3 != 0 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_step_0
extern "C" fn carry_step_0() {
    unsafe {
        core::arch::asm!(
            "r6 = 33 ll;",
            "r7 = 4294967296 ll;",
            "r9 = 0;",
            "1:",
            "r6 <<= 32;",
            "r6 >>= 32;",
            "r6 += r7;",
            "r2 = r6;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "r3 = 1;",
            "if r2 != r6 goto 3f;",
            "r3 = 0;",
            "3:",
            "if r3 != 0 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: carry_ends_loop
extern "C" fn carry_ends_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = 4294967262 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r6 <<= 32;",
            "r6 >>= 32;",
            "r6 += r7;",
            "r2 = r6;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "if r2 == r6 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: low_half_wraps_with_carry
extern "C" fn low_half_wraps_with_carry() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r9 = 20;",
            "r5 = r10;",
            "if r0 > 5 goto 1f;",
            "r9 = 40;",
            "r5 = 0;",
            "1:",
            "r8 = 0;",
            "r4 = 0;",
            "r6 = 0x20000000a ll;",
            "2:",
            "r6 += -1;",
            "r7 = r6;",
            "r7 <<= 32;",
            "r7 >>= 32;",
            "if r7 == r6 goto 3f;",
            "r4 += r8;",
            "r8 += 1;",
            "if r8 != r9 goto 2b;",
            "3:",
            "if r5 == 0 goto 4f;",
            "*(u64 *)(r5 - 8) = r4;",
            "4:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: low_half_is_not_above
extern "C" fn low_half_is_not_above() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r9 = 20;",
            "r5 = r10;",
            "if r0 > 5 goto 1f;",
            "r9 = 40;",
            "r5 = 0;",
            "1:",
            "r8 = 0;",
            "r4 = 0;",
            "r6 = 0x10000000a ll;",
            "2:",
            "r6 += -1;",
            "r7 = r6;",
            "r7 <<= 32;",
            "r7 >>= 32;",
            "if r7 > r6 goto 3f;",
            "r4 += r8;",
            "r8 += 1;",
            "if r8 != r9 goto 2b;",
            "3:",
            "if r5 == 0 goto 4f;",
            "*(u64 *)(r5 - 8) = r4;",
            "4:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: phi_operands_have_no_defs
extern "C" fn phi_operands_have_no_defs() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "if r7 & 1 goto 2f;",
            "r2 = *(u32 *)(r9 + 0);",
            "r6 += r2;",
            "goto 3f;",
            "2:",
            "r2 = *(u32 *)(r9 + 8);",
            "r6 += r2;",
            "3:",
            "r7 += 1;",
            "if r7 < 10 goto 1b;",
            "r0 = r6;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: entry_state_join
extern "C" fn entry_state_join() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "r1 = 7;",
            "1:",
            "if r0 == 10 goto 2f;",
            "r0 += 1;",
            "r1 = 42;",
            "goto 1b;",
            "2:",
            "r0 = r1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: expr_chain
extern "C" fn expr_chain() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "if r6 == 2 goto 2f;",
            "r6 += 1;",
            "r6 <<= 16;",
            "r6 >>= 16;",
            "w6 += 1;",
            "r6 = -r6;",
            "w6 = -w6;",
            "r6 = bswap32 r6;",
            "r6 = bswap32 r6;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: alu_ops_exprs
extern "C" fn alu_ops_exprs() {
    unsafe {
        core::arch::asm!(
            "r6 = 7;",
            "r7 = 2;",
            "r8 = 0;",
            "1:",
            "r0 = 0;",
            "r1 = r6;",
            "r1 += 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 += r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 += 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 += w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 -= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 -= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 -= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 -= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 += 2;",
            "r1 -= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 *= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 *= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 *= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 *= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 /= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 /= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 /= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 /= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 s/= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 s/= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 s/= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 s/= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 %= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 %= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 %= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 %= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 s%= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 s%= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 s%= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 s%= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 |= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 |= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 |= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 |= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 &= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 &= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 &= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 &= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 ^= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 ^= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 ^= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 ^= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 <<= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 <<= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 <<= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 <<= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 >>= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 >>= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 >>= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 >>= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 s>>= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 s>>= r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 s>>= 2;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 s>>= w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = -r1;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 = -w1;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = 42;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 = 42;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = r7;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 = w7;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = (s8)r6;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = (s16)r6;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = (s32)r6;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 = (s8)w6;",
            "r0 += r1;",
            "r1 = r6;",
            "w1 = (s16)w6;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = bswap16 r1;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = bswap32 r1;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = bswap64 r1;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = le16 r1;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = le32 r1;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = le64 r1;",
            "r1 += 1;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = be16 r1;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = be32 r1;",
            "r0 += r1;",
            "r1 = r6;",
            "r1 = be64 r1;",
            "r1 += 1;",
            "r0 += r1;",
            "r8 += 1;",
            "if r8 < 2 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_load_exprs
extern "C" fn store_load_exprs() {
    unsafe {
        core::arch::asm!(
            "r7 = 0;",
            "1:",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "*(u64 *)(r10 - 8) = r1;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "*(u32 *)(r10 - 8) = r1;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "*(u16 *)(r10 - 8) = r1;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "*(u8 *)(r10 - 8) = r1;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "r1 = *(u32 *)(r10 - 8);",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "r1 = *(u16 *)(r10 - 8);",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "r1 = *(u8 *)(r10 - 8);",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "r1 = *(s32 *)(r10 - 8);",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "r1 = *(s16 *)(r10 - 8);",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "r1 = *(s8 *)(r10 - 8);",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 1103806112211;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 1103806112203;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 1103806112195;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 1103806112475;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 1172525554387;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 1172525554379;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 1172525554371;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 1172525554395;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 4294449883;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 8589417179;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 8589417155;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 970662091483;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            ".8byte 1039381572315;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "*(u64 *)(r10 - 8) = 42;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "*(u8 *)(r10 - 7) = r0;",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "r1 = r7;",
            "*(u16 *)(r10 - 8) = r1;",
            "r1 = *(s8 *)(r10 - 8);",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r0 = 0;",
            "r1 = 1;",
            "r2 = 2;",
            "*(u64 *)(r10 - 8) = -8;",
            "r1 = r7;",
            "*(u8 *)(r10 - 8) = r1;",
            "r1 = *(u16 *)(r10 - 8);",
            "r0 += r1;",
            "r0 += r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r0 += r3;",
            "r7 += 1;",
            "if r7 < 2 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_loop1
extern "C" fn nested_loop1() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "if r6 == 2 goto 2f;",
            "r6 += 1;",
            "r7 = 0;",
            "3:",
            "if r7 == 2 goto 4f;",
            "r7 += 1;",
            "goto 3b;",
            "4:",
            "goto 1b;",
            "2:",
            "r0 = r7;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_loop_hdr_backedge1
extern "C" fn nested_loop_hdr_backedge1() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "if r6 == 2 goto 3f;",
            "r6 += 1;",
            "r7 = 0;",
            "2:",
            "if r7 == 2 goto 1b;",
            "r7 += 1;",
            "goto 2b;",
            "3:",
            "r0 = r7;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_loop_hdr_backedge2
extern "C" fn nested_loop_hdr_backedge2() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r7 += 1;",
            "2:",
            "r6 += 1;",
            "if r7 == 2 goto 1b;",
            "if r6 < 2 goto 2b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_loops_shared_header
extern "C" fn nested_loops_shared_header() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "r8 = 0;",
            "1:",
            "r8 += 1;",
            "r7 += 1;",
            "if r7 < 4 goto 1b;",
            "r7 = 0;",
            "r6 += 1;",
            "if r6 < 3 goto 1b;",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_loops_outer_latch_true_branch_to_inner
extern "C" fn nested_loops_outer_latch_true_branch_to_inner() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "1:",
            "r0 += 1;",
            "r1 = 0;",
            "if r0 < 10 goto 2f;",
            "goto 3f;",
            "2:",
            "r1 += 1;",
            "if r1 < 5 goto 2b;",
            "goto 1b;",
            "3:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt
extern "C" fn pre_lt() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_lt
extern "C" fn post_lt() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r6 += r8;",
            "if r6 < r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_le
extern "C" fn pre_le() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 > r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_le
extern "C" fn post_le() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r6 += r8;",
            "if r6 <= r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_gt
extern "C" fn pre_gt() {
    unsafe {
        core::arch::asm!(
            "r6 = 9 ll;",
            "r7 = 3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 <= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_gt
extern "C" fn post_gt() {
    unsafe {
        core::arch::asm!(
            "r6 = 9 ll;",
            "r7 = 3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r6 += r8;",
            "if r6 > r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ge
extern "C" fn pre_ge() {
    unsafe {
        core::arch::asm!(
            "r6 = 9 ll;",
            "r7 = 3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 < r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_ge
extern "C" fn post_ge() {
    unsafe {
        core::arch::asm!(
            "r6 = 9 ll;",
            "r7 = 3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r6 += r8;",
            "if r6 >= r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_slt
extern "C" fn pre_slt() {
    unsafe {
        core::arch::asm!(
            "r6 = -5 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 s>= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_slt
extern "C" fn post_slt() {
    unsafe {
        core::arch::asm!(
            "r6 = -5 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r6 += r8;",
            "if r6 s< r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sle
extern "C" fn pre_sle() {
    unsafe {
        core::arch::asm!(
            "r6 = -5 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 s> r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_sle
extern "C" fn post_sle() {
    unsafe {
        core::arch::asm!(
            "r6 = -5 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r6 += r8;",
            "if r6 s<= r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sgt
extern "C" fn pre_sgt() {
    unsafe {
        core::arch::asm!(
            "r6 = 5 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 s<= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_sgt
extern "C" fn post_sgt() {
    unsafe {
        core::arch::asm!(
            "r6 = 5 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r6 += r8;",
            "if r6 s> r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sge
extern "C" fn pre_sge() {
    unsafe {
        core::arch::asm!(
            "r6 = 5 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 s< r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_sge
extern "C" fn post_sge() {
    unsafe {
        core::arch::asm!(
            "r6 = 5 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r6 += r8;",
            "if r6 s>= r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ne
extern "C" fn pre_ne() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_ne
extern "C" fn post_ne() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r6 += r8;",
            "if r6 != r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ne_down
extern "C" fn pre_ne_down() {
    unsafe {
        core::arch::asm!(
            "r6 = 9 ll;",
            "r7 = 3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_ne_down
extern "C" fn post_ne_down() {
    unsafe {
        core::arch::asm!(
            "r6 = 9 ll;",
            "r7 = 3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r6 += r8;",
            "if r6 != r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt_round
extern "C" fn pre_lt_round() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 8 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_le_round
extern "C" fn pre_le_round() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 8 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 > r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_gt_round
extern "C" fn pre_gt_round() {
    unsafe {
        core::arch::asm!(
            "r6 = 9 ll;",
            "r7 = 2 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 <= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ge_round
extern "C" fn pre_ge_round() {
    unsafe {
        core::arch::asm!(
            "r6 = 9 ll;",
            "r7 = 2 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 < r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_slt_round
extern "C" fn pre_slt_round() {
    unsafe {
        core::arch::asm!(
            "r6 = -5 ll;",
            "r7 = 2 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 s>= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sle_round
extern "C" fn pre_sle_round() {
    unsafe {
        core::arch::asm!(
            "r6 = -5 ll;",
            "r7 = 2 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 s> r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sgt_round
extern "C" fn pre_sgt_round() {
    unsafe {
        core::arch::asm!(
            "r6 = 5 ll;",
            "r7 = -2 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 s<= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sge_round
extern "C" fn pre_sge_round() {
    unsafe {
        core::arch::asm!(
            "r6 = 5 ll;",
            "r7 = -2 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 s< r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_le_eq
extern "C" fn pre_le_eq() {
    unsafe {
        core::arch::asm!(
            "r6 = 7 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 > r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ge_eq
extern "C" fn pre_ge_eq() {
    unsafe {
        core::arch::asm!(
            "r6 = 3 ll;",
            "r7 = 3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 < r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sle_eq
extern "C" fn pre_sle_eq() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 s> r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sge_eq
extern "C" fn pre_sge_eq() {
    unsafe {
        core::arch::asm!(
            "r6 = -1 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 s< r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt_sign
extern "C" fn pre_lt_sign() {
    unsafe {
        core::arch::asm!(
            "r6 = 9223372036854775806 ll;",
            "r7 = -9223372036854775807 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 1 ll;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_gt_sign
extern "C" fn pre_gt_sign() {
    unsafe {
        core::arch::asm!(
            "r6 = -9223372036854775807 ll;",
            "r7 = 9223372036854775806 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -1 ll;",
            "if r6 <= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt_false
extern "C" fn pre_lt_false() {
    unsafe {
        core::arch::asm!(
            "r6 = 7 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_le_false
extern "C" fn pre_le_false() {
    unsafe {
        core::arch::asm!(
            "r6 = 8 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 > r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_gt_false
extern "C" fn pre_gt_false() {
    unsafe {
        core::arch::asm!(
            "r6 = 3 ll;",
            "r7 = 3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 <= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ge_false
extern "C" fn pre_ge_false() {
    unsafe {
        core::arch::asm!(
            "r6 = 2 ll;",
            "r7 = 3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 < r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_slt_false
extern "C" fn pre_slt_false() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 s>= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sle_false
extern "C" fn pre_sle_false() {
    unsafe {
        core::arch::asm!(
            "r6 = 2 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 s> r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sgt_false
extern "C" fn pre_sgt_false() {
    unsafe {
        core::arch::asm!(
            "r6 = -1 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 s<= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sge_false
extern "C" fn pre_sge_false() {
    unsafe {
        core::arch::asm!(
            "r6 = -2 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 s< r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ne_false
extern "C" fn pre_ne_false() {
    unsafe {
        core::arch::asm!(
            "r6 = 7 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt_dir
extern "C" fn pre_lt_dir() {
    unsafe {
        core::arch::asm!(
            "r6 = 5 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_le_dir
extern "C" fn pre_le_dir() {
    unsafe {
        core::arch::asm!(
            "r6 = 5 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 > r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt_dir_high
extern "C" fn pre_lt_dir_high() {
    unsafe {
        core::arch::asm!(
            "r6 = -9223372036854775803 ll;",
            "r7 = -9223372036854775801 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_gt_dir
extern "C" fn pre_gt_dir() {
    unsafe {
        core::arch::asm!(
            "r6 = 5 ll;",
            "r7 = 3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 <= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ge_dir
extern "C" fn pre_ge_dir() {
    unsafe {
        core::arch::asm!(
            "r6 = 5 ll;",
            "r7 = 3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 < r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_slt_dir
extern "C" fn pre_slt_dir() {
    unsafe {
        core::arch::asm!(
            "r6 = -1 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 s>= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sle_dir
extern "C" fn pre_sle_dir() {
    unsafe {
        core::arch::asm!(
            "r6 = -1 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 s> r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sgt_dir
extern "C" fn pre_sgt_dir() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 s<= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sge_dir
extern "C" fn pre_sge_dir() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 s< r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt_wrap
extern "C" fn pre_lt_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = -2 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_le_wrap
extern "C" fn pre_le_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = -1 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 > r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_gt_wrap
extern "C" fn pre_gt_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 0 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 <= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ge_wrap
extern "C" fn pre_ge_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = 0 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 < r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_slt_wrap
extern "C" fn pre_slt_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = 9223372036854775806 ll;",
            "r7 = 9223372036854775807 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 s>= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sle_wrap
extern "C" fn pre_sle_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = 9223372036854775807 ll;",
            "r7 = 9223372036854775807 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 s> r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sgt_wrap
extern "C" fn pre_sgt_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = -9223372036854775807 ll;",
            "r7 = -9223372036854775808 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 s<= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sge_wrap
extern "C" fn pre_sge_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = -9223372036854775808 ll;",
            "r7 = -9223372036854775808 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 s< r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_le_count_ovf
extern "C" fn pre_le_count_ovf() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 > r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ge_count_ovf
extern "C" fn pre_ge_count_ovf() {
    unsafe {
        core::arch::asm!(
            "r6 = -1 ll;",
            "r7 = 0 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 < r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sle_count_ovf
extern "C" fn pre_sle_count_ovf() {
    unsafe {
        core::arch::asm!(
            "r6 = -9223372036854775808 ll;",
            "r7 = 9223372036854775807 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 s> r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_sge_count_ovf
extern "C" fn pre_sge_count_ovf() {
    unsafe {
        core::arch::asm!(
            "r6 = 9223372036854775807 ll;",
            "r7 = -9223372036854775808 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 s< r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ne_rem
extern "C" fn pre_ne_rem() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 8 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ne_rem_down
extern "C" fn pre_ne_rem_down() {
    unsafe {
        core::arch::asm!(
            "r6 = 9 ll;",
            "r7 = 2 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ne_wrap_up
extern "C" fn pre_ne_wrap_up() {
    unsafe {
        core::arch::asm!(
            "r6 = -2 ll;",
            "r7 = 0 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ne_wrap_down
extern "C" fn pre_ne_wrap_down() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt_u32_max
extern "C" fn pre_lt_u32_max() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = 4294967295 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt_max_trips
extern "C" fn pre_lt_max_trips() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = 4294967296 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt_too_long
extern "C" fn pre_lt_too_long() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = 4294967297 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt_step_max
extern "C" fn pre_lt_step_max() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = 9223372036854775807 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 9223372036854775807 ll;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_gt_step_min
extern "C" fn pre_gt_step_min() {
    unsafe {
        core::arch::asm!(
            "r6 = -9223372036854775808 ll;",
            "r7 = 0 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -9223372036854775808 ll;",
            "if r6 <= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_ne_step_min
extern "C" fn pre_ne_step_min() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = -9223372036854775808 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -9223372036854775808 ll;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_lt_zero_step
extern "C" fn pre_lt_zero_step() {
    unsafe {
        core::arch::asm!(
            "r6 = 1 ll;",
            "r7 = 7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 0 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_slt
extern "C" fn post32_slt() {
    unsafe {
        core::arch::asm!(
            "r6 = -7 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 s< w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_sle
extern "C" fn post32_sle() {
    unsafe {
        core::arch::asm!(
            "r6 = -7 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 s<= w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_sgt
extern "C" fn post32_sgt() {
    unsafe {
        core::arch::asm!(
            "r6 = -2147483642 ll;",
            "r7 = -2147483648 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 s> w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_sge
extern "C" fn post32_sge() {
    unsafe {
        core::arch::asm!(
            "r6 = -1 ll;",
            "r7 = -7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 s>= w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_lt
extern "C" fn post32_lt() {
    unsafe {
        core::arch::asm!(
            "r6 = -7 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 < w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_le
extern "C" fn post32_le() {
    unsafe {
        core::arch::asm!(
            "r6 = -9 ll;",
            "r7 = -3 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 <= w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_gt
extern "C" fn post32_gt() {
    unsafe {
        core::arch::asm!(
            "r6 = -1 ll;",
            "r7 = -7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 > w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_ge
extern "C" fn post32_ge() {
    unsafe {
        core::arch::asm!(
            "r6 = -1 ll;",
            "r7 = -7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 >= w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_ne
extern "C" fn post32_ne() {
    unsafe {
        core::arch::asm!(
            "r6 = -1 ll;",
            "r7 = -7 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 != w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_ne_to_m1
extern "C" fn post32_ne_to_m1() {
    unsafe {
        core::arch::asm!(
            "r6 = 3 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 != w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_ne_to_0
extern "C" fn post32_ne_to_0() {
    unsafe {
        core::arch::asm!(
            "r6 = -4 ll;",
            "r7 = 0 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 != w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_ne_to_m1_2
extern "C" fn post32_ne_to_m1_2() {
    unsafe {
        core::arch::asm!(
            "r6 = 3 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 != w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_ne_miss
extern "C" fn post32_ne_miss() {
    unsafe {
        core::arch::asm!(
            "r6 = 4 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 != w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_ne_around
extern "C" fn post32_ne_around() {
    unsafe {
        core::arch::asm!(
            "r6 = 4 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 != w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_ge_away
extern "C" fn post32_ge_away() {
    unsafe {
        core::arch::asm!(
            "r6 = -8 ll;",
            "r7 = 5 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 >= w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_ge_away_miss
extern "C" fn post32_ge_away_miss() {
    unsafe {
        core::arch::asm!(
            "r6 = -7 ll;",
            "r7 = 1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 >= w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_jump_wide
extern "C" fn post32_jump_wide() {
    unsafe {
        core::arch::asm!(
            "r6 = 4294967296 ll;",
            "r7 = 5 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += r8;",
            "if w6 < w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_zext_gt_wide
extern "C" fn post32_zext_gt_wide() {
    unsafe {
        core::arch::asm!(
            "r6 = 14 ll;",
            "r7 = -42 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -7 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if r6 > r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_slt_max
extern "C" fn post32_slt_max() {
    unsafe {
        core::arch::asm!(
            "r6 = 2147483641 ll;",
            "r7 = 2147483647 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 s< w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_slt_wrap
extern "C" fn post32_slt_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = 2147483644 ll;",
            "r7 = 2147483647 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 s< w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_sgt_wrap
extern "C" fn post32_sgt_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = -2147483645 ll;",
            "r7 = -2147483648 ll;",
            "r9 = 0;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 s> w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post32_lt_wrap
extern "C" fn post32_lt_wrap() {
    unsafe {
        core::arch::asm!(
            "r6 = -4 ll;",
            "r7 = -1 ll;",
            "r9 = 0;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 < w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_lt
extern "C" fn range_lt() {
    unsafe {
        core::arch::asm!(
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 12 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 1 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 4 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 8 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 12 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_le
extern "C" fn range_le() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 9 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 2 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 9 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 > r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_gt
extern "C" fn range_gt() {
    unsafe {
        core::arch::asm!(
            "r1 = 14 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 3 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 10 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 14 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 3 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 <= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ge
extern "C" fn range_ge() {
    unsafe {
        core::arch::asm!(
            "r1 = 14 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 4 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 10 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 14 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 4 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 < r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_slt
extern "C" fn range_slt() {
    unsafe {
        core::arch::asm!(
            "r1 = -5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 7 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = -5 ll;",
            "if r6 s< r1 goto 2f;",
            "r1 = 5 ll;",
            "if r6 s> r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 s< r1 goto 2f;",
            "r1 = 7 ll;",
            "if r7 s> r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 s>= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_up
extern "C" fn range_ne_up() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 6 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 3 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_down
extern "C" fn range_ne_down() {
    unsafe {
        core::arch::asm!(
            "r1 = 10 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 4 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 8 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 10 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 4 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 8 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = -1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_signed
extern "C" fn range_ne_signed() {
    unsafe {
        core::arch::asm!(
            "r1 = -3 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 3 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = -3 ll;",
            "if r6 s< r1 goto 2f;",
            "r1 = -1 ll;",
            "if r6 s> r1 goto 2f;",
            "r1 = -1 ll;",
            "if r7 s< r1 goto 2f;",
            "r1 = 3 ll;",
            "if r7 s> r1 goto 2f;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_post_lt
extern "C" fn range_post_lt() {
    unsafe {
        core::arch::asm!(
            "r1 = 3 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 15 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 3 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 10 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 14 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 15 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += r8;",
            "if r6 < r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_slt
extern "C" fn range32_slt() {
    unsafe {
        core::arch::asm!(
            "r1 = -5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 9 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = -5 ll;",
            "if r6 s< r1 goto 2f;",
            "r1 = 5 ll;",
            "if r6 s> r1 goto 2f;",
            "r1 = 7 ll;",
            "if r7 s< r1 goto 2f;",
            "r1 = 9 ll;",
            "if r7 s> r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 s< w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_jump
extern "C" fn range32_jump() {
    unsafe {
        core::arch::asm!(
            "r1 = 3 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 15 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 3 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 10 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 13 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 15 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += r8;",
            "if w6 < w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_post_lt_crosses_0
extern "C" fn range_post_lt_crosses_0() {
    unsafe {
        core::arch::asm!(
            "r1 = -1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = -1 ll;",
            "if r6 s< r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 s> r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 s< r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 s> r1 goto 2f;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += r8;",
            "if r6 < r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_first_after_bound
extern "C" fn range_first_after_bound() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 100 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_long
extern "C" fn range_long() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 2147483647 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 2147483647 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 1 ll;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_first_wraps_s64
extern "C" fn range_first_wraps_s64() {
    unsafe {
        core::arch::asm!(
            "r1 = 9223372036854775802 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 9223372036854775806 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 9223372036854775802 ll;",
            "if r6 s< r1 goto 2f;",
            "r1 = 9223372036854775806 ll;",
            "if r6 s> r1 goto 2f;",
            "r1 = 9223372036854775806 ll;",
            "if r7 s< r1 goto 2f;",
            "r1 = 9223372036854775806 ll;",
            "if r7 s> r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += r8;",
            "if r6 s< r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_first_wraps_u32
extern "C" fn range_first_wraps_u32() {
    unsafe {
        core::arch::asm!(
            "r1 = 3 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 > w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_first_wraps_s32
extern "C" fn range_first_wraps_s32() {
    unsafe {
        core::arch::asm!(
            "r1 = 2147483642 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 2147483646 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 2147483642 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 2147483646 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 2147483646 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 2147483646 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 s< w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_lt_wrap
extern "C" fn range_lt_wrap() {
    unsafe {
        core::arch::asm!(
            "r1 = -10 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = -1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = -10 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = -6 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = -4 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = -1 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_le_wrap
extern "C" fn range_le_wrap() {
    unsafe {
        core::arch::asm!(
            "r1 = -10 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = -2 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = -10 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = -6 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = -4 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = -2 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 > r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_gt_wrap
extern "C" fn range_gt_wrap() {
    unsafe {
        core::arch::asm!(
            "r1 = 9 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 5 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 9 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 <= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ge_wrap
extern "C" fn range_ge_wrap() {
    unsafe {
        core::arch::asm!(
            "r1 = 9 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 5 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 9 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 < r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_lt_near_max
extern "C" fn range_lt_near_max() {
    unsafe {
        core::arch::asm!(
            "r1 = -27 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = -3 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = -27 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = -25 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = -3 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = -3 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 8 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_lt_near_max_wrap
extern "C" fn range_lt_near_max_wrap() {
    unsafe {
        core::arch::asm!(
            "r1 = -27 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = -3 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = -27 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = -24 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = -3 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = -3 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 8 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_add_wrap
extern "C" fn range32_add_wrap() {
    unsafe {
        core::arch::asm!(
            "r1 = 4294967286 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 4294967295 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 4294967286 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 4294967290 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 4294967292 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 4294967295 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if r6 < r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_ne_far
extern "C" fn range32_ne_far() {
    unsafe {
        core::arch::asm!(
            "r1 = 4294967290 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 4294967298 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 4294967290 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 4294967292 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 4294967294 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 4294967298 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if r6 != r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_first_is_wide
extern "C" fn range32_first_is_wide() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 20 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 4294967304 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 15 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 20 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "w6 += w8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_lt_dir
extern "C" fn range_lt_dir() {
    unsafe {
        core::arch::asm!(
            "r1 = 10 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 15 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 3 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 10 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 15 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 20 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_le_dir
extern "C" fn range_le_dir() {
    unsafe {
        core::arch::asm!(
            "r1 = 10 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 15 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 3 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 10 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 15 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 20 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 > r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_lt_dir_any_first
extern "C" fn range_lt_dir_any_first() {
    unsafe {
        core::arch::asm!(
            "r1 = -1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 6 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = -1 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = -1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_ge_away
extern "C" fn range32_ge_away() {
    unsafe {
        core::arch::asm!(
            "r1 = 100 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 103 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 100 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 100 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 100 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 103 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 268435455 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if w6 < w7 goto 2f;",
            "w6 += w8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_ge_min
extern "C" fn range32_ge_min() {
    unsafe {
        core::arch::asm!(
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 3 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 5 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 >= w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_le_max
extern "C" fn range32_le_max() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 3 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 s< r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 s> r1 goto 2f;",
            "r1 = -4 ll;",
            "if r7 s< r1 goto 2f;",
            "r1 = 3 ll;",
            "if r7 s> r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 <= w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_zext_sgt_neg
extern "C" fn range32_zext_sgt_neg() {
    unsafe {
        core::arch::asm!(
            "r1 = 100 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = -3 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 100 ll;",
            "if r6 s< r1 goto 2f;",
            "r1 = 100 ll;",
            "if r6 s> r1 goto 2f;",
            "r1 = -3 ll;",
            "if r7 s< r1 goto 2f;",
            "r1 = 4 ll;",
            "if r7 s> r1 goto 2f;",
            "1:",
            "r8 = -1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if r6 s> r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_zext_slt_wide
extern "C" fn range32_zext_slt_wide() {
    unsafe {
        core::arch::asm!(
            "r1 = 4294967280 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 4294967297 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 4294967280 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 4294967280 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 4294967290 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 4294967297 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if r6 s< r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_zext_slt_bit31
extern "C" fn range32_zext_slt_bit31() {
    unsafe {
        core::arch::asm!(
            "r1 = 2147483632 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 2147483664 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 2147483632 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 2147483632 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 2147483664 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 2147483664 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if r6 s< r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_gt_dir
extern "C" fn range_gt_dir() {
    unsafe {
        core::arch::asm!(
            "r1 = 10 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 10 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 20 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 3 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 <= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ge_dir
extern "C" fn range_ge_dir() {
    unsafe {
        core::arch::asm!(
            "r1 = 10 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 10 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 20 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 3 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 < r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_step2
extern "C" fn range_ne_step2() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 8 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 3 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 8 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_step2_bounds
extern "C" fn range_ne_step2_bounds() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 10 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 9 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 10 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_behind
extern "C" fn range_ne_behind() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 8 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 4 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 3 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 8 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r8 = 1 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_mul24
extern "C" fn range_ne_mul24() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "r7 *= 24;",
            "1:",
            "r8 = 24 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_mul12
extern "C" fn range_ne_mul12() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 4 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 4 ll;",
            "if r7 > r1 goto 2f;",
            "r7 *= 12;",
            "1:",
            "r8 = 8 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_first_mul12
extern "C" fn range_ne_first_mul12() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 96 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 4 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 96 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 96 ll;",
            "if r7 > r1 goto 2f;",
            "r6 *= 12;",
            "1:",
            "r8 = 8 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_mul3_plus_range
extern "C" fn range_ne_mul3_plus_range() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "r6 *= 3;",
            "r6 += r7;",
            "r7 = 12;",
            "1:",
            "r8 = 3 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_mul3_crosses_s64
extern "C" fn range_ne_mul3_crosses_s64() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "r6 *= 3;",
            "if r7 == 0 goto 3f;",
            "r1 = 0x7ffffffffffffff6 ll;",
            "r6 += r1;",
            "goto 4f;",
            "3:",
            "r1 = 0x8000000000000000 ll;",
            "r6 += r1;",
            "4:",
            "r7 = 0x800000000000000b ll;",
            "1:",
            "r8 = 3 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_shl1_down
extern "C" fn range_ne_shl1_down() {
    unsafe {
        core::arch::asm!(
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 1 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 > r1 goto 2f;",
            "r6 <<= 1;",
            "1:",
            "r8 = -2 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += r8;",
            "if r6 != r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_first_mul24
extern "C" fn range_ne_first_mul24() {
    unsafe {
        core::arch::asm!(
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 84 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 1 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 2 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 84 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 84 ll;",
            "if r7 > r1 goto 2f;",
            "r6 *= 24;",
            "r6 += 20;",
            "1:",
            "r8 = 8 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_lt_overshoot
extern "C" fn range_lt_overshoot() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 40 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 2 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 40 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 40 ll;",
            "if r7 > r1 goto 2f;",
            "r6 *= 8;",
            "r6 += 1;",
            "1:",
            "r8 = 8 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += r8;",
            "if r6 < r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_lt_overshoot_crosses_0
extern "C" fn range_lt_overshoot_crosses_0() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 20 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 20 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 20 ll;",
            "if r7 > r1 goto 2f;",
            "r6 *= 3;",
            "r6 += -5;",
            "1:",
            "r8 = 3 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range_ne_align8
extern "C" fn range_ne_align8() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 43 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 43 ll;",
            "if r7 > r1 goto 2f;",
            "r7 &= -8;",
            "if r7 == 0 goto 2f;",
            "1:",
            "r8 = 8 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 == r7 goto 2f;",
            "r6 += r8;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_ne_mul24
extern "C" fn range32_ne_mul24() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "r7 *= 24;",
            "1:",
            "r8 = 24 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 != w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range32_ne_mul24_wide
extern "C" fn range32_ne_mul24_wide() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1073741824 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1073741824 ll;",
            "if r7 > r1 goto 2f;",
            "r7 *= 24;",
            "if w7 > 96 goto 2f;",
            "if w7 < 24 goto 2f;",
            "1:",
            "r8 = 24 ll;",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += w8;",
            "if w6 != w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sext32_iv
extern "C" fn sext32_iv() {
    unsafe {
        core::arch::asm!(
            "r6 = -4 ll;",
            "r7 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "lock *(u64 *)(r10 - 8) += r8;",
            "r8 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 16) = r6;",
            "1:",
            "r9 += 1;",
            "r2 = r6;",
            "r2 -= r7;",
            "if r2 <= 7 goto +1;",
            "r0 = *(u64 *)(r5 + 0);",
            "w1 = w6;",
            "w1 += 1;",
            "r6 = (s32)r1;",
            "if w1 != 4 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sext32_iv_oob
extern "C" fn sext32_iv_oob() {
    unsafe {
        core::arch::asm!(
            "r6 = -4 ll;",
            "r7 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "lock *(u64 *)(r10 - 8) += r8;",
            "r8 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 16) = r6;",
            "1:",
            "r9 += 1;",
            "r2 = r6;",
            "r2 -= r7;",
            "if r2 <= 7 goto +1;",
            "r0 = *(u64 *)(r5 + 0);",
            "w1 = w6;",
            "w1 += 1;",
            "r6 = (s32)r1;",
            "if w1 != 5 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sext32_iv_wraps
extern "C" fn sext32_iv_wraps() {
    unsafe {
        core::arch::asm!(
            "r6 = 2147483644 ll;",
            "r7 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "lock *(u64 *)(r10 - 8) += r8;",
            "r8 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 16) = r6;",
            "1:",
            "r9 += 1;",
            "r2 = r6;",
            "r2 -= r7;",
            "if r2 <= 7 goto +1;",
            "r0 = *(u64 *)(r5 + 0);",
            "w1 = w6;",
            "w1 += 1;",
            "r6 = (s32)r1;",
            "if w1 != 0x80000004 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sext32_iv_unsigned_bound
extern "C" fn sext32_iv_unsigned_bound() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "lock *(u64 *)(r10 - 8) += r8;",
            "r8 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 16) = r6;",
            "r8 &= 1;",
            "r6 += r8;",
            "r4 = 0x80000001 ll;",
            "1:",
            "w1 = w6;",
            "w1 += 1;",
            "r6 = (s32)r1;",
            "if w1 < w4 goto 1b;",
            "if r6 s>= 0 goto 2f;",
            "r0 = *(u64 *)(r5 + 0);",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: zext32_copy_below_0
extern "C" fn zext32_copy_below_0() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "lock *(u64 *)(r10 - 8) += r8;",
            "r8 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 16) = r6;",
            "r8 &= 3;",
            "r6 += r8;",
            "1:",
            "if r6 <= 3 goto +1;",
            "r0 = *(u64 *)(r5 + 0);",
            "w3 = w6;",
            "if r3 >= 128 goto 2f;",
            "r6 += -1000;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: zext32_iv_below_0
extern "C" fn zext32_iv_below_0() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "lock *(u64 *)(r10 - 8) += r8;",
            "r8 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 16) = r6;",
            "r8 &= 3;",
            "r6 += r8;",
            "1:",
            "r4 = r6;",
            "r4 >>= 32;",
            "if r4 == 0 goto +1;",
            "r0 = *(u64 *)(r5 + 0);",
            "w3 = w6;",
            "if r3 >= 128 goto 2f;",
            "w6 += -1000;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: zext32_copy_above_u32_max
extern "C" fn zext32_copy_above_u32_max() {
    unsafe {
        core::arch::asm!(
            "r6 = 4294967280 ll;",
            "r7 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "lock *(u64 *)(r10 - 8) += r8;",
            "r8 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 16) = r6;",
            "r8 &= 15;",
            "r6 += r8;",
            "1:",
            "r4 = r6;",
            "r4 >>= 32;",
            "if r4 == 0 goto +1;",
            "r0 = *(u64 *)(r5 + 0);",
            "r6 += 1;",
            "w3 = w6;",
            "if r3 < 10 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: zext32_copy_above_u32_max_const
extern "C" fn zext32_copy_above_u32_max_const() {
    unsafe {
        core::arch::asm!(
            "r6 = 4294967294 ll;",
            "r7 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "lock *(u64 *)(r10 - 8) += r8;",
            "r8 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 16) = r6;",
            "1:",
            "r4 = r6;",
            "r4 >>= 32;",
            "if r4 == 0 goto +1;",
            "r0 = *(u64 *)(r5 + 0);",
            "r6 += 1;",
            "w3 = w6;",
            "if r3 != 3 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: zext32_copy_wide_step
extern "C" fn zext32_copy_wide_step() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "lock *(u64 *)(r10 - 8) += r8;",
            "r8 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 16) = r6;",
            "r8 &= 1;",
            "r6 += r8;",
            "1:",
            "if r6 <= 10 goto +1;",
            "r0 = *(u64 *)(r5 + 0);",
            "r1 = 0x100000001 ll;",
            "r6 += r1;",
            "w3 = w6;",
            "if r3 < 10 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_ne_is_last
extern "C" fn backedges_ne_is_last() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "if r7 == 0 goto 3f;",
            "if r6 != 6 goto 1b;",
            "goto 2f;",
            "3:",
            "if r6 < 3 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_ne_is_not_last
extern "C" fn backedges_ne_is_not_last() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "r8 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "r8 += 1;",
            "if r7 == 0 goto 3f;",
            "if r8 < 5 goto 1b;",
            "goto 2f;",
            "3:",
            "if r6 >= 100 goto 2f;",
            "if r6 != 3 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_end_then_wrap
extern "C" fn backedges_end_then_wrap() {
    unsafe {
        core::arch::asm!(
            "r1 = 39 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 39 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 39 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "r8 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w5 = -8;",
            "w6 += w5;",
            "r8 += 1;",
            "if r7 == 0 goto 3f;",
            "if r8 < 4 goto 1b;",
            "goto 2f;",
            "3:",
            "if w6 > 15 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_wrap_then_end
extern "C" fn backedges_wrap_then_end() {
    unsafe {
        core::arch::asm!(
            "r1 = 39 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 39 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 39 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "r8 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w5 = -8;",
            "w6 += w5;",
            "r8 += 1;",
            "if r7 == 0 goto 3f;",
            "if r8 < 5 goto 1b;",
            "goto 2f;",
            "3:",
            "if w6 > 15 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_wrap_up_then_end
extern "C" fn backedges_wrap_up_then_end() {
    unsafe {
        core::arch::asm!(
            "r1 = 4294967240 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 4294967240 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 4294967256 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "r8 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += 8;",
            "r8 += 1;",
            "if r7 == 0 goto 3f;",
            "if r8 < 5 goto 1b;",
            "goto 2f;",
            "3:",
            "if w6 < -16 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_away_then_again
extern "C" fn backedges_away_then_again() {
    unsafe {
        core::arch::asm!(
            "r1 = 805306368 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 805306368 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 805306368 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w5 = -0x10000000;",
            "w6 += w5;",
            "if r7 == 0 goto 3f;",
            "if w6 < 0x38000000 goto 1b;",
            "goto 2f;",
            "3:",
            "if w6 != 0x30000000 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_low32_and_64
extern "C" fn backedges_low32_and_64() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "if r7 == 0 goto 3f;",
            "if w6 < 5 goto 1b;",
            "goto 2f;",
            "3:",
            "if r6 < 7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_pointer_wraps
extern "C" fn backedges_pointer_wraps() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "r4 = r10;",
            "r4 += -8;",
            "r5 = r10;",
            "r5 += -512;",
            "r8 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r5 += 8;",
            "r8 += 1;",
            "if r7 == 0 goto 3f;",
            "if r8 < 100000000 goto 1b;",
            "goto 2f;",
            "3:",
            "if r5 < r4 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_same_test
extern "C" fn backedges_same_test() {
    unsafe {
        core::arch::asm!(
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 6 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 1 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 > r1 goto 2f;",
            "r5 = 0;",
            "r8 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r5 += 1;",
            "r8 += 1;",
            "if r3 & 1 goto 3f;",
            "if r8 != r7 goto 1b;",
            "goto 2f;",
            "3:",
            "if r8 != r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_other_bound
extern "C" fn backedges_other_bound() {
    unsafe {
        core::arch::asm!(
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 6 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 1 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 > r1 goto 2f;",
            "r5 = 0;",
            "r8 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r5 += 1;",
            "r8 += 1;",
            "if r3 & 1 goto 3f;",
            "if r8 != r7 goto 1b;",
            "goto 2f;",
            "3:",
            "if r8 != r6 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_other_first
extern "C" fn backedges_other_first() {
    unsafe {
        core::arch::asm!(
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 6 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 1 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 > r1 goto 2f;",
            "r5 = 0;",
            "r8 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r5 += 1;",
            "r8 += 1;",
            "if r3 & 1 goto 3f;",
            "if r8 != r7 goto 1b;",
            "goto 2f;",
            "3:",
            "if r5 != r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_other_op
extern "C" fn backedges_other_op() {
    unsafe {
        core::arch::asm!(
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 6 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 1 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 > r1 goto 2f;",
            "r5 = 0;",
            "r8 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r5 += 1;",
            "r8 += 1;",
            "if r3 & 1 goto 3f;",
            "if r8 != r7 goto 1b;",
            "goto 2f;",
            "3:",
            "if r8 < r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_other_width
extern "C" fn backedges_other_width() {
    unsafe {
        core::arch::asm!(
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 6 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 1 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 > r1 goto 2f;",
            "r5 = 0;",
            "r8 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r5 += 1;",
            "r8 += 1;",
            "if r3 & 1 goto 3f;",
            "if r8 != r7 goto 1b;",
            "goto 2f;",
            "3:",
            "if w8 != w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_no_count
extern "C" fn backedges_no_count() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "if r7 == 0 goto 3f;",
            "if r6 < 3 goto 1b;",
            "goto 2f;",
            "3:",
            "if r7 == 0 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_17
extern "C" fn backedges_17() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "if r6 >= 3 goto 2f;",
            "r6 += 1;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "if r7 == 9 goto 1b;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_first_is_a_range
extern "C" fn backedges_first_is_a_range() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 2 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 2 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "if r7 == 0 goto 3f;",
            "if r7 == 2 goto 4f;",
            "if r6 < 3 goto 1b;",
            "goto 2f;",
            "4:",
            "if r6 < 6 goto 1b;",
            "goto 2f;",
            "3:",
            "if r6 < 4 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_two_variables
extern "C" fn backedges_two_variables() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "r7 += 1;",
            "if r3 & 1 goto 3f;",
            "if r6 < 3 goto 1b;",
            "goto 2f;",
            "3:",
            "if r7 < 6 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_bound1_is_precise
extern "C" fn backedges_bound1_is_precise() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "r4 = 2;",
            "r5 = 2;",
            "r4 = 5;",
            "if r7 == 0 goto +1;",
            "r4 = 3;",
            "r0 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "if r3 & 1 goto 3f;",
            "if r6 < r4 goto 1b;",
            "goto 2f;",
            "3:",
            "if r6 < r5 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: backedges_bound0_is_precise
extern "C" fn backedges_bound0_is_precise() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "r4 = 2;",
            "r5 = 2;",
            "r5 = 5;",
            "if r7 == 0 goto +1;",
            "r5 = 3;",
            "r0 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "if r3 & 1 goto 3f;",
            "if r6 < r4 goto 1b;",
            "goto 2f;",
            "3:",
            "if r6 < r5 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jlt
extern "C" fn post_cond_jlt() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "1:",
            "r0 += 1;",
            "if r0 < 10 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mark_bound_precise
extern "C" fn mark_bound_precise() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r7 = 4096;",
            "if r0 != 42 goto 1f;",
            "r7 = 10;",
            "1:",
            "r0 = 0;",
            "r6 = 0;",
            "2:",
            "r0 += 1;",
            "r6 += 1;",
            "r2 = r0;",
            "r2 = -r2;",
            "r2 += r10;",
            "r3 = *(u8 *)(r2 + 0);",
            "if r6 < r7 goto 2b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mark_base_precise
extern "C" fn mark_base_precise() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = 0;",
            "if r0 != 42 goto 1f;",
            "r6 = 4086;",
            "1:",
            "r0 = 0;",
            "2:",
            "r0 += 1;",
            "r6 += 1;",
            "r2 = r0;",
            "r2 = -r2;",
            "r2 += r10;",
            "r3 = *(u8 *)(r2 + 0);",
            "if r6 < 4096 goto 2b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: eval_expr_small_spill_bound
extern "C" fn eval_expr_small_spill_bound() {
    unsafe {
        core::arch::asm!(
            "r0 = 256;",
            "*(u8 *)(r10 - 8) = r0;",
            "r0 = 0;",
            "1:",
            "r0 += 1;",
            "r1 = *(u64 *)(r10 - 8);",
            "if r0 & 0x200 goto 2f;",
            "if r0 < r1 goto 1b;",
            "2:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: eval_expr_small_spill_bound_fits
extern "C" fn eval_expr_small_spill_bound_fits() {
    unsafe {
        core::arch::asm!(
            "r0 = 10;",
            "*(u8 *)(r10 - 8) = r0;",
            "r0 = 0;",
            "1:",
            "r0 += 1;",
            "r1 = *(u64 *)(r10 - 8);",
            "if r0 & 0x80 goto 2f;",
            "if r0 < r1 goto 1b;",
            "2:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: no_widen_small_spill_counter
extern "C" fn no_widen_small_spill_counter() {
    unsafe {
        core::arch::asm!(
            "r0 = 255;",
            "*(u8 *)(r10 - 8) = r0;",
            "1:",
            "r0 = *(u64 *)(r10 - 8);",
            "r0 += 1;",
            "*(u64 *)(r10 - 8) = r0;",
            "if r0 < 265 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_full_spill_counter
extern "C" fn widen_full_spill_counter() {
    unsafe {
        core::arch::asm!(
            "r0 = 5;",
            "*(u64 *)(r10 - 8) = r0;",
            "1:",
            "r0 = *(u64 *)(r10 - 8);",
            "r0 += 1;",
            "*(u64 *)(r10 - 8) = r0;",
            "if r0 < 15 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_acquire_release_counter
extern "C" fn widen_acquire_release_counter() {
    unsafe {
        core::arch::asm!(
            "r0 = 5;",
            "*(u64 *)(r10 - 8) = r0;",
            "1:",
            ".8byte 1103806111963;",
            "r0 += 1;",
            ".8byte 1172525550299;",
            "if r0 < 15 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_any_small_spill_leaf
extern "C" fn widen_any_small_spill_leaf() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "*(u64 *)(r10 - 8) = r0;",
            "r0 = 256;",
            "*(u8 *)(r10 - 8) = r0;",
            "r6 = 1;",
            "r7 = 0;",
            "1:",
            "r0 = r6;",
            "r6 = *(u64 *)(r10 - 8);",
            "r7 += 1;",
            "if r7 < 2 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_any_unallocated_slot
extern "C" fn widen_any_unallocated_slot() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "if r6 != 1 goto 2f;",
            "*(u64 *)(r10 - 8) = 7;",
            "2:",
            "r0 = *(u64 *)(r10 - 8);",
            "r6 += 1;",
            "if r6 < 3 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_any_zero_spill
extern "C" fn widen_any_zero_spill() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r6 = 0;",
            "1:",
            "if r6 != 1 goto 2f;",
            "*(u64 *)(r10 - 8) = 7;",
            "2:",
            "r0 = *(u64 *)(r10 - 8);",
            "r6 += 1;",
            "if r6 < 3 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_any_misc_slot
extern "C" fn widen_any_misc_slot() {
    unsafe {
        core::arch::asm!(
            "*(u8 *)(r10 - 1) = 1;",
            "r6 = 0;",
            "1:",
            "if r6 != 1 goto 2f;",
            "r1 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 8) = 7;",
            "2:",
            "r0 = *(u64 *)(r10 - 8);",
            "r6 += 1;",
            "if r6 < 3 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: probe_read_stack
extern "C" fn probe_read_stack() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r2 = 8;",
            "r3 = 0;",
            "call 113;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widened_reg_is_not_linked
extern "C" fn widened_reg_is_not_linked() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = r0;",
            "r8 &= 0xff;",
            "r3 = r8;",
            "r3 += 4;",
            "r1 = 0;",
            "1:",
            "r4 = r3;",
            "r4 += 1;",
            "if r3 > 10 goto 3f;",
            "if r4 <= 7 goto 2f;",
            "r0 = *(u64 *)(r9 + 0);",
            "2:",
            "r3 += 1;",
            "r1 += 1;",
            "if r1 < 2 goto 1b;",
            "3:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: kfunc_implicit_arg_in_a_loop
extern "C" fn kfunc_implicit_arg_in_a_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "r1 = 2;",
            "call {bpf_stream_print_stack};",
            "r6 += 1;",
            "if r6 < 4 goto 1b;",
            "r0 = 0;",
            "exit;",
            bpf_stream_print_stack = sym bpf_stream_print_stack,
            options(nostack)
        );
    }
}

// kfunc_root: the C's reference to each kfunc the asm calls, for its
// BTF prototype (llc emits one only for a real call or address load).
#[no_mangle]
#[inline(never)]
extern "C" fn kfunc_root() {
    unsafe {
        bpf_stream_print_stack(0);
    }
}

#[link_section = "tracepoint"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_subprog_probe_read
extern "C" fn widen_subprog_probe_read() {
    unsafe {
        core::arch::asm!(
            "r1 = r10;",
            "r1 += -8;",
            "call {probe_read_stack};",
            "r6 = 0;",
            "1:",
            "r0 = *(u64 *)(r10 - 8);",
            "r1 = r10;",
            "r1 += -8;",
            "call {probe_read_stack};",
            "r6 += 1;",
            "if r6 < 10 goto 1b;",
            "r0 = 0;",
            "exit;",
            probe_read_stack = sym probe_read_stack,
            options(nostack)
        );
    }
}

#[link_section = "tracepoint"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_address_as_a_number
extern "C" fn stack_address_as_a_number() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "*(u64 *)(r10 - 16) = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -24;",
            "r2 = 8;",
            "r3 = r10;",
            "r3 += -16;",
            "call 113;",
            "r1 = *(u64 *)(r10 - 8);",
            "r1 += 1;",
            "*(u64 *)(r10 - 8) = r1;",
            "if r1 < 10 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_overflowing_range
extern "C" fn widen_overflowing_range() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 |= 1;",
            "r1 = 0;",
            "1:",
            "r6 += 24;",
            "r1 += 1;",
            "if r1 < 10 goto 1b;",
            "r0 = r6;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: eval_expr_unallocated_stack_bound
extern "C" fn eval_expr_unallocated_stack_bound() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "1:",
            "r0 += 1;",
            "r1 = *(u64 *)(r10 - 8);",
            "if r0 & 0x80 goto 2f;",
            "if r0 < r1 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: bound_in_rodata
extern "C" fn bound_in_rodata() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = {rodata_bound} ll;",
            "1:",
            "r6 += 1;",
            "r1 = *(u32 *)(r7 + 0);",
            "if r6 >= r1 goto 2f;",
            "if r6 < 16 goto 1b;",
            "2:",
            "r0 = r6;",
            "exit;",
            rodata_bound = sym rodata_bound,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: bound_in_data
extern "C" fn bound_in_data() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = {data_bound} ll;",
            "1:",
            "r6 += 1;",
            "r1 = *(u32 *)(r7 + 0);",
            "if r6 >= r1 goto 2f;",
            "if r6 < 16 goto 1b;",
            "2:",
            "r0 = r6;",
            "exit;",
            data_bound = sym data_bound,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jlt_with_base
extern "C" fn post_cond_jlt_with_base() {
    unsafe {
        core::arch::asm!(
            "r7 = 10 ll;",
            "r0 = 2;",
            "1:",
            "r0 += 1;",
            "if r0 < r7 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: latch_base_differs_from_step
extern "C" fn latch_base_differs_from_step() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "1:",
            "r1 = r0;",
            "r1 += 1;",
            "if r1 >= 10 goto 2f;",
            "r0 += 4;",
            "goto 1b;",
            "2:",
            "r0 = r1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: add_add
extern "C" fn add_add() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "r6 += 1;",
            "r6 += 1;",
            "if r6 < 16 goto 1b;",
            "r0 = r6;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sub
extern "C" fn sub() {
    unsafe {
        core::arch::asm!(
            "r6 = 16;",
            "1:",
            "r6 -= 2;",
            "if r6 > 0 goto 1b;",
            "r0 = r6;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_shifts_by_32
extern "C" fn two_shifts_by_32() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "r6 += 2;",
            "r6 <<= 32;",
            "r6 >>= 32;",
            "if r6 < 16 goto 1b;",
            "r0 = r6;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rsh32_by_reg_32
extern "C" fn rsh32_by_reg_32() {
    unsafe {
        core::arch::asm!(
            "r7 = 100;",
            "r8 = 0;",
            "1:",
            "r1 = r7;",
            "r1 -= 100;",
            "if r1 < 8 goto 2f;",
            "r0 = *(u64 *)(r9 + 0);",
            "2:",
            "r7 += 1;",
            "r7 <<= 32;",
            "r2 = 32;",
            "w7 >>= w2;",
            "r8 += 1;",
            "if r8 < 8 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: lsh32_by_reg_32
extern "C" fn lsh32_by_reg_32() {
    unsafe {
        core::arch::asm!(
            "r7 = 100;",
            "r8 = 0;",
            "1:",
            "r1 = r7;",
            "r1 -= 100;",
            "if r1 < 8 goto 2f;",
            "r0 = *(u64 *)(r9 + 0);",
            "2:",
            "r7 += 1;",
            "r2 = 32;",
            "w7 <<= w2;",
            "r7 >>= 32;",
            "r8 += 1;",
            "if r8 < 8 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: lsh_by_16
extern "C" fn lsh_by_16() {
    unsafe {
        core::arch::asm!(
            "r7 = 100;",
            "r8 = 0;",
            "1:",
            "r1 = r7;",
            "r1 -= 100;",
            "if r1 < 8 goto 2f;",
            "r0 = *(u64 *)(r9 + 0);",
            "2:",
            "r7 += 1;",
            "r7 <<= 16;",
            "r7 >>= 32;",
            "r8 += 1;",
            "if r8 < 8 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rsh_by_33
extern "C" fn rsh_by_33() {
    unsafe {
        core::arch::asm!(
            "r7 = 100;",
            "r8 = 0;",
            "1:",
            "r1 = r7;",
            "r1 -= 100;",
            "if r1 < 8 goto 2f;",
            "r0 = *(u64 *)(r9 + 0);",
            "2:",
            "r7 += 1;",
            "r7 <<= 32;",
            "r7 >>= 33;",
            "r8 += 1;",
            "if r8 < 8 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arsh_by_32
extern "C" fn arsh_by_32() {
    unsafe {
        core::arch::asm!(
            "r7 = 0x7ffffffe;",
            "r8 = 0;",
            "1:",
            "r1 = r7;",
            "r1 -= 0x7ffffffe;",
            "if r1 < 8 goto 2f;",
            "r0 = *(u64 *)(r9 + 0);",
            "2:",
            "r7 += 1;",
            "r7 <<= 32;",
            "r7 s>>= 32;",
            "r8 += 1;",
            "if r8 < 8 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jle
extern "C" fn post_cond_jle() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "1:",
            "r0 += 1;",
            "if r0 <= 10 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jge
extern "C" fn post_cond_jge() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "1:",
            "r0 += 1;",
            "if r0 >= 10 goto 2f;",
            "goto 1b;",
            "2:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_cond_jge
extern "C" fn pre_cond_jge() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "1:",
            "if r0 >= 10 goto 2f;",
            "r0 += 1;",
            "goto 1b;",
            "2:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jne
extern "C" fn post_cond_jne() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "1:",
            "r0 += 1;",
            "if r0 != 3 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jne_neg_step
extern "C" fn post_cond_jne_neg_step() {
    unsafe {
        core::arch::asm!(
            "r0 = 3;",
            "1:",
            "r0 += -1;",
            "if r0 != 0 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: clamp_dependent_overshoot
extern "C" fn clamp_dependent_overshoot() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "r3 = 0;",
            "1:",
            "r3 += 1;",
            "if r3 != 5 goto 2f;",
            "r2 = 0;",
            "2:",
            "r1 += 1;",
            "if r1 != 5 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: clamp_dependent_overshoot32
extern "C" fn clamp_dependent_overshoot32() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "w3 = 0;",
            "1:",
            "w3 += 1;",
            "if w3 != 5 goto 2f;",
            "r2 = 0;",
            "2:",
            "r1 += 1;",
            "if r1 != 5 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_cond_je1
extern "C" fn pre_cond_je1() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "1:",
            "if r0 == 3 goto 2f;",
            "r0 += 1;",
            "goto 1b;",
            "2:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jne32
extern "C" fn post_cond_jne32() {
    unsafe {
        core::arch::asm!(
            "w0 = 0;",
            "1:",
            "w0 += 1;",
            "if w0 != 3 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jne32_overflow
extern "C" fn post_cond_jne32_overflow() {
    unsafe {
        core::arch::asm!(
            "w0 = 0xffffffff;",
            "1:",
            "w0 += 3;",
            "if w0 != 5 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jne32_full_range
extern "C" fn post_cond_jne32_full_range() {
    unsafe {
        core::arch::asm!(
            "w0 = 0;",
            "w1 = 0;",
            "1:",
            "w0 += 3;",
            "w1 += 1;",
            "if w1 != 1431655767 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jne32_base_mismatch
extern "C" fn post_cond_jne32_base_mismatch() {
    unsafe {
        core::arch::asm!(
            "r0 = -6;",
            "1:",
            "w0 += -3;",
            "if w0 != -12 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jne32_neg_step
extern "C" fn post_cond_jne32_neg_step() {
    unsafe {
        core::arch::asm!(
            "w0 = 0;",
            "1:",
            "w0 += -1;",
            "if w0 != -2 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jne32_signed_boundary
extern "C" fn post_cond_jne32_signed_boundary() {
    unsafe {
        core::arch::asm!(
            "r0 = -9223372036854775807 ll;",
            "1:",
            "w0 += 2;",
            "if w0 != 5 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pre_cond_je32
extern "C" fn pre_cond_je32() {
    unsafe {
        core::arch::asm!(
            "w0 = 0;",
            "1:",
            "if w0 == 3 goto 2f;",
            "w0 += 1;",
            "goto 1b;",
            "2:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_alu32_jmp64
extern "C" fn post_cond_alu32_jmp64() {
    unsafe {
        core::arch::asm!(
            "w0 = 0;",
            "r1 = 0x100000003 ll;",
            "r9 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w0 += 1;",
            "if r0 != r1 goto 1b;",
            "2:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_alu64_jmp32
extern "C" fn post_cond_alu64_jmp32() {
    unsafe {
        core::arch::asm!(
            "r0 = 2147483646;",
            "r9 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r0 += 1;",
            "if w0 s<= 2147483647 goto 1b;",
            "2:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_alu32_jmp64_bounded
extern "C" fn post_cond_alu32_jmp64_bounded() {
    unsafe {
        core::arch::asm!(
            "w0 = -4;",
            "r1 = 0xffffffff ll;",
            "1:",
            "w0 += 1;",
            "if r0 s< r1 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_alu64_jmp32_bounded
extern "C" fn post_cond_alu64_jmp32_bounded() {
    unsafe {
        core::arch::asm!(
            "r0 = -6;",
            "1:",
            "r0 += 2;",
            "if w0 s< 0 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: one_backedge_two_exits
extern "C" fn one_backedge_two_exits() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "call 7;",
            "if r0 == 0 goto 2f;",
            "r6 += 1;",
            "if r6 != 3 goto 1b;",
            "2:",
            "r0 = r6;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: returns_zero
extern "C" fn returns_zero() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_around_301_exits
extern "C" fn loop_around_301_exits() {
    unsafe {
        core::arch::asm!(
            "r7 = 0;",
            "3:",
            "r6 = 0;",
            "1:",
            "call {returns_zero};",
            ".rept 300;",
            "if r0 == 7 goto 2f;",
            ".endr;",
            "r6 += 1;",
            "if r6 != 4 goto 1b;",
            "r7 += 1;",
            "if r7 != 4 goto 3b;",
            "2:",
            "r0 = 0;",
            "exit;",
            returns_zero = sym returns_zero,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: correlated_regs
extern "C" fn correlated_regs() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64*)(r10 - 8) = r1;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r6 = r0;",
            "r0 = 0;",
            "r1 = 0;",
            "1:",
            "r2 = r6;",
            "r2 += r1;",
            "*(u8 *)(r2 + 0) = 1;",
            "r0 += 1;",
            "r1 += 2;",
            "if r0 < 8 goto 1b;",
            "2:",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_loops_precise_var1
extern "C" fn nested_loops_precise_var1() {
    unsafe {
        core::arch::asm!(
            "*(u64*)(r10 - 8) = 0;",
            "r1 = {map} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 3f;",
            "r1 = 0;",
            "r3 = 0;",
            "1:",
            "r2 = 0;",
            "2:",
            "r2 += 1;",
            "r3 += 1;",
            "r3 <<= 1;",
            "r3 >>= 1;",
            "if r2 < 4 goto 2b;",
            "r1 += 1;",
            "if r1 < 4 goto 1b;",
            "r4 = r0;",
            "r4 += r3;",
            "*(u8 *)(r4 + 0) = 1;",
            "r0 = 0;",
            "3:",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_loop_with_two_exits
extern "C" fn nested_loop_with_two_exits() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = 0;",
            "1:",
            "r6 += 1;",
            "r7 = 0;",
            "2:",
            "r7 += 1;",
            "r8 = 0;",
            "3:",
            "r8 += 1;",
            "call 7;",
            "if r0 == 42 goto +1;",
            "goto 4f;",
            "if r8 < 100 goto 3b;",
            "if r7 < 100 goto 2b;",
            "4:",
            "if r6 < 100 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: exit_loop_into_loop_header
extern "C" fn exit_loop_into_loop_header() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "r2 = 0;",
            "loop_a_4:",
            "r1 += 1;",
            "if r1 < 10 goto loop_a_4;",
            "loop_b_4:",
            "r2 += 1;",
            "if r2 < 10 goto loop_b_4;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: enter_nested_loop_from_side
extern "C" fn enter_nested_loop_from_side() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = 0;",
            "r7 = 0;",
            "r8 = 0;",
            "r9 = 0;",
            "a_5:",
            "r6 += 1;",
            "b_5:",
            "r7 += 1;",
            "call 7;",
            "if r0 == 5 goto d_5;",
            "if r7 < 3 goto b_5;",
            "if r6 < 3 goto a_5;",
            "c_5:",
            "r8 += 1;",
            "d_5:",
            "r9 += 1;",
            "if r9 < 3 goto d_5;",
            "if r8 < 3 goto c_5;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_irreducible_loop
extern "C" fn nested_irreducible_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "a_6:",
            "r6 += 1;",
            "call 7;",
            "r7 = 0;",
            "if r0 > 5 goto alternate_6;",
            "b_6:",
            "r8 = r6;",
            "goto body_6;",
            "alternate_6:",
            "r8 = r6;",
            "r8 += 1;",
            "body_6:",
            "r6 = r8;",
            "r9 = 0;",
            "c_6:",
            "r9 += 1;",
            "if r9 < 3 goto c_6;",
            "r7 += 1;",
            "if r7 < 4 goto b_6;",
            "if r6 < 4 goto a_6;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_irreducible_loop2
extern "C" fn nested_irreducible_loop2() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "a_7:",
            "r6 += 1;",
            "call 7;",
            "r7 = 0;",
            "if r0 > 5 goto alternate_7;",
            "b_7:",
            "r7 += 1;",
            "alternate_7:",
            "call 7;",
            "if r0 == 42 goto exit_7;",
            "r7 += 1;",
            "if r7 < 4 goto b_7;",
            "if r6 < 4 goto a_7;",
            "r0 = 0;",
            "exit_7:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_nonconst_base
extern "C" fn widen_nonconst_base() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r7 = r0;",
            "r7 &= 0x6;",
            "r6 = 0;",
            "1:",
            "r7 += 6;",
            "r6 += 1;",
            "if r6 < 3 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_nonconst_base_refined
extern "C" fn widen_nonconst_base_refined() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r7 = r0;",
            "r7 &= 0xc;",
            "if r7 < 1 goto 2f;",
            "r8 = 0;",
            "1:",
            "r7 += 4;",
            "r8 += 1;",
            "if r8 < 3 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sibling_inner_loops
extern "C" fn sibling_inner_loops() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "r7 = 0;",
            "2:",
            "r7 += 1;",
            "if r7 < 3 goto 2b;",
            "3:",
            "r7 += -1;",
            "if r7 != 0 goto 3b;",
            "r6 += 1;",
            "if r6 < 4 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: uninit_slot_counter
extern "C" fn uninit_slot_counter() {
    unsafe {
        core::arch::asm!(
            "1:",
            "r0 = *(u64 *)(r10 - 8);",
            "r0 += 1;",
            "*(u64 *)(r10 - 8) = r0;",
            "if r0 < 10 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: conditional_assignment_on_second_iteration
extern "C" fn conditional_assignment_on_second_iteration() {
    unsafe {
        core::arch::asm!(
            "r7 = 5;",
            "r6 = 0;",
            "1:",
            "if r6 >= 3 goto 3f;",
            "if r6 != 1 goto 2f;",
            "r7 = 10;",
            "2:",
            "r6 += 1;",
            "goto 1b;",
            "3:",
            "if r7 == 10 goto 4f;",
            "r0 = *(u64 *)(r10 + 0);",
            "4:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: changing_latch_bound
extern "C" fn changing_latch_bound() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 3;",
            "loop_8:",
            "r6 += 1;",
            "if r6 >= r7 goto exit_8;",
            "if r6 != 1 goto next_8;",
            "r7 = 100;",
            "next_8:",
            "goto loop_8;",
            "exit_8:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: conditional_stack_pointer_assignment
extern "C" fn conditional_stack_pointer_assignment() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 16) = 0;",
            "*(u64 *)(r10 - 8) = 0;",
            "r7 = r10;",
            "r7 += -16;",
            "r8 = r10;",
            "r8 += -8;",
            "r6 = 0;",
            "1:",
            "if r6 >= 3 goto 3f;",
            "if r6 != 1 goto 2f;",
            "r7 = r8;",
            "2:",
            "r6 += 1;",
            "goto 1b;",
            "3:",
            "r0 = *(u64 *)(r7 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: no_widen_any_map_origin
extern "C" fn no_widen_any_map_origin() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {small_map} ll;",
            "call 1;",
            "if r0 == 0 goto 3f;",
            "r6 = r0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 3f;",
            "r7 = r0;",
            "r7 += 32;",
            "r8 = 0;",
            "1:",
            "if r8 != 1 goto 2f;",
            "r6 = r7;",
            "2:",
            "r0 = *(u32 *)(r6 + 0);",
            "r8 += 1;",
            "if r8 < 3 goto 1b;",
            "3:",
            "r0 = 0;",
            "exit;",
            small_map = sym small_map,
            map = sym map,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: any_stack_origin_callee
extern "C" fn any_stack_origin_callee() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r6 = r1;",
            "r7 = r10;",
            "r7 += -8;",
            "r8 = 0;",
            "1:",
            "if r8 != 1 goto 2f;",
            "r6 = r7;",
            "2:",
            "r8 += 1;",
            "if r8 < 3 goto 1b;",
            "r0 = *(u64 *)(r6 + 0);",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: no_widen_any_stack_origin
extern "C" fn no_widen_any_stack_origin() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 16) = 0;",
            "r1 = r10;",
            "r1 += -16;",
            "call {any_stack_origin_callee};",
            "exit;",
            any_stack_origin_callee = sym any_stack_origin_callee,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: scrub_slot_callee
extern "C" fn scrub_slot_callee() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "*(u32 *)(r1 + 4) = 1;",
            "call 7;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: clamp_callee_state_pruning
extern "C" fn clamp_callee_state_pruning() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r6 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -8;",
            "call {scrub_slot_callee};",
            "r6 += 1;",
            "if r6 < 10 goto 1b;",
            "r0 = *(u32 *)(r10 - 4);",
            "exit;",
            scrub_slot_callee = sym scrub_slot_callee,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: clamp_nested_loop_state_pruning
extern "C" fn clamp_nested_loop_state_pruning() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u16 *)(r10 - 4) = r1;",
            "r6 = 0;",
            "1:",
            "r7 = 0;",
            "2:",
            "*(u8 *)(r10 - 4) = 1;",
            "r7 += 1;",
            "if r7 < 3 goto 2b;",
            "r6 += 1;",
            "if r6 < 10 goto 1b;",
            "r0 = *(u16 *)(r10 - 4);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: clamp_nested_unrolled_loop_state_pruning
extern "C" fn clamp_nested_unrolled_loop_state_pruning() {
    unsafe {
        core::arch::asm!(
            "w1 = 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "r6 = 0;",
            "1:",
            "*(u32 *)(r10 - 4) = 1;",
            "r7 = 1;",
            "2:",
            "r7 *= 2;",
            "if r7 < 4 goto 2b;",
            "r6 += 1;",
            "if r6 < 10 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: partial_spill32_inc
extern "C" fn partial_spill32_inc() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "1:",
            "if r6 & 1 goto 2f;",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "2:",
            "r6 += 1;",
            "if r6 < 10 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: partial_spill16_inc
extern "C" fn partial_spill16_inc() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u16 *)(r10 - 8) = r1;",
            "1:",
            "r1 = *(u16 *)(r10 - 8);",
            "w1 += 1;",
            "*(u16 *)(r10 - 8) = r1;",
            "r6 += 1;",
            "if r6 < 10 goto 1b;",
            "r0 = *(u16 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: partial_spill32_inc_in_nested_loop
extern "C" fn partial_spill32_inc_in_nested_loop() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "1:",
            "r7 = 0;",
            "2:",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "r7 += 1;",
            "if r7 < 3 goto 2b;",
            "r6 += 1;",
            "if r6 < 10 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: partial_spill32_two_slots
extern "C" fn partial_spill32_two_slots() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "*(u32 *)(r10 - 16) = r1;",
            "1:",
            "r2 = *(u32 *)(r10 - 16);",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "*(u32 *)(r10 - 16) = r1;",
            "*(u32 *)(r10 - 8) = r2;",
            "r6 += 1;",
            "if r6 < 10 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: partial_spill32_flag
extern "C" fn partial_spill32_flag() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "1:",
            "if r6 != 77 goto 2f;",
            "r1 = 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "2:",
            "r6 += 1;",
            "if r6 < 1000000 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: partial_spill32_copy_of_counter
extern "C" fn partial_spill32_copy_of_counter() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "1:",
            "r7 = *(u32 *)(r10 - 8);",
            "*(u32 *)(r10 - 8) = r6;",
            "r6 += 1;",
            "if r6 < 1000000 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: partial_spill32_copy_of_invariant
extern "C" fn partial_spill32_copy_of_invariant() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "r1 = 5;",
            "*(u32 *)(r10 - 16) = r1;",
            "1:",
            "r7 = *(u32 *)(r10 - 8);",
            "r1 = *(u32 *)(r10 - 16);",
            "*(u32 *)(r10 - 8) = r1;",
            "r6 += 1;",
            "if r6 < 1000000 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: partial_spill32_dead_at_the_head
extern "C" fn partial_spill32_dead_at_the_head() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "1:",
            "call 7;",
            "*(u32 *)(r10 - 8) = r0;",
            "r1 = *(u32 *)(r10 - 4);",
            "r6 += 1;",
            "if r6 < 1000000 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: partial_spill32_unknown
extern "C" fn partial_spill32_unknown() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u32 *)(r10 - 8) = r0;",
            "1:",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "r6 += 1;",
            "if r6 < 1000000 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_inc
extern "C" fn spill32_inc() {
    unsafe {
        core::arch::asm!(
            "r1 = 30064771072 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 30064771072 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 30064771072 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "*(u32 *)(r10 - 8) = r6;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "if r1 != r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_second_load
extern "C" fn spill32_second_load() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "*(u32 *)(r10 - 8) = r6;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "r1 = *(u32 *)(r10 - 8);",
            "if w1 != w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_add64
extern "C" fn spill32_add64() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "*(u32 *)(r10 - 8) = r6;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r1 = *(u32 *)(r10 - 8);",
            "r1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "r1 <<= 32;",
            "r1 >>= 32;",
            "if r1 != r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_first_is_a_range
extern "C" fn spill32_first_is_a_range() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 6 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 > r1 goto 2f;",
            "*(u32 *)(r10 - 8) = r6;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "if w1 < w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_first_is_a_range_pre
extern "C" fn spill32_first_is_a_range_pre() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 6 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 3 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 6 ll;",
            "if r7 > r1 goto 2f;",
            "*(u32 *)(r10 - 8) = r6;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r1 = *(u32 *)(r10 - 8);",
            "if r1 >= r7 goto 2f;",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_first_is_precise
extern "C" fn spill32_first_is_precise() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 1 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 0 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 1 ll;",
            "if r7 > r1 goto 2f;",
            "if r7 == 0 goto +1;",
            "r6 = 2;",
            "*(u32 *)(r10 - 8) = r6;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "if w1 != 5 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_first_is_64bit
extern "C" fn spill32_first_is_64bit() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "*(u64 *)(r10 - 8) = r6;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "if w1 != w7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sext32_iv_hi32_dead
extern "C" fn sext32_iv_hi32_dead() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "lock *(u64 *)(r10 - 8) += r8;",
            "r8 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 16) = r6;",
            "1:",
            "r9 += 1;",
            "r2 = *(u32 *)(r10 - 16);",
            "r2 -= r7;",
            "if r2 <= 7 goto +1;",
            "r0 = *(u64 *)(r5 + 0);",
            "w1 = *(u32 *)(r10 - 16);",
            "w1 += 1;",
            "r3 = (s32)r1;",
            "*(u64 *)(r10 - 16) = r3;",
            "if w1 != 8 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sext32_iv_hi32_dead_oob
extern "C" fn sext32_iv_hi32_dead_oob() {
    unsafe {
        core::arch::asm!(
            "r6 = 0 ll;",
            "r7 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "lock *(u64 *)(r10 - 8) += r8;",
            "r8 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r10 - 16) = r6;",
            "1:",
            "r9 += 1;",
            "r2 = *(u32 *)(r10 - 16);",
            "r2 -= r7;",
            "if r2 <= 7 goto +1;",
            "r0 = *(u64 *)(r5 + 0);",
            "w1 = *(u32 *)(r10 - 16);",
            "w1 += 1;",
            "r3 = (s32)r1;",
            "*(u64 *)(r10 - 16) = r3;",
            "if w1 != 9 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_is_a_stack_offset
extern "C" fn spill32_is_a_stack_offset() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "1:",
            "r1 = *(u32 *)(r10 - 8);",
            "r2 = r10;",
            "r2 += -48;",
            "r2 += r1;",
            "*(u64 *)(r2 + 0) = r6;",
            "w1 += 8;",
            "*(u32 *)(r10 - 8) = r1;",
            "r6 += 1;",
            "if r6 < 4 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_unknown_is_a_stack_offset
extern "C" fn spill32_unknown_is_a_stack_offset() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u32 *)(r10 - 8) = r0;",
            "1:",
            "r1 = *(u32 *)(r10 - 8);",
            "r2 = r1;",
            "r2 &= 24;",
            "r3 = r10;",
            "r3 += -48;",
            "r3 += r2;",
            "*(u64 *)(r3 + 0) = r6;",
            "w1 += 8;",
            "*(u32 *)(r10 - 8) = r1;",
            "r6 += 1;",
            "if r6 < 1000000 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_large_step
extern "C" fn spill32_large_step() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 = w0;",
            "r1 = 0;",
            "r6 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "1:",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 0x8000;",
            "*(u32 *)(r10 - 8) = r1;",
            "r6 += 1;",
            "if r6 < 4 goto 1b;",
            "r0 = *(u32 *)(r10 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_sext_load
extern "C" fn spill32_sext_load() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "*(u32 *)(r10 - 8) = r6;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r1 = *(u32 *)(r10 - 8);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "r1 = *(s32 *)(r10 - 8);",
            "if r1 != r7 goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill32_other_slot
extern "C" fn spill32_other_slot() {
    unsafe {
        core::arch::asm!(
            "r1 = 0 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r6 = *(u64 *)(r10 - 8);",
            "r1 = 5 ll;",
            "*(u64 *)(r10 - 8) = 0;",
            "lock *(u64 *)(r10 - 8) += r1;",
            "r7 = *(u64 *)(r10 - 8);",
            "r9 = 0;",
            "r1 = 0 ll;",
            "if r6 < r1 goto 2f;",
            "r1 = 0 ll;",
            "if r6 > r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 < r1 goto 2f;",
            "r1 = 5 ll;",
            "if r7 > r1 goto 2f;",
            "*(u32 *)(r10 - 16) = r6;",
            "*(u32 *)(r10 - 8) = r6;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r1 = *(u32 *)(r10 - 8);",
            "if w1 == w7 goto 2f;",
            "r1 = *(u32 *)(r10 - 16);",
            "w1 += 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "goto 1b;",
            "2:",
            "r0 = r9;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: conditional_scalar_assignment_gcd
extern "C" fn conditional_scalar_assignment_gcd() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 3;",
            "r7 = r0;",
            "r7 *= 6;",
            "r7 += 1;",
            "r8 = r0;",
            "r8 *= 9;",
            "r8 += 1;",
            "r6 = 0;",
            "1:",
            "if r6 >= 3 goto 3f;",
            "if r6 != 1 goto 2f;",
            "r7 = r8;",
            "2:",
            "r6 += 1;",
            "goto 1b;",
            "3:",
            "r0 = r7;",
            "r0 %= 3;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_clears_a_bit
extern "C" fn and_clears_a_bit() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "r6 = 0;",
            "1:",
            "r1 = 1;",
            "r1 <<= r6;",
            "r1 ^= -1;",
            "r7 &= r1;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "r0 = r7;",
            "r0 &= 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_on_the_right
extern "C" fn and_on_the_right() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "r6 = 0;",
            "1:",
            "r1 = r8;",
            "r1 &= r7;",
            "r7 = r1;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "r0 = r7;",
            "r0 &= 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_0_or_64
extern "C" fn and_0_or_64() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 64;",
            "r6 = 0;",
            "1:",
            "r7 &= r8;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "r0 = r7;",
            "r0 &= 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: zext32_or_nothing
extern "C" fn zext32_or_nothing() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 >>= 8;",
            "r6 = 0;",
            "1:",
            "if r8 == 0 goto +1;",
            "w7 = w7;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "r0 = r7;",
            "r0 &= 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_64_to_127
extern "C" fn and_64_to_127() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 63;",
            "r7 |= 64;",
            "r6 = 0;",
            "1:",
            "r7 &= 127;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "r0 = r7;",
            "r0 &= 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rsh_on_one_path
extern "C" fn rsh_on_one_path() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "r6 = 0;",
            "1:",
            "if r8 == 0 goto +1;",
            "r7 >>= 1;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "r0 = r7;",
            "r0 &= 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rsh_then_and
extern "C" fn rsh_then_and() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "r6 = 0;",
            "1:",
            "r7 >>= 1;",
            "r7 &= r8;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "r0 = r7;",
            "r0 &= 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: lsh_grows
extern "C" fn lsh_grows() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 15;",
            "r6 = 0;",
            "1:",
            "r7 <<= 1;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "r0 = r7;",
            "r0 &= 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: same_constant
extern "C" fn same_constant() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 = 17;",
            "r6 = 0;",
            "1:",
            "r7 &= 31;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "r0 = r7;",
            "r0 &= 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: same_wide_constant
extern "C" fn same_wide_constant() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 = 0xffffffff00000011 ll;",
            "r6 = 0;",
            "1:",
            "r7 &= -239;",
            "r6 += 1;",
            "if r6 < 8 goto 1b;",
            "r0 = r7;",
            "r0 &= 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pointer_is_not_scalar
extern "C" fn pointer_is_not_scalar() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_10;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r7 &= 127;",
            "r1 = r6;",
            "r1 += r7;",
            "r3 = r1;",
            "r3 = le64 r3;",
            "if r3 < 64 goto out_10;",
            "r1 += -64;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_10:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_tested_after_the_add
extern "C" fn index_tested_after_the_add() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_11;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r6;",
            "r1 += r7;",
            "if r7 > 63 goto out_11;",
            "r0 = *(u8 *)(r6 + 0);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_11:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: low_32_bits_of_the_index_tested
extern "C" fn low_32_bits_of_the_index_tested() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_12;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r2 = 0x1000000ff ll;",
            "r2 &= r8;",
            "r1 = r6;",
            "r1 += r2;",
            "w3 = w2;",
            "if r3 > 63 goto out_12;",
            "r0 = *(u8 *)(r6 + 0);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_12:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_is_constant
extern "C" fn index_is_constant() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_13;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r9;",
            "r2 = 0;",
            "r3 = r10;",
            "r3 += -16;",
            "call {bpf_dynptr_from_skb};",
            "r8 >>= 1;",
            "r7 = r10;",
            "r7 += -32;",
            "r1 = r7;",
            "r1 += r8;",
            "r2 = 16 ll;",
            "if r8 != r2 goto out_13;",
            "r2 = 0;",
            "r3 = r7;",
            "r4 = 0;",
            "call {bpf_dynptr_slice_rdwr};",
            "r1 = r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_13:",
            "r0 = 0;",
            "exit;",
            bpf_dynptr_from_skb = sym bpf_dynptr_from_skb,
            bpf_dynptr_slice_rdwr = sym bpf_dynptr_slice_rdwr,
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_is_constant_that_the_add_refuses
extern "C" fn index_is_constant_that_the_add_refuses() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_14;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r9;",
            "r2 = 0;",
            "r3 = r10;",
            "r3 += -16;",
            "call {bpf_dynptr_from_skb};",
            "r8 >>= 1;",
            "r7 = r10;",
            "r7 += -32;",
            "r1 = r7;",
            "r1 += r8;",
            "r2 = 0x100000010 ll;",
            "if r8 != r2 goto out_14;",
            "r2 = 0;",
            "r3 = r7;",
            "r4 = 0;",
            "call {bpf_dynptr_slice_rdwr};",
            "r1 = r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_14:",
            "r0 = 0;",
            "exit;",
            bpf_dynptr_from_skb = sym bpf_dynptr_from_skb,
            bpf_dynptr_slice_rdwr = sym bpf_dynptr_slice_rdwr,
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_is_empty
extern "C" fn index_is_empty() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_15;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r7 &= 1;",
            "r7 *= 7;",
            "r7 += -2;",
            "r1 = r6;",
            "r1 += r7;",
            "r1 += 2;",
            "if r7 & 1 goto l_15;",
            "goto out_15;",
            "l_15:",
            "if r7 & 2 goto m_15;",
            "goto out_15;",
            "m_15:",
            "r1 += 1;",
            "r0 = *(u8 *)(r6 + 0);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_15:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: outermost_common_base
extern "C" fn outermost_common_base() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_16;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 8) = r8;",
            "r2 = *(u16 *)(r10 - 8);",
            "r3 = r2;",
            "r3 += 1;",
            "w4 = w2;",
            "w4 += -1;",
            "if r4 > 61 goto out_16;",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_16:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: innermost_common_base
extern "C" fn innermost_common_base() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_17;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 8) = r8;",
            "r2 = *(u16 *)(r10 - 8);",
            "r3 = r8;",
            "r3 += 1;",
            "w4 = w2;",
            "w4 += -1;",
            "if r4 > 61 goto out_17;",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_17:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: masked_copy_tested
extern "C" fn masked_copy_tested() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_18;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r8 >>= 56;",
            "r2 = r8;",
            "r2 &= 255;",
            "if r2 > 3 goto out_18;",
            "r8 <<= 4;",
            "r1 = r6;",
            "r1 += r8;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_18:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: masked_copy_tested_256_is_0
extern "C" fn masked_copy_tested_256_is_0() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_19;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r8 >>= 55;",
            "r2 = r8;",
            "r2 &= 255;",
            "if r2 > 3 goto out_19;",
            "r8 <<= 4;",
            "r1 = r6;",
            "r1 += r8;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_19:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scaled_index_tested_after_the_add
extern "C" fn scaled_index_tested_after_the_add() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_20;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r6;",
            "*(u64 *)(r10 - 24) = r8;",
            "r2 = *(u64 *)(r10 - 24);",
            "r2 &= 255;",
            "r3 = r2;",
            "r3 *= 20;",
            "r1 = *(u64 *)(r10 - 16);",
            "r1 += r3;",
            "r3 = 4;",
            "if r3 > r2 goto l_20;",
            "goto out_20;",
            "l_20:",
            "r0 = *(u64 *)(r10 - 16);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_20:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scaled_index_tested_after_the_add_oob
extern "C" fn scaled_index_tested_after_the_add_oob() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_21;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r6;",
            "*(u64 *)(r10 - 24) = r8;",
            "r2 = *(u64 *)(r10 - 24);",
            "r2 &= 255;",
            "r3 = r2;",
            "r3 *= 20;",
            "r1 = *(u64 *)(r10 - 16);",
            "r1 += r3;",
            "r3 = 5;",
            "if r3 > r2 goto l_21;",
            "goto out_21;",
            "l_21:",
            "r0 = *(u64 *)(r10 - 16);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_21:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scaled_index_in_the_other_branch
extern "C" fn scaled_index_in_the_other_branch() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_22;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r2 = r7;",
            "r2 *= 8;",
            "r1 = r6;",
            "r1 += r2;",
            "if r7 > 7 goto l_22;",
            "goto out_22;",
            "l_22:",
            "r0 = *(u8 *)(r6 + 0);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_22:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scaled_index_is_32bit
extern "C" fn scaled_index_is_32bit() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_23;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "w2 = w7;",
            "w2 *= 16;",
            "r1 = r6;",
            "r1 += r2;",
            "if r7 > 3 goto out_23;",
            "r0 = *(u8 *)(r6 + 0);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_23:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scaled_index_is_32bit_and_wraps
extern "C" fn scaled_index_is_32bit_and_wraps() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_24;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r8 >>= 32;",
            "w2 = w8;",
            "w2 *= 16;",
            "r3 = r8;",
            "r3 *= 16;",
            "if r2 > 48 goto out_24;",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_24:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalar_is_evaluated
extern "C" fn scalar_is_evaluated() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_25;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r3 = r7;",
            "r3 *= 8;",
            "r2 = 63;",
            "r2 -= r3;",
            "if r7 > 7 goto out_25;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_25:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalar_is_evaluated_oob
extern "C" fn scalar_is_evaluated_oob() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_26;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r3 = r7;",
            "r3 *= 8;",
            "r2 = 63;",
            "r2 -= r3;",
            "if r7 > 8 goto out_26;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_26:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: leader_plus_constant
extern "C" fn leader_plus_constant() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_27;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r4 = r8;",
            "r4 += 1;",
            "r2 = r4;",
            "r2 *= 8;",
            "r4 = 0;",
            "if r8 > 6 goto out_27;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_27:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: leader_plus_constant_oob
extern "C" fn leader_plus_constant_oob() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_28;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r4 = r8;",
            "r4 += 1;",
            "r2 = r4;",
            "r2 *= 8;",
            "r4 = 0;",
            "if r8 > 7 goto out_28;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_28:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shifted_index
extern "C" fn shifted_index() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_29;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r2 = r8;",
            "r2 >>= 2;",
            "r1 = r6;",
            "r1 += r2;",
            "if r8 > 255 goto out_29;",
            "r0 = *(u8 *)(r6 + 0);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_29:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: remainder_of_low_32_bits
extern "C" fn remainder_of_low_32_bits() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_30;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "w3 = w8;",
            "r2 = r8;",
            "r2 %= 100;",
            "r8 = 0;",
            "if r3 > 63 goto out_30;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_30:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: operand_has_a_leader_but_no_value
extern "C" fn operand_has_a_leader_but_no_value() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_31;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "w3 = w8;",
            "r2 = r8;",
            "r2 >>= 32;",
            "r2 += r7;",
            "r8 = 0;",
            "if r7 != 0 goto out_31;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_31:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: bound_of_loop_above_a_32bit_spill
extern "C" fn bound_of_loop_above_a_32bit_spill() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_32;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r8;",
            "r3 = 5;",
            "*(u32 *)(r10 - 16) = r3;",
            "r1 = 0;",
            "l_32:",
            "r2 = *(u64 *)(r10 - 16);",
            "r1 += 1;",
            "if r1 < r2 goto l_32;",
            "r1 *= 12;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_32:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: zero_extension_of_low_8_bits
extern "C" fn zero_extension_of_low_8_bits() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_33;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r3 = r8;",
            "r3 &= 0xff;",
            "r2 = r8;",
            "r2 &= 0xffff;",
            "r2 *= 8;",
            "r8 = 0;",
            "if r3 > 7 goto out_33;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_33:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_partial_spills_of_one_value
extern "C" fn two_partial_spills_of_one_value() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_34;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r4 = 0;",
            "*(u64 *)(r10 - 16) = r4;",
            "*(u32 *)(r10 - 16) = r8;",
            "r4 = 0x100000000 ll;",
            "*(u64 *)(r10 - 24) = r4;",
            "*(u32 *)(r10 - 24) = r8;",
            "r2 = *(u64 *)(r10 - 16);",
            "r3 = *(u64 *)(r10 - 24);",
            "if r2 > 63 goto out_34;",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_34:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: step_of_the_address_base
extern "C" fn step_of_the_address_base() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_35;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r2 = r7;",
            "r2 &= 7;",
            "r2 <<= 3;",
            "r3 = r6;",
            "r3 += r2;",
            "r8 >>= 32;",
            "r1 = r3;",
            "r1 += r8;",
            "if r8 > 7 goto out_35;",
            "r0 = *(u64 *)(r1 + 0);",
            "r0 = *(u8 *)(r3 + 0);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_35:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: dividend_tested
extern "C" fn dividend_tested() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_36;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r3 = r7;",
            "r2 = r8;",
            "r2 s/= r3;",
            "if r8 > 7 goto out_36;",
            "r2 &= 63;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_36:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: operand_is_overwritten
extern "C" fn operand_is_overwritten() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_37;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r9 = r7;",
            "r9 *= 8;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "if r7 > 7 goto out_37;",
            "r1 = r6;",
            "r1 += r9;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_37:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pointer_minus_index
extern "C" fn pointer_minus_index() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_38;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r6;",
            "r1 += 63;",
            "r1 -= r7;",
            "if r7 > 63 goto out_38;",
            "r0 = *(u8 *)(r6 + 0);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_38:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pointer_minus_index_oob
extern "C" fn pointer_minus_index_oob() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_39;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r6;",
            "r1 += 63;",
            "r1 -= r7;",
            "if r7 > 64 goto out_39;",
            "r0 = *(u8 *)(r6 + 0);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_39:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: offset_of_pointer_is_not_scalar
extern "C" fn offset_of_pointer_is_not_scalar() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_40;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r2 = r7;",
            "r2 *= 2;",
            "r5 = r6;",
            "r5 += r2;",
            "r3 = r5;",
            "r3 = le64 r3;",
            "if r7 > 7 goto out_40;",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_40:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: product_of_pointer
extern "C" fn product_of_pointer() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_41;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r5 = r6;",
            "r5 += r7;",
            "r3 = r5;",
            "r3 = le64 r3;",
            "r3 *= 2;",
            "if r7 > 7 goto out_41;",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_41:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scaled_index_that_the_add_refuses
extern "C" fn scaled_index_that_the_add_refuses() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_42;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r9;",
            "r2 = 0;",
            "r3 = r10;",
            "r3 += -16;",
            "call {bpf_dynptr_from_skb};",
            "r8 >>= 8;",
            "r7 = r10;",
            "r7 += -32;",
            "r3 = r8;",
            "r3 *= 16;",
            "r1 = r7;",
            "r1 += r3;",
            "r2 = 0x10000001 ll;",
            "if r8 != r2 goto out_42;",
            "r2 = 0;",
            "r3 = r7;",
            "r4 = 0;",
            "call {bpf_dynptr_slice_rdwr};",
            "r1 = r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_42:",
            "r0 = 0;",
            "exit;",
            bpf_dynptr_from_skb = sym bpf_dynptr_from_skb,
            bpf_dynptr_slice_rdwr = sym bpf_dynptr_slice_rdwr,
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: clamp
extern "C" fn clamp() {
    unsafe {
        core::arch::asm!(
            "r3 = *(u64 *)(r1 + 0);",
            "if r3 <= 63 goto +2;",
            "r3 = 0;",
            "*(u64 *)(r1 + 0) = r3;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_tests_memory_of_caller
extern "C" fn callee_tests_memory_of_caller() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_43;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r8;",
            "r1 = r10;",
            "r1 += -16;",
            "r4 = r1;",
            "r2 = r8;",
            "r2 >>= 1;",
            "call {clamp};",
            "r2 = *(u64 *)(r10 - 16);",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_43:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            clamp = sym clamp,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_and_clamp
extern "C" fn store_and_clamp() {
    unsafe {
        core::arch::asm!(
            "r3 = *(u64 *)(r1 + 0);",
            "*(u64 *)(r1 + 0) = r2;",
            "if r3 <= 63 goto +2;",
            "r3 = 0;",
            "*(u64 *)(r1 + 0) = r3;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_writes_memory_of_caller
extern "C" fn callee_writes_memory_of_caller() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_44;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r8;",
            "r1 = r10;",
            "r1 += -16;",
            "r4 = r1;",
            "r2 = r8;",
            "r2 >>= 1;",
            "call {store_and_clamp};",
            "r2 = *(u64 *)(r10 - 16);",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_44:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            store_and_clamp = sym store_and_clamp,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_writes_memory_of_caller_oob
extern "C" fn callee_writes_memory_of_caller_oob() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_45;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r8;",
            "r1 = r10;",
            "r1 += -16;",
            "r4 = r1;",
            "r2 = r7;",
            "call {store_and_clamp};",
            "r2 = *(u64 *)(r10 - 16);",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_45:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            store_and_clamp = sym store_and_clamp,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_and_test
extern "C" fn store_and_test() {
    unsafe {
        core::arch::asm!(
            "r3 = *(u64 *)(r1 + 0);",
            "r3 = r2;",
            "*(u64 *)(r1 + 0) = r3;",
            "if r3 <= 63 goto +2;",
            "r3 = 0;",
            "*(u64 *)(r1 + 0) = r3;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_tests_what_it_stored
extern "C" fn callee_tests_what_it_stored() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_46;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r8;",
            "r1 = r10;",
            "r1 += -16;",
            "r4 = r1;",
            "r2 = r8;",
            "r2 >>= 1;",
            "call {store_and_test};",
            "r2 = *(u64 *)(r10 - 16);",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_46:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            store_and_test = sym store_and_test,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_next_and_clamp
extern "C" fn store_next_and_clamp() {
    unsafe {
        core::arch::asm!(
            "r3 = *(u64 *)(r1 + 0);",
            "*(u64 *)(r1 + 8) = r2;",
            "if r3 <= 63 goto +2;",
            "r3 = 0;",
            "*(u64 *)(r1 + 0) = r3;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_writes_next_field
extern "C" fn callee_writes_next_field() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_47;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r8;",
            "r1 = r10;",
            "r1 += -16;",
            "r4 = r1;",
            "r2 = r8;",
            "r2 >>= 1;",
            "call {store_next_and_clamp};",
            "r2 = *(u64 *)(r10 - 16);",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_47:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            store_next_and_clamp = sym store_next_and_clamp,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_alias_and_clamp
extern "C" fn store_alias_and_clamp() {
    unsafe {
        core::arch::asm!(
            "r3 = *(u64 *)(r1 + 0);",
            "*(u64 *)(r4 + 0) = r2;",
            "if r3 <= 63 goto +2;",
            "r3 = 0;",
            "*(u64 *)(r1 + 0) = r3;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_writes_through_alias
extern "C" fn callee_writes_through_alias() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_48;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r8;",
            "r1 = r10;",
            "r1 += -16;",
            "r4 = r1;",
            "r2 = r8;",
            "r2 >>= 1;",
            "call {store_alias_and_clamp};",
            "r2 = *(u64 *)(r10 - 16);",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_48:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            store_alias_and_clamp = sym store_alias_and_clamp,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_writes_through_alias_oob
extern "C" fn callee_writes_through_alias_oob() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_49;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r8;",
            "r1 = r10;",
            "r1 += -16;",
            "r4 = r1;",
            "r2 = r7;",
            "call {store_alias_and_clamp};",
            "r2 = *(u64 *)(r10 - 16);",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_49:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            store_alias_and_clamp = sym store_alias_and_clamp,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: clamp_through_r0
extern "C" fn clamp_through_r0() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r1 = 0;",
            "r3 = *(u64 *)(r0 + 0);",
            "if r3 <= 63 goto +2;",
            "r3 = 0;",
            "*(u64 *)(r0 + 0) = r3;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_has_the_address_in_r0
extern "C" fn callee_has_the_address_in_r0() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_50;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r8;",
            "r1 = r10;",
            "r1 += -16;",
            "r4 = r1;",
            "r2 = r8;",
            "r2 >>= 1;",
            "call {clamp_through_r0};",
            "r2 = *(u64 *)(r10 - 16);",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_50:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            clamp_through_r0 = sym clamp_through_r0,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: append
extern "C" fn append() {
    unsafe {
        core::arch::asm!(
            "r6 = r2;",
            "r1 = *(u64 *)(r6 + 8);",
            "if r1 > 63 goto l_51;",
            "call 7;",
            "r2 = *(u64 *)(r6 + 8);",
            "r1 = *(u64 *)(r6 + 0);",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "r2 += 1;",
            "*(u64 *)(r6 + 8) = r2;",
            "r0 = 0;",
            "exit;",
            "l_51:",
            "r0 = 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback_tests_slot_of_caller
extern "C" fn callback_tests_slot_of_caller() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_52;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r6;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 100;",
            "r2 = {append} ll;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 181;",
            "r1 = r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_52:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            append = sym append,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: append_stale
extern "C" fn append_stale() {
    unsafe {
        core::arch::asm!(
            "r6 = r2;",
            "r1 = *(u64 *)(r6 + 8);",
            "r2 = r1;",
            "r2 <<= 1;",
            "*(u64 *)(r6 + 8) = r2;",
            "if r1 > 63 goto l_53;",
            "call 7;",
            "r2 = *(u64 *)(r6 + 8);",
            "r1 = *(u64 *)(r6 + 0);",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "r2 += 1;",
            "*(u64 *)(r6 + 8) = r2;",
            "r0 = 0;",
            "exit;",
            "l_53:",
            "r0 = 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback_tests_stale_copy_of_slot
extern "C" fn callback_tests_stale_copy_of_slot() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_54;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r6;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 100;",
            "r2 = {append_stale} ll;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 181;",
            "r1 = r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_54:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            append_stale = sym append_stale,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: base_plus_index_at_loop_header
extern "C" fn base_plus_index_at_loop_header() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_55;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r6;",
            "r2 = 0;",
            "l_55:",
            "if r2 > 62 goto out_55;",
            "r2 = *(u16 *)(r1 + 0);",
            "r1 = r6;",
            "r1 += r2;",
            "if r2 != 0 goto l_55;",
            "r1 = r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_55:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: base_plus_index_at_loop_entry_only
extern "C" fn base_plus_index_at_loop_entry_only() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_56;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r6;",
            "r2 = 0;",
            "l_56:",
            "if r2 > 62 goto out_56;",
            "r2 = *(u16 *)(r1 + 0);",
            "r1 = r6;",
            "r1 += r2;",
            "r2 >>= 1;",
            "if r2 != 0 goto l_56;",
            "r1 = r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_56:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: base_plus_index_on_backedge_only
extern "C" fn base_plus_index_on_backedge_only() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_57;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r6;",
            "r1 += r7;",
            "r2 = r8;",
            "r2 &= 255;",
            "l_57:",
            "if r2 > 62 goto out_57;",
            "r2 = *(u16 *)(r1 + 0);",
            "r1 = r6;",
            "r1 += r2;",
            "if r2 != 0 goto l_57;",
            "r1 = r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_57:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sign_extension_that_fits
extern "C" fn sign_extension_that_fits() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_58;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r2 = (s8)r8;",
            "if r8 > 63 goto out_58;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_58:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copies_get_the_32_bit_range
extern "C" fn copies_get_the_32_bit_range() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_59;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "w2 = w8;",
            "r3 = r2;",
            "r4 = r2;",
            "if w3 s> 63 goto out_59;",
            "if w4 s< 0 goto out_59;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_59:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_refined_by_jump_with_dead_branch
extern "C" fn copy_refined_by_jump_with_dead_branch() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_60;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r8 <<= 3;",
            "r8 += 5;",
            "r2 = r8;",
            "if r8 s> 63 goto out_60;",
            "if r8 s< -2 goto out_60;",
            "if r8 s<= 1 goto out_60;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_60:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: congruent_phis
extern "C" fn congruent_phis() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_61;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "if r7 > 9 goto l_61;",
            "r2 = r8;",
            "r3 = r2;",
            "r3 += 1;",
            "goto m_61;",
            "l_61:",
            "r2 = r8;",
            "r2 >>= 1;",
            "r3 = r2;",
            "r3 += 1;",
            "m_61:",
            "if r2 > 62 goto out_61;",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_61:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: phis_with_other_delta_on_one_path
extern "C" fn phis_with_other_delta_on_one_path() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_62;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "if r7 > 9 goto l_62;",
            "r2 = r8;",
            "r3 = r2;",
            "r3 += 1;",
            "goto m_62;",
            "l_62:",
            "r2 = r8;",
            "r2 >>= 1;",
            "r3 = r2;",
            "r3 += 2;",
            "m_62:",
            "if r2 > 62 goto out_62;",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_62:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: phis_not_linked_on_one_of_three_edges
extern "C" fn phis_not_linked_on_one_of_three_edges() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_63;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r3 = r8;",
            "r3 >>= 2;",
            "r2 = 0;",
            "if r7 == 20 goto m_63;",
            "if r7 > 9 goto l_63;",
            "r2 = r8;",
            "r3 = r2;",
            "r3 += 1;",
            "goto m_63;",
            "l_63:",
            "r2 = r8;",
            "r2 >>= 1;",
            "r3 = r2;",
            "r3 += 1;",
            "m_63:",
            "if r2 > 62 goto out_63;",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_63:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: congruent_phis_of_zext32
extern "C" fn congruent_phis_of_zext32() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_64;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "if r7 > 9 goto l_64;",
            "w2 = w8;",
            "r3 = r2;",
            "goto m_64;",
            "l_64:",
            "r2 = r8;",
            "r2 >>= 1;",
            "w2 = w2;",
            "r3 = r2;",
            "m_64:",
            "r3 += 1;",
            "if r2 > 62 goto out_64;",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_64:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: empty_intersection
extern "C" fn empty_intersection() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_65;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r3 = (s8)r8;",
            "if r3 & 7 goto out_65;",
            "r3 += 5;",
            "if r3 s> 100 goto out_65;",
            "if r3 s< -100 goto out_65;",
            "if r8 s< -7 goto out_65;",
            "if r8 s> -4 goto out_65;",
            "r3 += 3;",
            "r1 = r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_65:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: var_off_dont_overlap
extern "C" fn var_off_dont_overlap() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_66;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r2 = (s8)r8;",
            "if r2 & 1 goto out_66;",
            "if r2 s> 100 goto out_66;",
            "if r2 s< -100 goto out_66;",
            "if r8 > 5 goto out_66;",
            "if r8 & 1 goto l_66;",
            "goto out_66;",
            "l_66:",
            "r2 &= 1;",
            "r2 <<= 6;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_66:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill_32_bits_fill_64_take_low_half
extern "C" fn spill_32_bits_fill_64_take_low_half() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_67;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r7;",
            "*(u32 *)(r10 - 16) = r8;",
            "r2 = *(u64 *)(r10 - 16);",
            "w2 = w2;",
            "w3 = w8;",
            "if r2 > 63 goto out_67;",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_67:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill_32_bits_on_two_paths_fill_64_take_low_half
extern "C" fn spill_32_bits_on_two_paths_fill_64_take_low_half() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_68;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r7;",
            "*(u32 *)(r10 - 16) = r8;",
            "if r7 > 9 goto l_68;",
            "r3 = r8;",
            "r3 >>= 1;",
            "*(u32 *)(r10 - 16) = r3;",
            "l_68:",
            "r2 = *(u64 *)(r10 - 16);",
            "w2 = w2;",
            "if r2 > 63 goto out_68;",
            "r3 = *(u32 *)(r10 - 16);",
            "r1 = r6;",
            "r1 += r3;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_68:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: spill_64_bits_fill_32
extern "C" fn spill_64_bits_fill_32() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_69;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "*(u64 *)(r10 - 16) = r8;",
            "if r8 s> 63 goto out_69;",
            "if r8 s< 0 goto out_69;",
            "r2 = *(u32 *)(r10 - 16);",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_69:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: slot_written_through_a_slice
extern "C" fn slot_written_through_a_slice() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_70;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r9;",
            "r2 = 0;",
            "r3 = r10;",
            "r3 += -16;",
            "call {bpf_dynptr_from_skb};",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = 0;",
            "r3 = r10;",
            "r3 += -24;",
            "r4 = 8;",
            "call {bpf_dynptr_slice_rdwr};",
            "if r0 == 0 goto out_70;",
            "r3 = *(u64 *)(r10 - 24);",
            "*(u64 *)(r0 + 0) = r8;",
            "r2 = *(u64 *)(r10 - 24);",
            "if r3 > 63 goto out_70;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_70:",
            "r0 = 0;",
            "exit;",
            bpf_dynptr_from_skb = sym bpf_dynptr_from_skb,
            bpf_dynptr_slice_rdwr = sym bpf_dynptr_slice_rdwr,
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_of_a_fill_from_a_slice_buffer
extern "C" fn copy_of_a_fill_from_a_slice_buffer() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_71;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r9;",
            "r2 = 0;",
            "r3 = r10;",
            "r3 += -16;",
            "call {bpf_dynptr_from_skb};",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = 0;",
            "r3 = r10;",
            "r3 += -24;",
            "r4 = 8;",
            "call {bpf_dynptr_slice_rdwr};",
            "if r0 == 0 goto out_71;",
            "r3 = *(u64 *)(r10 - 24);",
            "r2 = r3;",
            "*(u64 *)(r0 + 0) = r8;",
            "if r3 > 63 goto out_71;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_71:",
            "r0 = 0;",
            "exit;",
            bpf_dynptr_from_skb = sym bpf_dynptr_from_skb,
            bpf_dynptr_slice_rdwr = sym bpf_dynptr_slice_rdwr,
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: slice_buffer_at_two_offsets
extern "C" fn slice_buffer_at_two_offsets() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_72;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r9;",
            "r2 = 0;",
            "r3 = r10;",
            "r3 += -16;",
            "call {bpf_dynptr_from_skb};",
            "*(u64 *)(r10 - 32) = r7;",
            "*(u64 *)(r10 - 40) = r7;",
            "*(u64 *)(r10 - 48) = r7;",
            "r8 = r10;",
            "r8 += -48;",
            "r9 = r10;",
            "r9 += -32;",
            "r7 = 0;",
            "l_72:",
            "call 7;",
            "if r0 == 0 goto s_72;",
            "r9 = r8;",
            "s_72:",
            "r7 += 1;",
            "if r7 < 64 goto l_72;",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = 0;",
            "r3 = r9;",
            "r4 = 8;",
            "call {bpf_dynptr_slice_rdwr};",
            "r1 = *(u64 *)(r10 - 40);",
            "r1 = r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_72:",
            "r0 = 0;",
            "exit;",
            bpf_dynptr_from_skb = sym bpf_dynptr_from_skb,
            bpf_dynptr_slice_rdwr = sym bpf_dynptr_slice_rdwr,
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: slice_of_0_bytes_at_variable_offset
extern "C" fn slice_of_0_bytes_at_variable_offset() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_73;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = r9;",
            "r2 = 0;",
            "r3 = r10;",
            "r3 += -16;",
            "call {bpf_dynptr_from_skb};",
            "*(u64 *)(r10 - 24) = r7;",
            "*(u64 *)(r10 - 32) = r7;",
            "r7 &= 8;",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = 0;",
            "r3 = r10;",
            "r3 += -32;",
            "r3 += r7;",
            "r4 = 0;",
            "call {bpf_dynptr_slice_rdwr};",
            "r1 = r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_73:",
            "r0 = 0;",
            "exit;",
            bpf_dynptr_from_skb = sym bpf_dynptr_from_skb,
            bpf_dynptr_slice_rdwr = sym bpf_dynptr_slice_rdwr,
            map64 = sym map64,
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
        bpf_dynptr_from_skb(core::ptr::null_mut(), 0, core::ptr::null_mut());
        bpf_dynptr_slice_rdwr(core::ptr::null_mut(), 0, core::ptr::null_mut(), 0);
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: linked_at_loop_header
extern "C" fn linked_at_loop_header() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_74;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r3 = r8;",
            "r2 = r8;",
            "r2 += 1;",
            "r2 += 1;",
            "l_74:",
            "if r3 > 61 goto out_74;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "r2 += 1;",
            "r3 += 1;",
            "if r0 != 0 goto l_74;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_74:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: linked_at_loop_entry_only
extern "C" fn linked_at_loop_entry_only() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_75;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r3 = r8;",
            "r2 = r8;",
            "r2 += 1;",
            "r2 += 1;",
            "l_75:",
            "if r3 > 61 goto out_75;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "r2 += 2;",
            "r3 += 1;",
            "if r0 != 0 goto l_75;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_75:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: irreducible_loop
extern "C" fn irreducible_loop() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_76;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "if r7 > 5 goto m_76;",
            "l_76:",
            "r7 += 1;",
            "m_76:",
            "r2 = r8;",
            "r2 += 1;",
            "r2 += 1;",
            "if r8 > 61 goto out_76;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "if r7 < 10 goto l_76;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_76:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: irreducible_loop_fallthrough_pred
extern "C" fn irreducible_loop_fallthrough_pred() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_77;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r2 = r7;",
            "if r7 > 5 goto m_77;",
            "l_77:",
            "r7 += 1;",
            "r2 = r8;",
            "m_77:",
            "if r8 > 63 goto out_77;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "if r7 < 10 goto l_77;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_77:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: irreducible_loop_next_bb
extern "C" fn irreducible_loop_next_bb() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_78;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "if r7 > 5 goto m_78;",
            "l_78:",
            "r7 += 1;",
            "m_78:",
            "r2 = r8;",
            "r2 += 1;",
            "r2 += 1;",
            "if r7 == 3 goto n_78;",
            "r3 = 0;",
            "n_78:",
            "if r8 > 61 goto out_78;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "if r7 < 10 goto l_78;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_78:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: irreducible_loop_secondary_entry
extern "C" fn irreducible_loop_secondary_entry() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_79;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r9 = 0;",
            "o_79:",
            "r9 += 1;",
            "call 5;",
            "r8 = r0;",
            "r2 = r7;",
            "if r7 > 5 goto m_79;",
            "l_79:",
            "r7 += 1;",
            "r2 = r8;",
            "r2 += 1;",
            "r2 += 1;",
            "if r7 == 3 goto m_79;",
            "r3 = 0;",
            "m_79:",
            "if r8 > 61 goto out_79;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "if r7 < 10 goto l_79;",
            "if r9 < 3 goto o_79;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_79:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: natural_loop_in_irreducible_loop
extern "C" fn natural_loop_in_irreducible_loop() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_80;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "if r7 > 5 goto m_80;",
            "o_80:",
            "r7 += 1;",
            "m_80:",
            "r3 = r8;",
            "r2 = r8;",
            "r2 += 1;",
            "r2 += 1;",
            "l_80:",
            "if r3 > 61 goto out_80;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "r2 += 1;",
            "r3 += 1;",
            "if r0 != 0 goto l_80;",
            "if r7 < 10 goto o_80;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_80:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: natural_loop_is_secondary_entry
extern "C" fn natural_loop_is_secondary_entry() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_81;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r3 = r8;",
            "r2 = r7;",
            "if r7 > 5 goto l_81;",
            "o_81:",
            "r7 += 1;",
            "r3 = r8;",
            "r2 = r8;",
            "r2 += 1;",
            "r2 += 1;",
            "l_81:",
            "if r3 > 61 goto out_81;",
            "r1 = r6;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "r2 += 1;",
            "r3 += 1;",
            "if r0 != 0 goto l_81;",
            "if r7 < 10 goto o_81;",
            "r0 = *(u8 *)(r1 + 0);",
            "out_81:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: added_edge
extern "C" fn added_edge() {
    unsafe {
        core::arch::asm!(
            "r9 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map64} ll;",
            "call 1;",
            "if r0 == 0 goto out_82;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 255;",
            "call 5;",
            "r8 = r0;",
            "r1 = {ringbuf} ll;",
            "r2 = 8;",
            "r3 = 0;",
            "call 131;",
            "if r0 == 0 goto out_82;",
            "*(u64 *)(r10 - 16) = r0;",
            "r3 = r8;",
            "o_82:",
            "r2 = r3;",
            "r3 = r7;",
            "i_82:",
            "r1 = *(u8 *)(r6 + 0);",
            "if r1 == 1 goto a_82;",
            "if r1 == 2 goto b_82;",
            "goto i_82;",
            "a_82:",
            "goto i_82;",
            "b_82:",
            "r3 = r2;",
            "r1 = *(u8 *)(r6 + 1);",
            "if r1 == 3 goto o_82;",
            "r4 = r6;",
            "if r8 > 63 goto r_82;",
            "r4 += r3;",
            "r_82:",
            "*(u64 *)(r10 - 24) = r4;",
            "r1 = *(u64 *)(r10 - 16);",
            "r2 = 0;",
            "call 133;",
            "r1 = *(u64 *)(r10 - 24);",
            "r0 = *(u8 *)(r1 + 0);",
            "out_82:",
            "r0 = 0;",
            "exit;",
            map64 = sym map64,
            ringbuf = sym ringbuf,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: break_pkt_pointers_id
extern "C" fn break_pkt_pointers_id() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32*)(r1 + 76);",
            "r8 = r7;",
            "r9 = *(u32*)(r1 + 80);",
            "r6 = 0;",
            "1:",
            "call 7;",
            "if r0 == 42 goto 3f;",
            "r6 += 1;",
            "r7 += 1;",
            "if r6 < 10 goto 1b;",
            "3:",
            "if r7 >= r9 goto 2f;",
            "r0 = *(u8*)(r8 + 4);",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_stack_spill
extern "C" fn widen_stack_spill() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "r2 = 0;",
            "1:",
            "r3 = r10;",
            "r3 += -64;",
            "r3 += r2;",
            "*(u64 *)(r3 + 0) = r0;",
            "r0 += 1;",
            "r2 += 8;",
            "if r0 < 4 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_stack_spill_nested
extern "C" fn widen_stack_spill_nested() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "r2 = 0;",
            "1:",
            "r1 = 0;",
            "2:",
            "r3 = r10;",
            "r3 += -64;",
            "r3 += r2;",
            "*(u64 *)(r3 + 0) = r1;",
            "r1 += 1;",
            "if r1 < 2 goto 2b;",
            "r0 += 1;",
            "r2 += 8;",
            "if r0 < 4 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_loop_exit_clobbers_reg
extern "C" fn nested_loop_exit_clobbers_reg() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 4f;",
            "r7 = r0;",
            "r6 = 0;",
            "1:",
            "r9 = 0;",
            "r1 = r7;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "2:",
            "r8 = r6;",
            "r6 = -1000;",
            "r9 += 1;",
            "if r9 > 5 goto 3f;",
            "r6 = r8;",
            "goto 2b;",
            "3:",
            "r6 += 1;",
            "if r6 s< 3 goto 1b;",
            "4:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_loop_exit_preserves_reg
extern "C" fn nested_loop_exit_preserves_reg() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "r7 = 0;",
            "2:",
            "*(u64 *)(r10 - 8) = r6;",
            "r9 = 0;",
            "3:",
            "r8 = r6;",
            "call 7;",
            "if r0 & 1 goto 5f;",
            "r6 = -1000;",
            "r9 += 1;",
            "if r9 >= 2 goto 4f;",
            "r6 = r8;",
            "goto 3b;",
            "4:",
            "r6 = *(u64 *)(r10 - 8);",
            "r7 += 1;",
            "if r7 < 2 goto 2b;",
            "5:",
            "r6 += 1;",
            "if r6 < 3 goto 1b;",
            "r0 = r6;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_byte_stack_store
extern "C" fn widen_byte_stack_store() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "r2 = 0;",
            "1:",
            "r3 = r10;",
            "r3 += -64;",
            "r3 += r2;",
            "*(u8 *)(r3 + 0) = r0;",
            "r0 += 1;",
            "r2 += 8;",
            "if r0 < 4 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: widen_stack_fill
extern "C" fn widen_stack_fill() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "*(u64 *)(r10 - 64) = r0;",
            "*(u64 *)(r10 - 56) = r0;",
            "*(u64 *)(r10 - 48) = r0;",
            "*(u64 *)(r10 - 40) = r0;",
            "r2 = 0;",
            "1:",
            "r3 = r10;",
            "r3 += -64;",
            "r3 += r2;",
            "r4 = *(u64 *)(r3 + 0);",
            "r0 += 1;",
            "r2 += 8;",
            "if r0 < 4 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: no_widen_stack_fill_any
extern "C" fn no_widen_stack_fill_any() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 16) = r1;",
            "*(u64 *)(r10 - 8) = r1;",
            "r7 = 0;",
            "r8 = 0;",
            "1:",
            "r2 = r10;",
            "r2 += -16;",
            "r2 += r7;",
            "r3 = *(u64 *)(r2 + 0);",
            "r0 = *(u32 *)(r3 + 0);",
            "if r8 != 0 goto 2f;",
            "r7 = 8;",
            "2:",
            "r8 += 1;",
            "if r8 < 2 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_stack
extern "C" fn ptr_stack() {
    unsafe {
        core::arch::asm!(
            "r6 = r10;",
            "r6 += -16;",
            "r7 = r6;",
            "r7 += 4;",
            "1:",
            "r6 += 1;",
            "if r6 < r7 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_stack_callee
extern "C" fn ptr_stack_callee() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r6 = r10;",
            "r6 += -16;",
            "r7 = r1;",
            "r0 = 0;",
            "1:",
            "r6 += 1;",
            "r0 += 1;",
            "if r0 & 8 goto 4f;",
            "if r6 < r7 goto 1b;",
            "4:",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_stack_other_frame
extern "C" fn ptr_stack_other_frame() {
    unsafe {
        core::arch::asm!(
            "r1 = r10;",
            "r1 += -12;",
            "call {ptr_stack_callee};",
            "exit;",
            ptr_stack_callee = sym ptr_stack_callee,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_first_is_below_or_at_fp
extern "C" fn ptr_first_is_below_or_at_fp() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 63;",
            "r6 = r10;",
            "r6 += -63;",
            "r6 += r0;",
            "r7 = r10;",
            "r9 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "if r6 <= r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_first_offset_is_wide
extern "C" fn ptr_first_offset_is_wide() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 >>= 2;",
            "r6 = r10;",
            "r6 += -63;",
            "r6 += r0;",
            "r7 = r10;",
            "r9 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "if r6 < r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_bound_offset_is_wide
extern "C" fn ptr_bound_offset_is_wide() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 >>= 2;",
            "r6 = r10;",
            "r6 += -63;",
            "r6 += r0;",
            "r7 = r10;",
            "r9 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r7 += -1;",
            "if r7 > r6 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_const_crosses_fp
extern "C" fn ptr_const_crosses_fp() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 = 0;",
            "r6 = r10;",
            "r6 += -63;",
            "r6 += r0;",
            "r7 = r10;",
            "r9 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 8;",
            "if r6 < r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_ne_mul21
extern "C" fn ptr_ne_mul21() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 1;",
            "r0 *= 21;",
            "r6 = r10;",
            "r6 += -63;",
            "r6 += r0;",
            "r7 = r10;",
            "r9 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 21;",
            "if r6 != r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_map_value_jmp32
extern "C" fn ptr_map_value_jmp32() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 += 4;",
            "r9 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "if w6 < w7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_map_value_alu32_latch
extern "C" fn ptr_map_value_alu32_latch() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 += 4;",
            "r9 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "w6 += 1;",
            "if r6 < r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_map_value_alu32_latch2
extern "C" fn ptr_map_value_alu32_latch2() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 += 4;",
            "r9 = 0;",
            "1:",
            "r9 += 1;",
            "*(u64 *)(r10 - 24) = 0;",
            "lock *(u64 *)(r10 - 24) += r9;",
            "r3 = *(u64 *)(r10 - 24);",
            "if r3 & 8 goto 2f;",
            "r6 += 1;",
            "w8 = w6;",
            "if r8 < r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_map_value_alu32_non_latch
extern "C" fn ptr_map_value_alu32_non_latch() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r1 = 0;",
            "1:",
            "r1 += 1;",
            "w0 = w0;",
            "w0 += 1;",
            "if r1 < 4 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_packet_meta_other_origin
extern "C" fn ptr_packet_meta_other_origin() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 8);",
            "r7 = *(u32 *)(r1 + 0);",
            "r7 += 4;",
            "r0 = 0;",
            "1:",
            "r6 += 1;",
            "r0 += 1;",
            "if r0 & 8 goto 4f;",
            "if r6 < r7 goto 1b;",
            "4:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_map_value_two_lookups
extern "C" fn ptr_map_value_two_lookups() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {small_map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r6 = r0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {small_map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r7 = r0;",
            "r7 += 4;",
            "1:",
            "r6 += 1;",
            "if r6 < r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            small_map = sym small_map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_map_value_two_lookups_inner_map
extern "C" fn ptr_map_value_two_lookups_inner_map() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {outer_map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r8 = r0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = r8;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r6 = r0;",
            "r1 = r8;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r7 = r0;",
            "r7 += 4;",
            "r0 = 0;",
            "1:",
            "r6 += 1;",
            "r0 += 1;",
            "if r0 & 8 goto 2f;",
            "if r6 < r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            outer_map = sym outer_map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_map_value
extern "C" fn ptr_map_value() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 += 4;",
            "1:",
            "r6 += 1;",
            "if r6 < r7 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_map_value_other_map
extern "C" fn ptr_map_value_other_map() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r6 = r0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {other_map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r7 = r0;",
            "r7 += 4;",
            "r0 = 0;",
            "1:",
            "r6 += 1;",
            "r0 += 1;",
            "if r0 & 8 goto 4f;",
            "if r6 < r7 goto 1b;",
            "4:",
            "2:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            other_map = sym other_map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_mem
extern "C" fn ptr_mem() {
    unsafe {
        core::arch::asm!(
            "r1 = {ringbuf} ll;",
            "r2 = 8;",
            "r3 = 0;",
            "call 131;",
            "if r0 == 0 goto 2f;",
            "r8 = r0;",
            "r6 = r0;",
            "r7 = r6;",
            "r7 += 4;",
            "1:",
            "r6 += 1;",
            "if r6 < r7 goto 1b;",
            "r1 = r8;",
            "r2 = 0;",
            "call 133;",
            "2:",
            "r0 = 0;",
            "exit;",
            ringbuf = sym ringbuf,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_mem_other_reservation
extern "C" fn ptr_mem_other_reservation() {
    unsafe {
        core::arch::asm!(
            "r1 = {ringbuf} ll;",
            "r2 = 8;",
            "r3 = 0;",
            "call 131;",
            "if r0 == 0 goto 3f;",
            "r8 = r0;",
            "r6 = r0;",
            "r1 = {ringbuf} ll;",
            "r2 = 8;",
            "r3 = 0;",
            "call 131;",
            "if r0 == 0 goto 2f;",
            "r9 = r0;",
            "r7 = r0;",
            "r7 += 4;",
            "r0 = 0;",
            "1:",
            "r6 += 1;",
            "r0 += 1;",
            "if r0 & 8 goto 4f;",
            "if r6 < r7 goto 1b;",
            "4:",
            "r1 = r9;",
            "r2 = 0;",
            "call 133;",
            "2:",
            "r1 = r8;",
            "r2 = 0;",
            "call 133;",
            "3:",
            "r0 = 0;",
            "exit;",
            ringbuf = sym ringbuf,
            options(nostack)
        );
    }
}

#[link_section = "iter/bpf_map_elem"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_buf
extern "C" fn ptr_buf() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u64 *)(r1 + 24);",
            "if r6 == 0 goto 2f;",
            "r7 = 0;",
            "1:",
            "r0 = *(u32 *)(r6 + 0);",
            "r6 += 8;",
            "r7 += 1;",
            "if r7 < 4 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "iter/bpf_map_elem"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_buf_other_load
extern "C" fn ptr_buf_other_load() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u64 *)(r1 + 24);",
            "if r6 == 0 goto 2f;",
            "r7 = *(u64 *)(r1 + 24);",
            "if r7 == 0 goto 2f;",
            "r7 += 4;",
            "r0 = 0;",
            "1:",
            "r6 += 1;",
            "r0 += 1;",
            "if r0 & 8 goto 4f;",
            "if r6 < r7 goto 1b;",
            "4:",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_vs_scalar_no_widen
extern "C" fn ptr_vs_scalar_no_widen() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto out_83;",
            "r1 = r0;",
            "r0 = 0;",
            "loop_83:",
            "r1 += 1;",
            "r0 += 1;",
            "if r0 & 8 goto out_83;",
            "if r1 < 4 goto loop_83;",
            "out_83:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: no_widen_maybe_null
extern "C" fn no_widen_maybe_null() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "r1 = r0;",
            "r6 = 0;",
            "loop_84:",
            "if r1 == 0 goto exit_84;",
            "r1 += 8;",
            "r6 += 1;",
            "if r6 < 3 goto loop_84;",
            "exit_84:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_terminating_prune
extern "C" fn nested_terminating_prune() {
    unsafe {
        core::arch::asm!(
            "r7 = 0;",
            "outer_85:",
            "r7 += 1;",
            "r7 &= 0xf;",
            "call 7;",
            "if r0 == 42 goto out_85;",
            "r8 = 0;",
            "inner_85:",
            "r8 += 1;",
            "if r8 < 3 goto inner_85;",
            "goto outer_85;",
            "out_85:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nested_loop_backedge_to_outer_header
extern "C" fn nested_loop_backedge_to_outer_header() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "outer_86:",
            "if r6 == 3 goto exit_86;",
            "r6 += 1;",
            "r7 = 0;",
            "inner_86:",
            "if r7 == 2 goto outer_86;",
            "r7 += 1;",
            "goto inner_86;",
            "exit_86:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_ivar_src
extern "C" fn post_cond_ivar_src() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "r2 = 10;",
            "1:",
            "r1 += 1;",
            "if r2 != r1 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: dominating_exit_bounds_count
extern "C" fn dominating_exit_bounds_count() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "r2 = 14;",
            "1:",
            "if r2 == r1 goto 2f;",
            "r1 += 1;",
            "if r1 != 63 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: post_cond_jlt32_copy
extern "C" fn post_cond_jlt32_copy() {
    unsafe {
        core::arch::asm!(
            "w1 = 0;",
            "1:",
            "w7 = w1;",
            "call 7;",
            "w1 = w7;",
            "w1 += 2;",
            "if w7 < 198 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_loaded_in_previous_iteration
extern "C" fn index_loaded_in_previous_iteration() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r7 = r0;",
            "r6 = 0;",
            "r8 = 0;",
            "1:",
            "r1 = r7;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r6 = *(u8 *)(r7 + 0);",
            "r8 += 1;",
            "if r8 < 100000 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: first_iteration_loads_less
extern "C" fn first_iteration_loads_less() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = 0;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 4f;",
            "r7 = r0;",
            "r6 = 0;",
            "r8 = 0;",
            "1:",
            "r1 = r7;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "if r8 != 0 goto 2f;",
            "r6 = *(u8 *)(r7 + 0);",
            "goto 3f;",
            "2:",
            "r6 = *(u16 *)(r7 + 0);",
            "3:",
            "r8 += 1;",
            "if r8 < 100000 goto 1b;",
            "4:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_takes_reference_every_time
extern "C" fn loop_takes_reference_every_time() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "r1 = {ringbuf} ll;",
            "r2 = 8;",
            "r3 = 0;",
            "call 131;",
            "if r0 == 0 goto 2f;",
            "r8 = r0;",
            "r6 += 1;",
            "if r6 < 10 goto 1b;",
            "r1 = r8;",
            "r2 = 0;",
            "call 133;",
            "2:",
            "r0 = 0;",
            "exit;",
            ringbuf = sym ringbuf,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: clamp_released_pointer
extern "C" fn clamp_released_pointer() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 12) = r1;",
            "r2 = r10;",
            "r2 += -12;",
            "r1 = {small_map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r8 = r0;",
            "r1 = {ringbuf} ll;",
            "r2 = 16;",
            "r3 = 0;",
            "call 131;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "r7 = r0;",
            "r9 = 0;",
            "w1 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "1:",
            "w4 = *(u32 *)(r10 - 8);",
            "if w4 == 0 goto 2f;",
            "r1 = r8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "goto 3f;",
            "2:",
            "r1 = r7;",
            "r2 = 0;",
            "call 133;",
            "3:",
            "w4 = 1;",
            "*(u32 *)(r10 - 8) = r4;",
            "r6 += 1;",
            "r9 += 1;",
            "if r9 < 2 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            small_map = sym small_map,
            ringbuf = sym ringbuf,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: clamp_invalidated_pkt_pointer
extern "C" fn clamp_invalidated_pkt_pointer() {
    unsafe {
        core::arch::asm!(
            "r7 = r1;",
            "r1 = 0;",
            "*(u32 *)(r10 - 12) = r1;",
            "r2 = r10;",
            "r2 += -12;",
            "r1 = {small_map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r8 = r0;",
            "r6 = *(u32 *)(r7 + 76);",
            "r9 = 0;",
            "w1 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "1:",
            "w4 = *(u32 *)(r10 - 8);",
            "if w4 == 0 goto 2f;",
            "r1 = r8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "goto 3f;",
            "2:",
            "r1 = r7;",
            "r2 = 0;",
            "call 39;",
            "3:",
            "w4 = 1;",
            "*(u32 *)(r10 - 8) = r4;",
            "r6 += 1;",
            "r9 += 1;",
            "if r9 < 2 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            small_map = sym small_map,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: clamp_pkt_pointer_keeps_no_range
extern "C" fn clamp_pkt_pointer_keeps_no_range() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32 *)(r1 + 80);",
            "r6 = *(u32 *)(r1 + 76);",
            "r9 = 0;",
            "w1 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "1:",
            "w4 = *(u32 *)(r10 - 8);",
            "if w4 == 0 goto 2f;",
            "r0 = *(u64 *)(r6 + 56);",
            "2:",
            "r5 = r6;",
            "r5 += 100;",
            "if r5 > r7 goto 9f;",
            "w4 = 1;",
            "*(u32 *)(r10 - 8) = r4;",
            "r6 += 100;",
            "r9 += 1;",
            "if r9 < 2 goto 1b;",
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
// BPF_NAKED: clamp_pkt_pointer_keeps_range_of_entry
extern "C" fn clamp_pkt_pointer_keeps_range_of_entry() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32 *)(r1 + 80);",
            "r6 = *(u32 *)(r1 + 76);",
            "r5 = r6;",
            "r5 += 40;",
            "if r5 > r7 goto 9f;",
            "r9 = 0;",
            "1:",
            "r0 = *(u64 *)(r6 + 0);",
            "r6 += 8;",
            "r9 += 1;",
            "if r9 < 4 goto 1b;",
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
// BPF_NAKED: widen_pkt_pointer_step_lowers_umax
extern "C" fn widen_pkt_pointer_step_lowers_umax() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32 *)(r1 + 80);",
            "r6 = *(u32 *)(r1 + 76);",
            "r4 = *(u32 *)(r1 + 8);",
            "r4 &= 0x38;",
            "if r4 > 50 goto 9f;",
            "r6 += 0;",
            "r6 += r4;",
            "r5 = r6;",
            "r5 += 8;",
            "if r5 > r7 goto 9f;",
            "r9 = 0;",
            "1:",
            "r0 = *(u16 *)(r6 + 0);",
            "r6 += 8;",
            "r9 += 1;",
            "if r9 < 2 goto 1b;",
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
// BPF_NAKED: widen_pkt_pointer_step_lowers_umax_down
extern "C" fn widen_pkt_pointer_step_lowers_umax_down() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32 *)(r1 + 80);",
            "r6 = *(u32 *)(r1 + 76);",
            "r4 = *(u32 *)(r1 + 8);",
            "r4 &= 0x38;",
            "if r4 > 50 goto 9f;",
            "r6 += 64;",
            "r6 += r4;",
            "r5 = r6;",
            "r5 += 8;",
            "if r5 > r7 goto 9f;",
            "r9 = 0;",
            "1:",
            "r0 = *(u16 *)(r6 + 8);",
            "r6 += -8;",
            "r9 += 1;",
            "if r9 < 2 goto 1b;",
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
// BPF_NAKED: widen_pkt_pointer_negative_offset
extern "C" fn widen_pkt_pointer_negative_offset() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32 *)(r1 + 80);",
            "r6 = *(u32 *)(r1 + 76);",
            "r4 = *(u32 *)(r1 + 8);",
            "r4 &= 0x38;",
            "if r4 > 50 goto 9f;",
            "r6 += 0;",
            "r6 += r4;",
            "r5 = r6;",
            "r5 += 8;",
            "if r5 > r7 goto 9f;",
            "r9 = 0;",
            "1:",
            "r5 = r6;",
            "r5 += 8;",
            "r0 = *(u16 *)(r5 + 0);",
            "r6 += -8;",
            "r9 += 1;",
            "if r9 < 2 goto 1b;",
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
// BPF_NAKED: clamp_pkt_pointer_step_lowers_umax
extern "C" fn clamp_pkt_pointer_step_lowers_umax() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32 *)(r1 + 80);",
            "r6 = *(u32 *)(r1 + 76);",
            "r4 = *(u32 *)(r1 + 8);",
            "r4 &= 0x38;",
            "if r4 > 50 goto 9f;",
            "r6 += 0;",
            "r6 += r4;",
            "r5 = r6;",
            "r5 += 8;",
            "if r5 > r7 goto 9f;",
            "r9 = 0;",
            "w1 = 0;",
            "*(u32 *)(r10 - 8) = r1;",
            "1:",
            "w1 = *(u32 *)(r10 - 8);",
            "if w1 == 0 goto 2f;",
            "r0 = *(u16 *)(r6 + 0);",
            "2:",
            "w1 = 1;",
            "*(u32 *)(r10 - 8) = r1;",
            "r6 += 8;",
            "r9 += 1;",
            "if r9 < 2 goto 1b;",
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
// BPF_NAKED: union_pkt_pointer_var_off_lowers_umax
extern "C" fn union_pkt_pointer_var_off_lowers_umax() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32 *)(r1 + 80);",
            "r6 = *(u32 *)(r1 + 76);",
            "r4 = *(u32 *)(r1 + 8);",
            "r4 &= 0x38;",
            "if r4 > 50 goto 9f;",
            "r6 += 0;",
            "r6 += r4;",
            "r5 = r6;",
            "r5 += 8;",
            "if r5 > r7 goto 9f;",
            "r9 = 0;",
            "1:",
            "r0 = *(u16 *)(r5 + 0);",
            "r5 = r6;",
            "r9 += 1;",
            "if r9 < 2 goto 1b;",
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
// BPF_NAKED: widen_pkt_pointer_keeps_valid_bytes
extern "C" fn widen_pkt_pointer_keeps_valid_bytes() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32 *)(r1 + 80);",
            "r6 = *(u32 *)(r1 + 76);",
            "r4 = *(u32 *)(r1 + 8);",
            "r4 &= 0x38;",
            "if r4 > 50 goto 9f;",
            "r6 += 0;",
            "r6 += r4;",
            "r5 = r6;",
            "r5 += 16;",
            "if r5 > r7 goto 9f;",
            "r9 = 0;",
            "1:",
            "r0 = *(u64 *)(r6 + 0);",
            "r6 += 8;",
            "r9 += 1;",
            "if r9 < 2 goto 1b;",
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
// BPF_NAKED: widen_pkt_pointer_beyond_pkt_end
extern "C" fn widen_pkt_pointer_beyond_pkt_end() {
    unsafe {
        core::arch::asm!(
            "r7 = *(u32 *)(r1 + 80);",
            "r6 = *(u32 *)(r1 + 76);",
            "r6 += 96;",
            "if r6 > r7 goto 1f;",
            "goto 9f;",
            "1:",
            "r9 = 0;",
            "2:",
            "if r6 > r7 goto 3f;",
            "r0 = *(u8 *)(r6 - 1);",
            "3:",
            "r6 += -32;",
            "r9 += 1;",
            "if r9 < 3 goto 2b;",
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
// BPF_NAKED: sum_of_low_bits
extern "C" fn sum_of_low_bits() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r6;",
            "r1 &= 1;",
            "r1 += r7;",
            "r7 = r1;",
            "r6 += 1;",
            "if r6 != 100000 goto 1b;",
            "if r7 > 100000 goto 2f;",
            "r0 = 0;",
            "exit;",
            "2:",
            "r0 = *(u64 *)(r10 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_of_low_bits_bad
extern "C" fn sum_of_low_bits_bad() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r6;",
            "r1 &= 1;",
            "r1 += r7;",
            "r7 = r1;",
            "r6 += 1;",
            "if r6 != 100000 goto 1b;",
            "if r7 > 49999 goto 2f;",
            "r0 = 0;",
            "exit;",
            "2:",
            "r0 = *(u64 *)(r10 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: start_and_bound_are_ranges
extern "C" fn start_and_bound_are_ranges() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r7 = r0;",
            "if r7 > 510 goto 9f;",
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "if w6 > w7 goto 9f;",
            "r7 &= 0x7fffffff;",
            "1:",
            "r0 = r6;",
            "r2 = r10;",
            "r2 += -512;",
            "r2 += r0;",
            "*(u8 *)(r2 + 0) = 1;",
            "r6 = r0;",
            "r6 += 1;",
            "if r0 < r7 goto 1b;",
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
// BPF_NAKED: index_wraps_around
extern "C" fn index_wraps_around() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r2 = r7;",
            "r2 <<= 3;",
            "r1 = r10;",
            "r1 += -32;",
            "r1 += r2;",
            "*(u64 *)(r1 + 0) = r6;",
            "r3 = 0;",
            "if r7 s> 2 goto 2f;",
            "r7 += 1;",
            "r3 = r7;",
            "2:",
            "r7 = r3;",
            "r6 += 1;",
            "if r6 != 100000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: infeasible_state_subsumes_nothing
extern "C" fn infeasible_state_subsumes_nothing() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r8 = 530;",
            "call 7;",
            "if r0 != 1 goto 3f;",
            "1:",
            "call 7;",
            "r8 = r0;",
            "r8 &= 0xfff;",
            "r2 = r8;",
            "r2 -= r6;",
            "r3 = r6;",
            "r3 <<= 1;",
            "r4 = r8;",
            "r4 -= r3;",
            "if r2 s< 300 goto 2f;",
            "if r4 s> 40 goto 2f;",
            "if r8 s< 560 goto 3f;",
            "2:",
            "r6 += 1;",
            "if r6 < 700 goto 1b;",
            "r0 = 0;",
            "exit;",
            "3:",
            "call 7;",
            "if r0 == 2 goto 4f;",
            "r0 = *(u64 *)(r10 + 0);",
            "4:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: trip_index_does_not_jump_ahead
extern "C" fn trip_index_does_not_jump_ahead() {
    unsafe {
        core::arch::asm!(
            "r6 = 0x7fffffffffffffff ll;",
            "r7 = 0;",
            "1:",
            "may_goto 9f;",
            "if r7 == 0 goto 2f;",
            "r0 = *(u64 *)(r10 + 0);",
            "2:",
            "call 7;",
            "if r6 == 0 goto 4f;",
            "if r6 == 1 goto 6f;",
            "if r6 & 0x40 goto 3f;",
            "r0 = 1;",
            "r6 = 0;",
            "r7 = 1;",
            "goto 5f;",
            "3:",
            "r6 += -1;",
            "goto 1b;",
            "4:",
            "r6 = 0;",
            "r7 = 1;",
            "5:",
            "*(u64 *)(r10 - 8) = r0;",
            "goto 7f;",
            "6:",
            "r6 = 0;",
            "r7 = 0;",
            "7:",
            "goto 1b;",
            "9:",
            "r0 = r7;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: trip_index_stops_at_s64_max
extern "C" fn trip_index_stops_at_s64_max() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0x7fffffffffffffff ll;",
            "r8 = 0;",
            "1:",
            "may_goto 9f;",
            "if r8 != 0 goto 1b;",
            "if r6 == r7 goto 2f;",
            "r6 += 1;",
            "goto 1b;",
            "2:",
            "r8 = {small_map} ll;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            small_map = sym small_map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ring_index_is_bounded_by_mask
extern "C" fn ring_index_is_bounded_by_mask() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -32;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "r7 += 1;",
            "r7 &= 31;",
            "r6 += 1;",
            "if r6 < 50000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ring_index_is_too_large
extern "C" fn ring_index_is_too_large() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -32;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "r7 += 1;",
            "r7 &= 63;",
            "r6 += 1;",
            "if r6 < 50000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: long_chain_of_sums
extern "C" fn long_chain_of_sums() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 7;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 7;",
            "call 7;",
            "r0 &= 7;",
            "r1 = 7;",
            ".rept 2000;",
            "r0 += r6;",
            "r1 += 6;",
            "if r0 > r1 goto 9f;",
            "r0 += r7;",
            "r1 += 6;",
            "if r0 > r1 goto 9f;",
            ".endr;",
            "9:",
            "r0 += r6;",
            "r0 += r7;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: log_of_nested_loops
extern "C" fn log_of_nested_loops() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "r7 = 0;",
            "2:",
            "r7 += 1;",
            "if r7 < 3 goto 2b;",
            "r6 += 1;",
            "if r6 < 3 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_with_product_that_wraps
extern "C" fn sum_with_product_that_wraps() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r7 = r0;",
            "if r7 < 20 goto 9f;",
            "if r7 > 28 goto 9f;",
            "r6 = 0;",
            "1:",
            "r8 = r6;",
            "r8 += r7;",
            "r6 += 3;",
            "if r6 != r7 goto 1b;",
            "r1 = r10;",
            "r1 += -54;",
            "r1 += r8;",
            "*(u8 *)(r1 + 0) = 1;",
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
// BPF_NAKED: sum_with_product_that_wraps_above
extern "C" fn sum_with_product_that_wraps_above() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r7 = r0;",
            "if r7 < 20 goto 9f;",
            "if r7 > 28 goto 9f;",
            "r6 = 0;",
            "1:",
            "r8 = r6;",
            "r8 += r7;",
            "r6 += 3;",
            "if r6 != r7 goto 1b;",
            "r1 = r10;",
            "r1 += -51;",
            "r1 += r8;",
            "*(u8 *)(r1 + 0) = 1;",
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
// BPF_NAKED: path_sensitive_does_not_skip_a_ring
extern "C" fn path_sensitive_does_not_skip_a_ring() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -32;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "r7 += 1;",
            "r2 = r7;",
            "r2 >>= 5;",
            "r2 <<= 5;",
            "r7 ^= r2;",
            "r6 += 1;",
            "if r6 < 6000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: path_sensitive_does_not_skip_a_sum
extern "C" fn path_sensitive_does_not_skip_a_sum() {
    unsafe {
        core::arch::asm!(
            "r6 = 4000;",
            "r7 = 0;",
            "1:",
            "r7 += r6;",
            "r6 += -1;",
            "if r6 s>= -4000 goto 1b;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "*(u8 *)(r1 + 0) = 0;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: each_entry_has_its_threshold
extern "C" fn each_entry_has_its_threshold() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = 0x40000;",
            "r7 = 4;",
            "if w0 & 1 goto 1f;",
            "r6 = 0x20000;",
            "r7 = 8;",
            "1:",
            "r8 = 0;",
            "2:",
            "r2 = r8;",
            "r2 *= r7;",
            "r1 = {a1m} ll;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "r8 += 1;",
            "if r8 != r6 goto 2b;",
            "exit;",
            a1m = sym a1m,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: each_entry_has_its_threshold_bad
extern "C" fn each_entry_has_its_threshold_bad() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = 0x40000;",
            "r7 = 4;",
            "if w0 & 1 goto 1f;",
            "r6 = 0x20001;",
            "r7 = 8;",
            "1:",
            "r8 = 0;",
            "2:",
            "r2 = r8;",
            "r2 *= r7;",
            "r1 = {a1m} ll;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "r8 += 1;",
            "if r8 != r6 goto 2b;",
            "exit;",
            a1m = sym a1m,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: threshold_after_inner_loop
extern "C" fn threshold_after_inner_loop() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = 0x40000;",
            "r7 = 4;",
            "if w0 & 1 goto 1f;",
            "r6 = 0x20000;",
            "r7 = 8;",
            "1:",
            "r8 = 0;",
            "2:",
            "r2 = r8;",
            "r2 *= r7;",
            "r1 = {a1m} ll;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 0);",
            "r3 = r8;",
            "r3 += 1;",
            "r9 = 0;",
            "3:",
            "r9 += 1;",
            "if r9 != r3 goto 3b;",
            "r8 += 1;",
            "if r8 != r6 goto 2b;",
            "exit;",
            a1m = sym a1m,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: unknown_sum_body_once
extern "C" fn unknown_sum_body_once() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "r7 = 0;",
            "1:",
            "r1 = {a1m} ll;",
            "r1 += r7;",
            "r1 = *(u8 *)(r1 + 0);",
            "r6 += r1;",
            "r7 += 1;",
            "if r7 < 64 goto 1b;",
            "r0 = r6;",
            "exit;",
            a1m = sym a1m,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: known_sum_three_trips
extern "C" fn known_sum_three_trips() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r1 = {a1m} ll;",
            "r1 += r7;",
            "r1 = *(u8 *)(r1 + 0);",
            "r6 += r1;",
            "r7 += 1;",
            "if r7 < 64 goto 1b;",
            "r0 = r6;",
            "exit;",
            a1m = sym a1m,
            options(nostack)
        );
    }
}

include!("hand/verifier_trip_count.rs");

bpf_object!("GPL");
