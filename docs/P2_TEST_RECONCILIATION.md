# Exact P2 test reconciliation

> Historical integration record. For the December 4 remediation and its current verification, see [the v2 handoff](P2_SECOND_AUDIT_TEST_EVIDENCE.md).

The original remediated checkout collected **180 IDs** using the source's documented backend and P2 test locations. That total comprised **45 backend tests** and **135 phase-folder tests**. The previous integrated **136 P2 tests** counted the phase folders only. It comprised the same 135 originals and one V2 risk-adapter regression.

The reconciled collection contains **367 tests**, including **138 phase-folder tests**. All 180 original IDs ran and passed. 137 still use source-identical test files. 43 live in test files adapted for V2 behavior or fixtures. Adaptation classification is file-based, so a test body can be unchanged when its fixture or a neighboring check changed. Parameterized cases are listed separately, exactly as pytest collected them. There were zero original tests replaced, merged, excluded, removed or blocked.

Matched results use the original collect-only list and the final integrated JUnit run on the disposable Supabase environment, including PostgreSQL and pinned Trivy. Every row is mapped by its pytest node ID. V2-only baseline failures and skips are documented in [the regression report](P2_INTEGRATION_REGRESSION_REPORT.md).

| Original pytest node ID | Disposition | Integrated result |
| --- | --- | --- |
| `tests/test_attack_strength.py::test_default_attack_strength_is_medium` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_attack_strength.py::test_explicit_attack_strength_roundtrips` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_attack_strength.py::test_invalid_attack_strength_rejected` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_attack_strength.py::test_low_strength_honored` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_attack_strength.py::test_medium_strength_honored` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_attack_strength.py::test_omitted_strength_defaults_to_medium_never_insane` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_attack_strength.py::test_invalid_strength_falls_back_to_medium` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_attack_strength.py::test_insane_still_available_when_explicitly_chosen` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_attack_strength.py::test_high_strength_honored_on_standard_profile` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_bitbucket_integration.py::test_authorize_settings_returns_client_id_and_redirect` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_bitbucket_integration.py::test_exchange_code_success` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_bitbucket_integration.py::test_exchange_code_rejected` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_bitbucket_integration.py::test_authenticated_user` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_bitbucket_integration.py::test_list_repositories_uses_user_workspaces_and_nested_slug` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_bitbucket_integration.py::test_get_repository_selection` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_bitbucket_integration.py::test_get_repository_rejects_malformed_full_name` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_bitbucket_integration.py::test_bitbucket_get_logs_upstream_failure_but_hides_body_from_caller` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_bitbucket_integration.py::test_bitbucket_get_401_maps_to_reconnect_style_error` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_iso27001.py::test_known_cwe_resolves_specific_control` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_iso27001.py::test_unknown_cwe_falls_back_to_scanner_default` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_iso27001.py::test_no_cwe_uses_scanner_default` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_iso27001.py::test_cwe_takes_priority_over_scanner` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_iso27001.py::test_nothing_known_falls_back_to_absolute_default` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_iso27001.py::test_unrecognized_scanner_falls_back_to_absolute_default` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_iso27001.py::test_every_known_scanner_resolves_without_error[semgrep]` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_iso27001.py::test_every_known_scanner_resolves_without_error[trivy]` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_iso27001.py::test_every_known_scanner_resolves_without_error[checkov]` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_iso27001.py::test_every_known_scanner_resolves_without_error[secrets]` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_iso27001.py::test_every_known_scanner_resolves_without_error[container]` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_semgrep_parser.py::test_reads_lines_with_context_padding` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_semgrep_parser.py::test_highlight_flag_marks_only_the_finding_range` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_semgrep_parser.py::test_context_is_clamped_at_file_boundaries` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_semgrep_parser.py::test_missing_file_returns_empty_list_instead_of_raising` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_semgrep_parser.py::test_code_content_matches_source_lines` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_severity.py::test_already_canonical_passes_through` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_severity.py::test_canonical_is_case_insensitive` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_severity.py::test_semgrep_vocabulary_is_mapped` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_severity.py::test_semgrep_unrecognized_value_defaults_medium` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_severity.py::test_checkov_info_and_trivy_unknown_map_to_low` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_severity.py::test_empty_or_missing_value_defaults_medium` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_severity.py::test_completely_unrecognized_value_defaults_medium` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_severity.py::test_whitespace_is_trimmed` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_zap_utils.py::test_reachable_client_returns_none` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_zap_utils.py::test_unreachable_client_returns_error_message` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `tests/test_zap_utils.py::test_unexpected_error_type_is_still_reported_not_raised` | Preserved unchanged. Collected in the V2 backend suite | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_characterization.py::test_scanner_pins_match_canary_review` | Adapted to V2 | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_characterization.py::test_trivy_checks_architecture_and_archive_before_unpacking` | Adapted to V2 | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_characterization.py::test_trivy_normalization_preserves_existing_finding_fields` | Adapted to V2 | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_characterization.py::test_container_normalization_keeps_image_and_uses_existing_defaults` | Adapted to V2 | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_characterization.py::test_semgrep_canary_matches_finding_contract` | Adapted to V2 | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_characterization.py::test_checkov_canary_accepts_both_report_shapes[False]` | Adapted to V2 | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_characterization.py::test_checkov_canary_accepts_both_report_shapes[True]` | Adapted to V2 | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_characterization.py::test_dedup_identity_is_unchanged_across_rescans` | Adapted to V2 | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_characterization.py::test_insert_findings_keeps_ids_and_canonical_triage[False]` | Adapted to V2 | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_characterization.py::test_insert_findings_keeps_ids_and_canonical_triage[True]` | Adapted to V2 | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_contracts.py::test_fixture_round_trips_through_versioned_models` | Preserved unchanged | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_contracts.py::test_mock_source_requires_matching_tenant_and_project` | Preserved unchanged | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_contracts.py::test_fixture_rejects_records_from_other_scopes[edges]` | Preserved unchanged | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_contracts.py::test_fixture_rejects_records_from_other_scopes[reachability]` | Preserved unchanged | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_contracts.py::test_fixture_rejects_records_from_other_scopes[endpoints]` | Preserved unchanged | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_contracts.py::test_fixture_rejects_unknown_version` | Preserved unchanged | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_contracts.py::test_failed_or_unsupported_analysis_cannot_claim_safety[updates0-invalid for the scanner]` | Preserved unchanged | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_contracts.py::test_failed_or_unsupported_analysis_cannot_claim_safety[updates1-invalid for the scanner]` | Preserved unchanged | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_contracts.py::test_failed_or_unsupported_analysis_cannot_claim_safety[updates2-requires an evidence reference]` | Preserved unchanged | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_contracts.py::test_failed_or_unsupported_analysis_cannot_claim_safety[updates3-requires a limitation]` | Preserved unchanged | Passed |
| `Phase-0 (Ground Truth and Safety Net)/test_local_supabase.py::test_local_supabase_existing_projects_and_scan_lifecycle` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_finding_links.py::test_scanner_finding_links_require_exact_unambiguous_inventory_evidence` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_local_trivy.py::test_local_supabase_trivy_pin_and_sbom_reproducibility` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_local_zip_sbom.py::test_local_supabase_zip_scan_records_incomplete_empty_inventory` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_openvex_import.py::test_openvex_requires_exact_products_and_rejects_duplicate_decisions` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_openvex_import.py::test_local_openvex_source_history_retry_scope_and_rollback` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_supply_chain_evidence.py::test_registry_adapter_resolves_only_the_selected_repository` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_supply_chain_evidence.py::test_sbom_preserves_document_and_direct_transitive_relationships` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_supply_chain_evidence.py::test_missing_cyclonedx_fields_reject_import` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_supply_chain_evidence.py::test_vex_formats_preserve_reviewer_statement[affected]` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_supply_chain_evidence.py::test_vex_formats_preserve_reviewer_statement[not_affected]` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_supply_chain_evidence.py::test_vex_formats_preserve_reviewer_statement[fixed]` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_supply_chain_evidence.py::test_vex_formats_preserve_reviewer_statement[under_investigation]` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_supply_chain_evidence.py::test_digest_resolution_requires_a_unique_match` | Preserved unchanged | Passed |
| `Phase-1 (Supply Chain Evidence Foundation)/test_supply_chain_evidence.py::test_local_supabase_sbom_vex_history_and_rls` | Preserved unchanged | Passed |
| `Phase-2 (Asset Identity and Graph Storage)/test_graph_storage.py::test_identity_is_scoped_and_does_not_use_short_names` | Preserved unchanged | Passed |
| `Phase-2 (Asset Identity and Graph Storage)/test_graph_storage.py::test_graph_reconciles_missing_references_keeps_stable_asset_ids_and_bounds` | Preserved unchanged | Passed |
| `Phase-2 (Asset Identity and Graph Storage)/test_graph_storage.py::test_local_supabase_graph_rebuild_scope_and_deterministic_paths` | Preserved unchanged | Passed |
| `Phase-2 (Asset Identity and Graph Storage)/test_repository_projection.py::test_verified_scanner_repository_metadata_projects_canonical_commit` | Preserved unchanged | Passed |
| `Phase-2 (Asset Identity and Graph Storage)/test_repository_projection.py::test_missing_inventory_is_partial_when_requested` | Preserved unchanged | Passed |
| `Phase-3 (Attack Paths API and Graph UI)/test_dependency_paths.py::test_declared_edge_cannot_promote_path_and_depth_is_bounded` | Preserved unchanged | Passed |
| `Phase-3 (Attack Paths API and Graph UI)/test_dependency_paths.py::test_paths_order_by_mock_p1_score_then_kev_before_the_page_limit` | Preserved unchanged | Passed |
| `Phase-3 (Attack Paths API and Graph UI)/test_dependency_paths.py::test_parsed_dependency_chain_is_not_hidden_by_declared_shortcut` | Preserved unchanged | Passed |
| `Phase-3 (Attack Paths API and Graph UI)/test_verified_path_receipts.py::test_reviewed_path_cannot_promote_an_unmatched_or_unsupported_relation` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_passive_context_for_each_live_scanner[semgrep-UNKNOWN]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_passive_context_for_each_live_scanner[trivy-PRESENT]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_passive_context_for_each_live_scanner[checkov-UNKNOWN]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_passive_context_for_each_live_scanner[secrets-PRESENT]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_passive_context_for_each_live_scanner[dast-NEEDS_REVIEW]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_passive_context_for_each_live_scanner[container-IMAGE_COMPONENT_PRESENT]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_malformed_go_artifact_stays_inconclusive[report0]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_malformed_go_artifact_stays_inconclusive[report1]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_placeholder_versions_do_not_infer_package_presence` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_pinned_go_artifact_contract[True-True-True-2.7.1-REACHABLE]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_pinned_go_artifact_contract[False-True-True-2.7.1-NOT_REACHED_BY_ANALYSIS]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_pinned_go_artifact_contract[False-True-False-2.7.1-UNKNOWN]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_pinned_go_artifact_contract[False-False-True-2.7.1-UNKNOWN]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_pinned_go_artifact_contract[False-True-True-0.0.1-UNKNOWN]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_pinned_go_artifact_contract[None-True-True-2.7.1-UNKNOWN]` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_finding_context.py::test_a05_sealed_go_observation_requires_exact_scope_and_subject` | Adapted to V2 | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[sast-NOT_SUPPORTED]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[sast-NO_PATH_IN_SUPPORTED_ANALYSIS]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[sast-SOURCE_TO_SINK]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[sast-UNKNOWN]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[sca-NOT_REACHED_BY_ANALYSIS]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[sca-NOT_SUPPORTED]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[sca-PRESENT]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[sca-REACHABLE]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[sca-REFERENCED]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[sca-UNKNOWN]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[iac-CONNECTED_BY_CONFIG]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[iac-DECLARED_PUBLIC]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[iac-PRIVATE_BY_CONFIG]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[iac-UNKNOWN]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[secrets-CUSTOMER_VALIDATED]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[secrets-MASKED]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[secrets-PRESENT]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[secrets-UNKNOWN]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[dast-NEEDS_REVIEW]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[dast-NOT_REPRODUCED_IN_TEST]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[dast-REPRODUCED]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[dast-UNKNOWN]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[container-DEPLOYED_AS]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[container-IMAGE_COMPONENT_PRESENT]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[container-RUNTIME_EVIDENCE_AVAILABLE]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_status_preserves_only_completed_referenced_evidence[container-UNKNOWN]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_reachability.py::test_osv_adapter_preserves_unknown_and_unsupported` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[sast-SOURCE_TO_SINK-scanner_flow]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[sast-NO_PATH_IN_SUPPORTED_ANALYSIS-scanner_flow]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[sca-REFERENCED-scanner_reference]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[sca-REACHABLE-call_analysis]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[sca-NOT_REACHED_BY_ANALYSIS-call_analysis]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[iac-DECLARED_PUBLIC-evaluated_configuration]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[iac-CONNECTED_BY_CONFIG-evaluated_configuration]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[iac-PRIVATE_BY_CONFIG-evaluated_configuration]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[secrets-MASKED-redaction_record]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[secrets-CUSTOMER_VALIDATED-customer_review]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[dast-REPRODUCED-authorized_review]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[dast-NOT_REPRODUCED_IN_TEST-authorized_review]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[container-DEPLOYED_AS-deployment_record]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_adapter_receipt_produces_only_completed_scoped_evidence[container-RUNTIME_EVIDENCE_AVAILABLE-runtime_record]` | Preserved unchanged | Passed |
| `Phase-4 (Reachability Adapters)/test_receipts.py::test_negative_receipt_requires_full_scope` | Preserved unchanged | Passed |
| `Phase-5 (Depsentry SCA Engine)/test_depsentry.py::test_invalid_advisory_does_not_publish_a_snapshot` | Preserved unchanged | Passed |
| `Phase-5 (Depsentry SCA Engine)/test_depsentry.py::test_all_four_ecosystems_compare_exact_versions_and_keep_trivy_default` | Preserved unchanged | Passed |
| `Phase-5 (Depsentry SCA Engine)/test_osv_ranges.py::test_offline_explicit_semver_and_ambiguous_ecosystem_ranges` | Preserved unchanged | Passed |
| `Phase-5 (Depsentry SCA Engine)/test_osv_ranges.py::test_frozen_depsentry_corpus_replays_without_live_clients` | Preserved unchanged | Passed |
| `Phase-5 (Depsentry SCA Engine)/test_osv_ranges.py::test_expanded_corpus_offline_replay_retains_asymmetry_and_versions` | Preserved unchanged | Passed |
| `Phase-5 (Depsentry SCA Engine)/test_osv_ranges.py::test_comparison_rejects_malformed_manifest_before_network` | Preserved unchanged | Passed |
| `Phase-6 (Supply Chain Intelligence)/test_supply_chain_signals.py::test_signal_labels_require_trusted_source_version_and_time` | Preserved unchanged | Passed |
| `Phase-6 (Supply Chain Intelligence)/test_supply_chain_signals.py::test_license_policy_requires_explicit_spdx_identity` | Preserved unchanged | Passed |
| `Phase-6 (Supply Chain Intelligence)/test_supply_chain_signals.py::test_expression_flags_only_when_all_declared_choices_violate_policy[MIT OR GPL-3.0-only-False]` | Preserved unchanged | Passed |
| `Phase-6 (Supply Chain Intelligence)/test_supply_chain_signals.py::test_expression_flags_only_when_all_declared_choices_violate_policy[MIT AND GPL-3.0-only-True]` | Preserved unchanged | Passed |
| `Phase-6 (Supply Chain Intelligence)/test_supply_chain_signals.py::test_expression_flags_only_when_all_declared_choices_violate_policy[GPL-3.0-only OR AGPL-3.0-only-True]` | Preserved unchanged | Passed |
| `Phase-6 (Supply Chain Intelligence)/test_supply_chain_signals.py::test_expression_flags_only_when_all_declared_choices_violate_policy[GPL-3.0-only WITH Classpath-exception-2.0-False]` | Preserved unchanged | Passed |
| `Phase-6 (Supply Chain Intelligence)/test_supply_chain_signals.py::test_expression_flags_only_when_all_declared_choices_violate_policy[Unknown-ID AND GPL-3.0-only-False]` | Preserved unchanged | Passed |
| `Phase-6 (Supply Chain Intelligence)/test_supply_chain_signals.py::test_expression_flags_only_when_all_declared_choices_violate_policy[(MIT AND GPL-3.0-only) OR (MIT AND AGPL-3.0-only)-True]` | Preserved unchanged | Passed |
| `Phase-6 (Supply Chain Intelligence)/test_supply_chain_signals.py::test_malicious_signal_respects_supported_ranges_and_withdrawals` | Preserved unchanged | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a01_deletion_removes_physical_evidence` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a01_disposable_auth_account_removal_cascades_to_evidence` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a01_explicit_hold_is_atomic_and_not_user_writable` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a02_project_ownership_is_not_publisher_authority` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a03_customer_only_topology_stays_declared` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a05_configured_path_review_reaches_scoped_http_route` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a04_missing_inventory_for_one_target_is_partial` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a04_persistence_rolls_back_with_invalid_capture_state` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a06_withdrawn_snapshot_record_is_not_active` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a06_refresh_keeps_original_snapshot_and_selects_active_revision` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a12_history_has_scoped_stable_pages` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a07_parallel_rebuild_does_not_wait_for_the_same_project` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a08_curated_snapshot_must_be_fresh_and_digest_pinned` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a09_native_project_scoped_asset_is_projected_and_persisted` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_audit_remediation.py::test_a09_application_root_preserves_declared_dependency` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_local_handoff.py::test_local_supabase_bounded_graph_and_supply_chain_isolation` | Preserved unchanged | Passed |
| `Phase-7 (Hardening and Handoff)/test_migrated_closure.py::test_migrated_app_vex_reachability_and_rls` | Adapted to V2 | Passed |
| `Phase-7 (Hardening and Handoff)/test_route_acceptance.py::test_local_supabase_scopes_every_p2_route` | Adapted to V2 | Passed |
