# Plan: ticket-018

Close the 5 non-closed `outputSchema` definitions in `operations/dockuri.json` (`load_hostguard_questionnaire`, `validate_hostguard_interview`, `classify_hostguard_interview`, `validate_hostguard_policy`, `parse_hostguard_dsl`) while preserving `authority: "catalog_only_no_execution_grant"`, `grants_execution_authority: false`, and all 6 operation IDs/URIs/`inputSchema` definitions.

Add a recursive `_assert_closed_schema` assertion and live return-shape checks in `operations/test_dockuri_manifest.py` with zero skips and zero changes under `src/`.
