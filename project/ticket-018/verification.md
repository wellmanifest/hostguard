# Verification: ticket-018

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest operations/test_dockuri_manifest.py -v`: `Ran 2 tests ... OK` (zero skips).
- `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -q`: `Ran 25 tests in 0.030s OK`.
- `ruff check operations/test_dockuri_manifest.py`: `All checks passed!`.
- CoTutorial `04be0a6` `_classify_output_schema` over `operations/dockuri.json`: `6` operations, `nonClosed: []`.
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh`: `GOV-PASS: passed (0 errors, 0 warnings)`.
- `wellman check`: `0 error(s)`.
- Authority invariants preserved: `authority: "catalog_only_no_execution_grant"`, `grants_execution_authority: false`, zero edits under `src/`.
