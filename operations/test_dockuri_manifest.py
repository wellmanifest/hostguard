# SPDX-License-Identifier: Apache-2.0
"""Tests for operations/dockuri.json read-only catalog manifest and live invocations."""

from __future__ import annotations

import importlib.util
import inspect
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "operations" / "dockuri.json"
SECRET_PATTERN = re.compile(
    r"(?:"
    + "gh"
    + r"p_|"
    + "github_"
    + r"pat_|"
    + "sk"
    + r"-[A-Za-z0-9_-]{12,}|"
    + "AK"
    + r"IA[0-9A-Z]{16}|"
    + "PRIV"
    + r"ATE KEY|"
    + r"bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def _load_module_from_path(rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(f"hostguard_manifest_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class HostguardDockuriManifestTests(unittest.TestCase):
    def _assert_closed_schema(self, schema: object, path: str) -> None:
        self.assertIsInstance(schema, dict, f"{path}: schema must be an object")
        assert isinstance(schema, dict)
        if "anyOf" in schema:
            branches = schema["anyOf"]
            self.assertIsInstance(branches, list, f"{path}.anyOf must be a list")
            self.assertTrue(branches, f"{path}.anyOf must be non-empty")
            for idx, branch in enumerate(branches):
                self._assert_closed_schema(branch, f"{path}.anyOf[{idx}]")
            return
        if "oneOf" in schema:
            branches = schema["oneOf"]
            self.assertIsInstance(branches, list, f"{path}.oneOf must be a list")
            self.assertTrue(branches, f"{path}.oneOf must be non-empty")
            for idx, branch in enumerate(branches):
                self._assert_closed_schema(branch, f"{path}.oneOf[{idx}]")
            return

        stype = schema.get("type")
        if stype == "object":
            additional = schema.get("additionalProperties")
            self.assertIsNot(additional, True, f"{path}: additionalProperties=true is open")
            props = schema.get("properties")
            if isinstance(props, dict) and props:
                for key, sub in props.items():
                    self._assert_closed_schema(sub, f"{path}.properties.{key}")
            else:
                self.assertTrue(
                    additional is False or (isinstance(additional, dict) and bool(additional)),
                    f"{path}: object schema must declare closed properties or typed additionalProperties",
                )
            if isinstance(additional, dict):
                self.assertTrue(additional, f"{path}: empty additionalProperties object is open")
        elif stype == "array":
            items = schema.get("items")
            self.assertIsInstance(items, dict, f"{path}: array schema requires items object")
            self._assert_closed_schema(items, f"{path}.items")
        else:
            self.assertIsNotNone(stype, f"{path}: schema must declare type or anyOf/oneOf")

    def _assert_matches_policy_shape(self, doc: dict, schema: dict, label: str) -> None:
        self.assertTrue(set(schema["required"]).issubset(doc), f"{label}: missing required keys")
        self.assertTrue(set(doc).issubset(schema["properties"]), f"{label}: unexpected keys")
        probe_props = schema["properties"]["probe"]["properties"]
        self.assertTrue(set(schema["properties"]["probe"]["required"]).issubset(doc["probe"]))
        self.assertTrue(set(doc["probe"]).issubset(probe_props))
        policy_props = schema["properties"]["policy"]["properties"]
        self.assertTrue(set(schema["properties"]["policy"]["required"]).issubset(doc["policy"]))
        self.assertTrue(set(doc["policy"]).issubset(policy_props))
        in_use_props = schema["properties"]["inUse"]["properties"]
        self.assertTrue(set(schema["properties"]["inUse"]["required"]).issubset(doc["inUse"]))
        self.assertTrue(set(doc["inUse"]).issubset(in_use_props))
        self.assertTrue(all(isinstance(v, (int, float)) for v in doc["thresholds"].values()))
        allow_schema = schema["properties"]["allowlist"]["items"]
        for entry in doc["allowlist"]:
            self.assertEqual(set(entry), set(allow_schema["required"]))
        cls_schema = schema["properties"]["classifications"]["items"]
        for cls in doc["classifications"]:
            self.assertTrue(set(cls_schema["required"]).issubset(cls))
            self.assertTrue(set(cls).issubset(cls_schema["properties"]))
            for action in cls["actions"]:
                self.assertEqual(set(action), {"do"})
        self.assertTrue(all(isinstance(q, str) for q in doc["questions"]))

    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        raw_text = MANIFEST_PATH.read_text(encoding="utf-8")
        self.assertIsNone(SECRET_PATTERN.search(raw_text))

        manifest = _load_strict(MANIFEST_PATH)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-hostguard")
        self.assertEqual(manifest["repository"], "https://github.com/wellmanifest/hostguard")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 6)
        ids = [op["id"] for op in ops]
        uris = [op["uri"] for op in ops]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(uris), len(set(uris)))

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-hostguard/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertIs(op["inputSchema"]["additionalProperties"], False)
            self._assert_closed_schema(op["outputSchema"], f"{op['id']}.outputSchema")

    def test_all_six_runtime_refs_resolve_match_signatures_and_invoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        ops_by_id = {op["id"]: op for op in manifest["operations"]}
        resolved: dict[str, object] = {}
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("src/"), rel_path)
            module = _load_module_from_path(rel_path)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")
            params = set(inspect.signature(target).parameters)
            declared = set(op["inputSchema"]["properties"])
            required = set(op["inputSchema"]["required"])
            self.assertTrue(required.issubset(params))
            self.assertTrue(declared.issubset(params))
            resolved[op["id"]] = target

        questionnaire = resolved["load_hostguard_questionnaire"]()
        q_schema = ops_by_id["load_hostguard_questionnaire"]["outputSchema"]
        self.assertEqual(set(questionnaire), set(q_schema["required"]))
        q_item_req = set(q_schema["properties"]["questions"]["items"]["required"])
        q_item_props = set(q_schema["properties"]["questions"]["items"]["properties"])
        for question in questionnaire["questions"]:
            self.assertTrue(q_item_req.issubset(question))
            self.assertTrue(set(question).issubset(q_item_props))

        interview_doc = _load_strict(ROOT / "examples" / "linux-host.interview.json")
        self.assertEqual(resolved["validate_hostguard_interview"](interview_doc), [])
        bad_iv_findings = resolved["validate_hostguard_interview"]({})
        self.assertTrue(bad_iv_findings)
        for finding in bad_iv_findings:
            self.assertEqual(set(finding.as_dict()), {"code", "path", "message"})

        classified = resolved["classify_hostguard_interview"](interview_doc)
        self._assert_matches_policy_shape(
            classified,
            ops_by_id["classify_hostguard_interview"]["outputSchema"],
            "classify_hostguard_interview",
        )

        policy_doc = _load_strict(ROOT / "examples" / "linux-host.hostguard.json")
        self.assertEqual(resolved["validate_hostguard_policy"](policy_doc), [])
        bad_pol_findings = resolved["validate_hostguard_policy"]({})
        self.assertTrue(bad_pol_findings)
        for finding in bad_pol_findings:
            self.assertEqual(set(finding.as_dict()), {"code", "path", "message"})

        rendered = resolved["render_hostguard_dsl"](policy_doc)
        self.assertIsInstance(rendered, str)
        self.assertTrue(rendered.strip())

        dsl_text = (ROOT / "examples" / "linux-host.hostguard.dsl").read_text(encoding="utf-8")
        parsed = resolved["parse_hostguard_dsl"](dsl_text)
        self._assert_matches_policy_shape(
            parsed,
            ops_by_id["parse_hostguard_dsl"]["outputSchema"],
            "parse_hostguard_dsl",
        )
        self.assertEqual(resolved["validate_hostguard_policy"](parsed), [])


if __name__ == "__main__":
    unittest.main()
