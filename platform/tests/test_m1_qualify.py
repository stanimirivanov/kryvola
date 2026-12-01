import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools import m1_qualify


class QualificationTests(unittest.TestCase):
    def test_inventory_rejects_missing_and_mixed_candidate_reports(self):
        binding = {"candidate_manifest_sha256": "a" * 64}
        local = SimpleNamespace(evidence=lambda: binding)
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(m1_qualify, "validate_suite") as validate,
        ):
            folder = Path(temporary)
            path = folder / "inference.json"
            with self.assertRaises(ValueError):
                m1_qualify.inventory(folder, local)
            for name in m1_qualify.SUITES:
                (folder / f"{name}.json").write_text(
                    json.dumps(binding | {"suite": name, "evidence": {}})
                )
            self.assertEqual(set(m1_qualify.inventory(folder, local)), set(m1_qualify.SUITES))
            self.assertEqual(validate.call_count, len(m1_qualify.SUITES))
            path.write_text(json.dumps({"candidate_manifest_sha256": "b" * 64}))
            with self.assertRaisesRegex(ValueError, "M1_QUALIFICATION_CANDIDATE"):
                m1_qualify.inventory(folder, local)
