"""Offline completeness checks for the immutable pre-consolidation reference."""

import copy
import hashlib
import json
import unittest
from collections import Counter
from pathlib import Path

INDEX = Path(__file__).with_name("m15_cases.json")


SOURCE = "c19a62d952d4de22c8a8570c6f00437115451568"
DIGEST = "cc99d66ba54546884cb0d6315337135a0694f42a2ed085e19720a6004e242e27"
SUITES = {"inference", "recovery", "disclosure", "local-isolation", "cluster-isolation"}


def validate(reference):
    if reference["source"] != SOURCE:
        raise ValueError("unexpected source")
    if set(reference["reports"]) != SUITES:
        raise ValueError("incomplete reports")
    ids = [row["id"] for row in reference["cases"]]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate case")
    counts = Counter(name.split("/")[0] for name in ids)
    required = {
        "recovery": 16,
        "disclosure": 10,
        "isolation": 2,
        "inference": 2,
        "trace": 9,
        "signed": 10,
        "canonical": 2,
        "negative": 32,
        "failure": 16,
        "gate": 22,
    }
    if any(counts[name] != total for name, total in required.items()):
        raise ValueError("incomplete cases")
    if (
        reference["production_ready"] is not False
        or reference["distribution"] != "DENY"
    ):
        raise ValueError("unexpected policy")
    raw = json.dumps(reference, sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("reference digest changed")


class ReferenceTests(unittest.TestCase):
    def setUp(self):
        self.reference = json.loads(INDEX.read_bytes())

    def test_reference_is_complete(self):
        validate(self.reference)

    def test_duplicate_case_is_rejected(self):
        cases = self.reference["cases"]
        cases[-1] = copy.deepcopy(cases[0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate(self.reference)

    def test_every_report_is_required(self):
        for name in self.reference["reports"]:
            broken = copy.deepcopy(self.reference)
            del broken["reports"][name]
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "reports"):
                validate(broken)

    def test_changed_source_is_rejected(self):
        self.reference["source"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "source"):
            validate(self.reference)

    def test_changed_outcome_is_rejected(self):
        self.reference["cases"][0]["outcome"] = "UNKNOWN"
        with self.assertRaisesRegex(ValueError, "digest"):
            validate(self.reference)
