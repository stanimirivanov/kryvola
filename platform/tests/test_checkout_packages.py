"""Verify that Platform's conformance imports come from its local installed wheel."""

import importlib.metadata
import json
import sys
import unittest
from pathlib import Path

import kryvola_fabric

ROOT = Path(__file__).resolve().parents[1]


class CheckoutPackageTests(unittest.TestCase):
    def test_platform_installs_same_checkout_fabric_without_editable_imports(self):
        source = (ROOT.parent / "fabric").resolve()
        dist = importlib.metadata.distribution("kryvola-fabric")
        origin = json.loads(dist.read_text("direct_url.json") or "{}")
        self.assertEqual(origin["url"], source.as_uri())
        self.assertFalse(origin["dir_info"].get("editable", False))
        package = Path(kryvola_fabric.__file__).resolve().parent
        self.assertTrue(package.is_relative_to(Path(sys.prefix).resolve()))
        module = "compute_activities.py"
        self.assertEqual(
            (package / module).read_bytes(),
            (source / "src/kryvola_fabric" / module).read_bytes(),
        )
        installed = (package / "_spec/descriptor.bin").read_bytes()
        self.assertEqual(installed, (ROOT.parent / "spec/bindings/descriptor.bin").read_bytes())
