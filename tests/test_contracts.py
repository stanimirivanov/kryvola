import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tools.contracts import update_projection, verified_bundle


class ContractProjectionTests(unittest.TestCase):
    def test_additive_schema_updates_consumer_without_a_pin(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            (target / "stable.json").write_bytes(b"stable")
            desired = {"stable.json": b"stable", "new.json": b"added"}
            with self.assertRaisesRegex(ValueError, "new.json"):
                update_projection(target, desired, write=False)
            update_projection(target, desired, write=True)
            update_projection(target, desired, write=False)
            self.assertEqual((target / "stable.json").read_bytes(), b"stable")
            self.assertEqual((target / "new.json").read_bytes(), b"added")

    def test_stage_refuses_unlisted_consumer_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            extra = target / "unexpected.json"
            extra.write_bytes(b"extra")
            with self.assertRaisesRegex(ValueError, "unexpected.json"):
                update_projection(target, {"new.json": b"added"}, write=True)
            self.assertEqual(extra.read_bytes(), b"extra")
            self.assertFalse((target / "new.json").exists())

    def test_bundle_rejects_stale_bytes_and_missing_objects(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            name = "schema.json"
            raw = b"expected"
            (source / "manifest.json").write_text(
                json.dumps(
                    {
                        "files": {name: hashlib.sha256(raw).hexdigest()},
                    }
                )
            )
            with self.assertRaisesRegex(ValueError, "schema.json"):
                verified_bundle(source)
            (source / name).write_bytes(b"wrong")
            with self.assertRaisesRegex(ValueError, "schema.json"):
                verified_bundle(source)
            (source / name).write_bytes(raw)
            self.assertEqual(verified_bundle(source)[name], raw)
