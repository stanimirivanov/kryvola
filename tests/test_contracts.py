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


class ProjectionIdentityTests(unittest.TestCase):
    def setUp(self):
        import shutil

        from tools import contracts

        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for folder in ("spec/generated", "spec/bindings"):
            shutil.copytree(contracts.ROOT / folder, self.root / folder)
        self.generated = self.root / "spec/generated"
        self.native = self.root / "spec/bindings"
        self.package = self.root / "engines/contracts"

    def stage(self, write=True):
        from tools import contracts

        return contracts.project(self.root, ["engines"], write=write)

    def test_identity_follows_added_file_and_exact_manifest_bytes(self):
        before = self.stage()
        self.assertEqual(self.stage(False), before)
        new = self.generated / "added.json"
        new.write_bytes(b"{}")
        manifest = self.generated / "manifest.json"
        value = json.loads(manifest.read_bytes())
        value["files"][new.name] = hashlib.sha256(new.read_bytes()).hexdigest()
        manifest.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "Native bindings"):
            self.stage()
        bindings = self.native / "manifest.json"
        value = json.loads(bindings.read_bytes())
        for path in (manifest, new):
            value["sources"]["generated/" + path.name] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
        bindings.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "stale projection"):
            self.stage(False)
        after = self.stage()
        self.assertNotEqual(before, after)
        self.assertEqual(after, self.stage(False))
        self.assertEqual((self.package / "spec/added.json").read_bytes(), b"{}")
        for path, key in (
            ("spec", "manifest_sha256"),
            ("native", "native_manifest_sha256"),
        ):
            raw = (self.package / path / "manifest.json").read_bytes()
            self.assertEqual(after[key], hashlib.sha256(raw).hexdigest())
            self.assertNotEqual(before[key], after[key])

    def test_extra_or_swapped_input_is_never_an_identity(self):
        self.stage()
        extra = self.package / "spec/extra.json"
        extra.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "unlisted"):
            self.stage(False)
        extra.unlink()
        (self.package / "native/manifest.json").write_bytes(
            (self.generated / "manifest.json").read_bytes()
        )
        with self.assertRaisesRegex(ValueError, "stale projection"):
            self.stage(False)


class FrozenGeneratorTests(unittest.TestCase):
    def test_contracts_use_only_the_locked_rust_generator(self):
        import runpy
        import sys
        from unittest.mock import patch

        from tools.contracts import ROOT

        with (
            patch.object(sys, "argv", ["kryvola", "contracts"]),
            patch("subprocess.run") as run,
            self.assertRaises(SystemExit) as result,
        ):
            runpy.run_path(str(ROOT / "kryvola"), run_name="__main__")
        self.assertEqual(result.exception.code, 0)
        run.assert_called_once_with(
            ["cargo", "run", "--locked", "-p", "xtask", "--", "contracts", "--write"],
            cwd=ROOT,
            check=True,
        )
