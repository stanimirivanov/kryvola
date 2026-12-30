import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import m1_candidate as candidate
from tools import m1_dev as dev


class DevelopmentTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(candidate, "ROOT", self.root))
        self.enterContext(patch.object(candidate, "INPUTS", ("ml/src/sdk.py",)))
        self.enterContext(patch.dict(os.environ))
        os.environ.pop("GITHUB_SHA", None)
        self.sdk = self.root / "ml/src/sdk.py"
        self.sdk.parent.mkdir(parents=True)
        self.sdk.write_text("original")
        candidate.git("init", "-q")
        candidate.git("add", ".")
        candidate.git(
            "-c", "user.name=Test", "-c", "user.email=t@example.org", "commit", "-qm", "base"
        )
        self.base = candidate.source_identity()

    def snapshot(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        return root, dev.snapshot(root)

    def test_build_inputs_and_reuse_follow_actual_files_without_staging(self):
        self.sdk.write_text("edited")
        _, first = self.snapshot()
        extra = self.sdk.with_name("new.py")
        extra.write_text("new")
        root, second = self.snapshot()
        self.assertNotEqual(first["source"], second["source"])
        self.assertEqual(second, self.snapshot()[1])
        self.assertEqual((root / "ml/src/sdk.py").read_text(), "edited")
        self.assertEqual((root / "ml/src/new.py").read_text(), "new")
        self.assertEqual(subprocess.check_output(["git", "status", "--porcelain"], cwd=root), b"")
        self.assertEqual(candidate.git("diff", "--cached"), "")
        self.assertEqual(candidate.git("rev-parse", "HEAD"), self.base["source"])
        with self.assertRaisesRegex(ValueError, "clean"):
            candidate.source_identity()
        self.sdk.unlink()
        self.assertNotEqual(dev.digest(), second["working_sha256"])

    def test_inference_gets_only_snapshot_and_rejects_concurrent_changes(self):
        self.sdk.write_text("edited")

        def build(inputs, *, root):
            self.assertEqual((root / "ml/src/sdk.py").read_text(), "edited")
            self.assertFalse(inputs["admission_eligible"])
            self.sdk.write_text("changed again")
            return root

        with patch.object(candidate, "build", build), patch.object(dev, "infer") as infer:
            with self.assertRaisesRegex(ValueError, "changed"):
                dev.run(warm=False)
            infer.assert_not_called()

    def test_no_symlinks_or_private_untracked_files(self):
        (self.root / ".env").write_text("private")
        root, _ = self.snapshot()
        self.assertFalse((root / ".env").exists())
        self.sdk.with_name("link.py").symlink_to(self.sdk)
        with self.assertRaisesRegex(ValueError, "unsafe"):
            self.snapshot()

    def test_snapshot_cannot_be_used_as_a_clean_checkout(self):
        root, _ = self.snapshot()
        with patch.object(candidate, "ROOT", root), self.assertRaisesRegex(ValueError, "snapshot"):
            candidate.source_identity()

    def test_dirty_development_calls_inference_with_distinct_package_identities(self):
        def build(inputs, *, root):
            self.assertEqual(inputs["working_sha256"], dev.digest(source=root))
            return self.root / inputs["source"]

        with (
            patch.object(candidate, "build", build),
            patch.object(dev, "infer", return_value={}) as infer,
        ):
            self.sdk.write_text("changed")
            one = dev.run(warm=True)
            self.assertFalse(one["admission_eligible"])
            self.assertEqual(dev.run(warm=True), one)
            self.sdk.write_text("changed twice")
            self.assertNotEqual(dev.run(warm=True), one)
            first, same, other = infer.call_args_list
            self.assertEqual(first, same)
            self.assertNotEqual(first.args, other.args)
            self.assertFalse(first.kwargs["development"]["admission_eligible"])
