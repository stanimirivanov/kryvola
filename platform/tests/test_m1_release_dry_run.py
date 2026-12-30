import hashlib
import io
import json
import unittest
import zipfile
from copy import deepcopy

from tools import m1_release_dry_run as dry_run


class ReleaseDryRunTests(unittest.TestCase):
    def setUp(self):
        self.source = "a" * 40
        self.owner = {"id": dry_run.OWNER_ID, "login": dry_run.OWNER}
        self.repo = {"id": dry_run.REPOSITORY_ID, "full_name": dry_run.REPOSITORY}
        self.run_metadata = {
            "id": 123,
            "run_attempt": 2,
            "status": "completed",
            "conclusion": "success",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": self.source,
            "path": dry_run.WORKFLOW,
            "actor": self.owner,
            "triggering_actor": self.owner,
            "repository": self.repo,
            "head_repository": self.repo,
        }
        self.candidate = {"source": self.source, "distribution": "DENY", "production_ready": False}
        self.manifest = {
            "schema_version": dry_run.SCHEMA,
            "publisher": dry_run.publisher(123, 2),
            "candidate": self.candidate,
            "distribution": "DENY",
            "production_ready": False,
        }

    def packet(self):
        manifest = json.dumps(self.manifest).encode()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("coordinated.json", manifest)
        raw = buffer.getvalue()
        artifact = {
            "id": 456,
            "name": dry_run.artifact_name(123, 2),
            "size_in_bytes": len(raw),
            "expired": False,
            "digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
            "workflow_run": {
                "id": 123,
                "repository_id": dry_run.REPOSITORY_ID,
                "head_repository_id": dry_run.REPOSITORY_ID,
                "head_branch": "main",
                "head_sha": self.source,
            },
        }
        return artifact, raw, hashlib.sha256(manifest).hexdigest()

    def test_selects_exact_manifest_with_distribution_denied(self):
        artifact, raw, digest = self.packet()
        result = dry_run.select(self.run_metadata, artifact, raw, 123, digest)
        self.assertEqual(result["manifest_sha256"], digest)
        self.assertEqual(result["source"], self.source)
        self.assertEqual(result["distribution"], "DENY")
        self.assertIs(result["production_ready"], False)

    def test_rejects_changed_archive_approval_and_policy(self):
        artifact, raw, digest = self.packet()
        with self.assertRaisesRegex(ValueError, "archive digest"):
            dry_run.select(self.run_metadata, artifact, b"!" + raw[1:], 123, digest)
        with self.assertRaisesRegex(ValueError, "owner selection"):
            dry_run.select(self.run_metadata, artifact, raw, 123, "b" * 64)
        self.candidate["production_ready"] = True
        artifact, raw, digest = self.packet()
        with self.assertRaisesRegex(ValueError, "manifest identity or policy"):
            dry_run.select(self.run_metadata, artifact, raw, 123, digest)

    def test_rejects_untrusted_run_and_mismatched_artifact_origin(self):
        artifact, raw, digest = self.packet()
        for field, value in (
            ("path", ".github/workflows/other.yml"),
            ("head_branch", "release"),
            ("event", "pull_request"),
            ("conclusion", "failure"),
            ("triggering_actor", {"id": 0, "login": "other"}),
            ("head_repository", {"id": 0, "full_name": "other/kryvola"}),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "run origin"):
                dry_run.select(self.run_metadata | {field: value}, artifact, raw, 123, digest)
        other = deepcopy(artifact)
        other["workflow_run"]["head_sha"] = "c" * 40
        with self.assertRaisesRegex(ValueError, "artifact origin"):
            dry_run.select(self.run_metadata, other, raw, 123, digest)

    def test_dispatch_requires_main_and_owner(self):
        env = dict(dry_run.DISPATCH_ORIGIN)
        dry_run.check_dispatch(env)
        for key in (
            "GITHUB_ACTOR_ID",
            "GITHUB_TRIGGERING_ACTOR",
            "GITHUB_REF",
            "GITHUB_WORKFLOW_REF",
        ):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "dispatch origin"):
                dry_run.check_dispatch(env | {key: "unexpected"})

    def test_rejects_development_even_with_matching_run_identity(self):
        for marker in ({"admission_eligible": False}, {"working_sha256": "b" * 64}):
            self.manifest["candidate"] = self.candidate | marker
            artifact, raw, digest = self.packet()
            with self.assertRaisesRegex(ValueError, "manifest identity or policy"):
                dry_run.select(self.run_metadata, artifact, raw, 123, digest)
