import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import m1_candidate as candidate


class CandidateTests(unittest.TestCase):
    def test_local_tag_is_only_a_lookup_and_must_match_config_digest(self):
        source = "a" * 40
        image = f"kryvola-m1-candidate:{source}"
        record = {"source": source, "engine_config_sha256": "b" * 64}
        with patch.object(candidate, "image_config", return_value="b" * 64) as config:
            self.assertEqual(candidate.verified_image(record), image)
            config.assert_called_once_with(image)
        with patch.object(candidate, "image_config", return_value="c" * 64):
            with self.assertRaisesRegex(ValueError, "image mismatch"):
                candidate.verified_image(record)

    def test_composition_rejects_mixed_origins_and_changed_bytes(self):
        source = "a" * 40
        inputs = {"source": source, "tree": "b" * 40}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for role, format_id in candidate.FORMATS.items():
                folder = root / role
                folder.mkdir()
                names = candidate.required_files(role, source) | (
                    {"kryvola_owner-0.1.0.dev2-cp314-cp314-linux_x86_64.whl"}
                    if role == "engines"
                    else set()
                )
                for name in names:
                    (folder / name).write_bytes((role + name).encode())
                if role == "engines":
                    subject = {
                        "source": source,
                        "config_sha256": "c" * 64,
                        "cpu_sha256": candidate.sha(folder / "cpu-runtime.tar"),
                    }
                    (folder / "image-subject.json").write_text(json.dumps(subject))
                (folder / "manifest.json").write_text(
                    json.dumps(
                        {
                            "schema_version": format_id,
                            "source": source,
                            "production_ready": False,
                            "distribution": "DENY"
                            if role == "engines"
                            else "EXPERIMENTAL_BASELINE_ONLY",
                            "subjects": {
                                name: hashlib.sha256((folder / name).read_bytes()).hexdigest()
                                for name in names
                            },
                        }
                    )
                )
            record = candidate.compose(root, inputs)
            self.assertFalse(record["production_ready"])
            self.assertEqual(record["distribution"], "DENY")
            (root / "candidate.json").write_text(json.dumps(record))
            self.assertEqual(candidate.verify(root, inputs), record)
            with self.assertRaisesRegex(ValueError, "source"):
                candidate.verify(root, inputs | {"source": "d" * 40})
            (root / "fabric/ray.lock").write_text("substituted")
            with self.assertRaisesRegex(ValueError, "subject"):
                candidate.verify(root, inputs)
            (root / "fabric/ray.lock").write_bytes(b"fabricray.lock")
            (root / "ml/manifest.json").write_bytes((root / "fabric/manifest.json").read_bytes())
            with self.assertRaisesRegex(ValueError, "role"):
                candidate.verify(root, inputs)
