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
        inputs = {
            "source": source,
            "tree": "b" * 40,
            "inputs": {name: candidate.sha(candidate.ROOT / name) for name in candidate.INPUTS},
        }
        spec = {
            "schema_version": "kryvola-projection-v1",
            "contract_version": candidate.read(candidate.ROOT / "spec/generated/manifest.json")[
                "contract_version"
            ],
            "manifest_sha256": inputs["inputs"]["spec/generated/manifest.json"],
            "native_manifest_sha256": inputs["inputs"]["spec/bindings/manifest.json"],
        }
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
                            "spec": spec,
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
            # Exercise composition independently of the role-specific package formats.
            checked = self.enterContext(patch.object(candidate, "check_installed"))
            record = candidate.compose(root, inputs)
            self.assertEqual(checked.call_count, 3)
            self.assertEqual(record["spec"], spec)
            for role in candidate.FORMATS:
                path = root / role / "manifest.json"
                original = path.read_bytes()
                for bad in (
                    spec | {"native_manifest_sha256": "0" * 64},
                    candidate.read(candidate.ROOT / "engines/spec.lock.json"),
                ):
                    path.write_text(json.dumps(json.loads(original) | {"spec": bad}))
                    with self.subTest(role=role), self.assertRaisesRegex(ValueError, "projection"):
                        candidate.compose(root, inputs)
                path.write_bytes(original)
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

    def test_real_fabric_validator_rejects_rehashed_foreign_wheel(self):
        import subprocess
        import sys
        from zipfile import ZipFile

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import pathlib, runpy, sys; "
                    "fixture = runpy.run_path('tests/test_runtime_release.py'); "
                    "fixture['fixture_manifest'](pathlib.Path(sys.argv[1]))",
                    tmp,
                ],
                cwd=candidate.ROOT / "fabric",
                check=True,
                timeout=30,
            )
            source = "a" * 40
            candidate.check_installed("fabric", folder, source)
            wheel = next(folder.glob("kryvola_fabric_ray-*.whl"))
            with ZipFile(wheel) as archive:
                files = {name: archive.read(name) for name in archive.namelist()}
            with ZipFile(wheel, "w") as archive:
                for name, raw in files.items():
                    if name.endswith("/METADATA"):
                        raw = raw.replace(source.encode(), b"b" * 40)
                    archive.writestr(name, raw)
            provenance = candidate.read(folder / "provenance.json")
            for item in provenance["subject"]:
                if item["name"] == wheel.name:
                    item["digest"]["sha256"] = candidate.sha(wheel)
            (folder / "provenance.json").write_text(json.dumps(provenance))
            manifest = candidate.read(folder / "manifest.json")
            for path in (wheel, folder / "provenance.json"):
                manifest["subjects"][path.name] = candidate.sha(path)
            (folder / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "installed fabric"):
                candidate.check_installed("fabric", folder, source)
