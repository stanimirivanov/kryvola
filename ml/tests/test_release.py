"""Offline publication controls; full CI exercises actual builds and signatures."""

import copy
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from tools import release

SOURCE = "a" * 40


class ReleaseTests(unittest.TestCase):
    def fixture(self, folder):
        wheel = f"kryvola_ml-{release.version(SOURCE)}-py3-none-any.whl"
        for name in ("LICENSE", "uv.lock", "sbom.spdx.json"):
            (folder / name).write_bytes(b"public-fixture")
        shutil.copyfile(release.ROOT / "uv.lock", folder / "uv.lock")
        with ZipFile(folder / wheel, "w") as archive:
            for path in (release.ROOT / "src/kryvola_ml").rglob("*"):
                if path.is_file() and "__pycache__" not in path.parts:
                    archive.write(path, path.relative_to(release.ROOT / "src").as_posix())
            for path in (release.ROOT / "fixtures/fhe-q1").iterdir():
                archive.write(path, "kryvola_ml/_fixtures/fhe-q1/" + path.name)
            for suffix in ("WHEEL", "RECORD", "licenses/LICENSE"):
                archive.writestr(f"kryvola_ml-{release.version(SOURCE)}.dist-info/{suffix}", b"")
            archive.writestr(
                f"kryvola_ml-{release.version(SOURCE)}.dist-info/METADATA",
                f"Name: kryvola-ml\nVersion: {release.version(SOURCE)}\n",
            )
        spec = release.projection(folder / wheel)
        release.write(
            folder / "provenance.json",
            {
                "_type": "https://in-toto.io/Statement/v1",
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [{"name": wheel, "digest": {"sha256": release.sha(folder / wheel)}}],
                "predicate": {
                    "buildDefinition": {
                        "resolvedDependencies": release.dependencies(SOURCE, spec),
                        "externalParameters": {
                            "repository": release.REPOSITORY,
                            "ref": SOURCE,
                            "version": release.version(SOURCE),
                        },
                    },
                    "runDetails": {
                        "builder": {"id": release.IDENTITY.removeprefix("https://github.com/")}
                    },
                },
            },
        )
        manifest = {
            "schema_version": "ml-publication-v1",
            "spec": spec,
            "source": SOURCE,
            "version": release.version(SOURCE),
            "distribution": "EXPERIMENTAL_BASELINE_ONLY",
            "production_ready": False,
            "subjects": {
                name: release.sha(folder / name)
                for name in (wheel, "LICENSE", "uv.lock", "sbom.spdx.json", "provenance.json")
            },
        }
        release.write(folder / "manifest.json", manifest)
        return manifest

    def test_source_version_and_manifest_controls(self):
        for source in (None, "main", "A" * 40, "a" * 39):
            with self.assertRaises(ValueError):
                release.version(source)
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            manifest = self.fixture(folder)
            self.assertEqual(release.validate(folder, SOURCE), manifest)
            for field, value in (
                ("source", "b" * 40),
                ("version", "0.1.0"),
                ("production_ready", 0),
                ("distribution", "PRODUCTION"),
            ):
                bad = copy.deepcopy(manifest)
                bad[field] = value
                release.write(folder / "manifest.json", bad)
                with self.assertRaises(ValueError):
                    release.validate(folder, SOURCE)
            release.write(folder / "manifest.json", manifest)
            (folder / "unexpected.key").write_text("not a real key")
            with self.assertRaises(ValueError):
                release.validate(folder, SOURCE)

    def test_every_subject_tamper_missing_and_duplicate_json(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            manifest = self.fixture(folder)
            for name in manifest["subjects"]:
                path = folder / name
                original = path.read_bytes()
                path.write_bytes(original + b"tampered")
                with self.assertRaises(ValueError):
                    release.validate(folder, SOURCE)
                path.unlink()
                with self.assertRaises(ValueError):
                    release.validate(folder, SOURCE)
                path.write_bytes(original)
            (folder / "manifest.json").write_text('{"source":"a","source":"b"}')
            with self.assertRaisesRegex(ValueError, "DUPLICATE_RELEASE_KEY"):
                release.validate(folder, SOURCE)

    def test_publish_verifier_pins_identity_and_propagates_signature_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            self.fixture(folder)
            with (
                patch.object(release, "tool", return_value="cosign"),
                patch.object(release, "run") as run,
            ):
                release.verify(folder, SOURCE)
                args = run.call_args.args
                self.assertEqual(args[args.index("--certificate-identity") + 1], release.IDENTITY)
                self.assertEqual(args[args.index("--certificate-github-workflow-sha") + 1], SOURCE)
                self.assertNotIn("--insecure-ignore-tlog", args)
                run.side_effect = subprocess.CalledProcessError(1, "cosign")
                with self.assertRaises(subprocess.CalledProcessError):
                    release.verify(folder, SOURCE)

    def test_dirty_source_prevents_build(self):
        with patch.object(release, "git", side_effect=[SOURCE, " M pyproject.toml"]):
            with self.assertRaisesRegex(ValueError, "CLEAN_PINNED_SOURCE_REQUIRED"):
                release.build()

    def test_installed_wheel_rejects_each_missing_resource_family(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage = root / "stage"
            stage.mkdir()
            for name in ("src", "fixtures"):
                shutil.copytree(
                    release.ROOT / name, stage / name, ignore=shutil.ignore_patterns("__pycache__")
                )
            for name in ("pyproject.toml", "LICENSE", "README.md"):
                shutil.copyfile(release.ROOT / name, stage / name)
            subprocess.run(
                [sys.executable, "-m", "hatchling", "build", "-t", "wheel"],
                cwd=stage,
                check=True,
                capture_output=True,
            )
            wheel = next((stage / "dist").glob("*.whl"))
            for resource in ("_spec", "_wire", "_fixtures"):
                broken = root / resource / wheel.name
                broken.parent.mkdir()
                with ZipFile(wheel) as original, ZipFile(broken, "w") as target:
                    for entry in original.infolist():
                        if not entry.filename.startswith(f"kryvola_ml/{resource}/"):
                            target.writestr(entry, original.read(entry))
                result = subprocess.run(
                    [sys.executable, release.ROOT / "tools/check_wheel.py", "--wheel", broken],
                    capture_output=True,
                    timeout=60,
                )
                self.assertNotEqual(result.returncode, 0, resource)

    def test_provenance_and_builder_substitution_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            manifest = self.fixture(folder)
            provenance = release.read(folder / "provenance.json")
            provenance["predicate"]["buildDefinition"]["externalParameters"]["ref"] = "b" * 40
            release.write(folder / "provenance.json", provenance)
            manifest["subjects"]["provenance.json"] = release.sha(folder / "provenance.json")
            release.write(folder / "manifest.json", manifest)
            with self.assertRaisesRegex(ValueError, "RELEASE_PROVENANCE_MISMATCH"):
                release.validate(folder, SOURCE)
            self.fixture(folder)
            provenance = release.read(folder / "provenance.json")
            provenance["predicate"]["runDetails"]["builder"]["id"] = "wrong/publisher"
            release.write(folder / "provenance.json", provenance)
            manifest = release.read(folder / "manifest.json")
            manifest["subjects"]["provenance.json"] = release.sha(folder / "provenance.json")
            release.write(folder / "manifest.json", manifest)
            with (
                patch.object(release, "tool", return_value="cosign"),
                self.assertRaisesRegex(ValueError, "PUBLICATION_BUILDER_MISMATCH"),
            ):
                release.verify(folder, SOURCE)

    def test_rehashed_wheel_cannot_substitute_staged_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            manifest = self.fixture(folder)
            wheel = next(folder.glob("*.whl"))
            with ZipFile(wheel) as archive:
                files = {name: archive.read(name) for name in archive.namelist()}
            for name, value in (
                ("kryvola_ml/_spec/manifest.json", None),
                ("kryvola_ml/_wire/descriptor.bin", b"stale"),
                ("kryvola_ml/_wire/extra.json", b"extra"),
                ("kryvola_ml/sdk/client.py", b"stale"),
                ("kryvola_ml/sdk/extra.py", b"extra"),
                (f"kryvola_ml-{release.version(SOURCE)}.dist-info/extra", b"extra"),
                ("kryvola_ml/_fixtures/fhe-q1/program.txt", b"changed"),
            ):
                with self.subTest(name=name):
                    with ZipFile(wheel, "w") as archive:
                        for member, data in (files | {name: value}).items():
                            if data is not None:
                                archive.writestr(member, data)
                    digest = release.sha(wheel)
                    provenance = release.read(folder / "provenance.json")
                    provenance["subject"][0]["digest"]["sha256"] = digest
                    release.write(folder / "provenance.json", provenance)
                    manifest["subjects"][wheel.name] = digest
                    manifest["subjects"]["provenance.json"] = release.sha(
                        folder / "provenance.json"
                    )
                    release.write(folder / "manifest.json", manifest)
                    with self.assertRaisesRegex(ValueError, "WHEEL_PROJECTION"):
                        release.validate(folder, SOURCE)

    def test_both_provenance_hashes_must_describe_the_installed_wheel(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            manifest = self.fixture(folder)
            path = folder / "provenance.json"
            original = release.read(path)
            spec = manifest["spec"]
            self.assertEqual(spec["schema_version"], "kryvola-projection-v1")
            with ZipFile(next(folder.glob("*.whl"))) as wheel:
                for bundle, key in (
                    ("_spec", "manifest_sha256"),
                    ("_wire", "native_manifest_sha256"),
                ):
                    raw = wheel.read(f"kryvola_ml/{bundle}/manifest.json")
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), spec[key])
            for uri in ("urn:kryvola:spec-bundle", "urn:kryvola:native-bundle"):
                forged = copy.deepcopy(original)
                dependencies = forged["predicate"]["buildDefinition"]["resolvedDependencies"]
                dependency = next(item for item in dependencies if item["uri"] == uri)
                dependency["digest"]["sha256"] = "0" * 64
                release.write(path, forged)
                manifest["subjects"][path.name] = release.sha(path)
                release.write(folder / "manifest.json", manifest)
                with (
                    self.subTest(uri=uri),
                    self.assertRaisesRegex(ValueError, "RELEASE_PROVENANCE"),
                ):
                    release.validate(folder, SOURCE)

    def test_rehashed_archival_metadata_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            manifest = self.fixture(folder)
            manifest["spec"] = release.read(release.ROOT / "spec.lock.json")
            release.write(folder / "manifest.json", manifest)
            with self.assertRaises(ValueError):
                release.validate(folder, SOURCE)


if __name__ == "__main__":
    unittest.main()
