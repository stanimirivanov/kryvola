"""Qualification cannot turn incomplete, stale or oversized evidence green."""

import copy
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tools import m1, m1_assets, m1_candidate


def report():
    locked = m1_assets.load()
    return {
        "schema_version": "platform-m1-inference-v1",
        "assurance": "CONFIDENTIALITY_ONLY",
        "owner_reference_match": True,
        "logs_clean": True,
        "bounds_checked": True,
        "engine_config_sha256": locked["permissions"]["image_sha256"],
        "invocation": "kryvola-m1-0123456789ab",
        "execution": {
            "execution_id": "exec-" + "1" * 64,
            "workflow_id": "compute-" + "2" * 64,
            **{
                key: "3" * 64
                for key in (
                    "disclosure_id",
                    "receipt_digest",
                    "release_digest",
                    "output_manifest_digest",
                )
            },
        },
        "release_manifests": {
            r: c["assets"]["manifest.json"]["sha256"] for r, c in locked["components"].items()
        },
        "history": {"events": 24, "payload_max_bytes": 2048},
        "broker": {"events": 2, "payload_max_bytes": 256},
        "images": {
            role: "sha256:" + "a" * 64
            for role in (
                "runtime",
                "workflow",
                "messaging",
                "ray",
                "engine",
                "owner",
                "postgres",
                "temporal",
                "storage",
                "broker",
            )
        },
        "receipt_assurance": "CONFIDENTIALITY_ONLY",
        "release_assurance": "CONFIDENTIALITY_ONLY",
        "frozen_reference_sha256": (
            "16268b514e2d8618113d439052975909dd8642bb3c374c1e6bf53a2d477bac21"
        ),
    }


class InferenceEvidenceTests(unittest.TestCase):
    def test_capture_rejects_oversized_child_output(self):
        from tools.m1_inference import capture

        with self.assertRaisesRegex(ValueError, "M1_EVIDENCE_BOUND"):
            capture([sys.executable, "-c", "print('x'*1024)"], 128)
        self.assertEqual(capture([sys.executable, "-c", "print('ok')"], 128), b"ok\n")
        with self.assertRaisesRegex(ValueError, "M1_EVIDENCE_TIMEOUT"):
            capture([sys.executable, "-c", "import time; time.sleep(30)"], 128, timeout=0.05)

    def test_incomplete_or_stale_evidence_is_rejected(self):
        from tools.m1_inference import validate_report

        mutations = (
            lambda r: r.update(owner_reference_match=False),
            lambda r: r.update(logs_clean=False),
            lambda r: r.update(engine_config_sha256="0" * 64),
            lambda r: r["release_manifests"].update(fabric="0" * 64),
            lambda r: r["history"].update(payload_max_bytes=32769),
            lambda r: r["images"].pop("engine"),
            lambda r: r.update(plaintext=[1, 2]),
            lambda r: r["execution"].update(receipt_digest="not-a-digest"),
        )
        for mutate in mutations:
            value = copy.deepcopy(report())
            mutate(value)
            with self.assertRaisesRegex(ValueError, "M1_INFERENCE_REPORT"):
                validate_report(value, m1_assets.load())

    def test_complete_bounded_evidence_is_accepted(self):
        from tools.m1_inference import validate_report

        value = report()
        self.assertEqual(validate_report(value, m1_assets.load()), value)

    def test_local_and_published_inference_reports_cannot_substitute(self):
        from tools.m1_inference import validate_report

        locked = m1_assets.load()
        published = report()
        local = m1_candidate.LocalCandidate(
            source="a" * 40,
            manifest_sha256="b" * 64,
            components={role: "c" * 64 for role in m1_candidate.FORMATS},
            engine_config_sha256="d" * 64,
            image="kryvola-m1-candidate:" + "a" * 40,
            spec_manifest_sha256="e" * 64,
        )
        value = published | {
            "schema_version": "platform-m1-local-inference-v1",
            "source": local.source,
            "candidate_manifest_sha256": local.manifest_sha256,
            "component_manifests": local.components,
            "engine_config_sha256": local.engine_config_sha256,
        }
        del value["release_manifests"]
        self.assertEqual(validate_report(value, locked, local=local), value)
        for data, context in ((value, None), (published, local)):
            with self.assertRaisesRegex(ValueError, "M1_INFERENCE_REPORT"):
                validate_report(data, locked, local=context)
        with self.assertRaisesRegex(ValueError, "M1_INFERENCE_REPORT"):
            validate_report(value | {"candidate_manifest_sha256": "0" * 64}, locked, local=local)

    def test_missing_local_candidate_does_not_fall_back_to_published_assets(self):
        with (
            TemporaryDirectory() as temporary,
            patch.object(m1_assets, "verify") as published,
            patch.object(m1_candidate, "source_identity", return_value={"source": "a" * 40}),
        ):
            folder = Path(temporary)
            stack = m1.Stack("kryvola-m1-0123456789ab", root=folder, candidate=folder / "missing")
            with self.assertRaisesRegex(ValueError, "role inventory"):
                stack.prepare()
            published.assert_not_called()
            self.assertFalse(stack.owned)

    def test_warm_local_run_rejects_repeated_execution_and_cleans_up(self):
        from tools import m1_dev

        folder = Path("candidate")
        with (
            patch.object(m1_dev.m1, "Stack") as stack_type,
            patch.object(m1_dev, "processes", return_value=[b"same process"]),
            patch.object(m1_dev.inference, "qualify", return_value=report()) as qualify,
        ):
            with self.assertRaisesRegex(ValueError, "M1_LOCAL_REQUEST_REUSED"):
                m1_dev.infer(folder, warm=True)
            self.assertEqual(stack_type.call_args.kwargs["candidate"], folder)
            self.assertEqual(qualify.call_count, 2)
            self.assertNotEqual(
                qualify.call_args_list[0].kwargs["request_id"],
                qualify.call_args_list[1].kwargs["request_id"],
            )
            stack_type.return_value.close.assert_called_once_with()

    def test_logs_reject_credentials_and_private_key_material(self):
        from tools.m1_inference import check_logs

        for raw in (b"Bearer " + b"a" * 64, b"-----BEGIN PRIVATE KEY-----", b"log " + b"b" * 48):
            with self.assertRaisesRegex(ValueError, "M1_INFERENCE_LOG_SECRET"):
                check_logs(raw, [b"b" * 48])
        check_logs(b"runtime ready; workflow completed", [b"b" * 48])

    def test_public_security_wording_is_distinct_from_private_values(self):
        from tools.m1_inference import check_logs

        check_logs(b"Bearer authentication supported; plaintext transport configuration", [])
        for raw in (b'"plaintext": [7, 15]', b"Authorization: Bearer " + b"a" * 64):
            with self.assertRaisesRegex(ValueError, "M1_INFERENCE_LOG_SECRET"):
                check_logs(raw, [])
