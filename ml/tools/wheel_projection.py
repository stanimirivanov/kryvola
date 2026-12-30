"""Verify current installed package bytes against the checked-out ML inputs."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


def staged_files():
    files = {}
    for folder, prefix in (
        (ROOT / "src/kryvola_ml", "kryvola_ml"),
        (ROOT / "fixtures/fhe-q1", "kryvola_ml/_fixtures/fhe-q1"),
    ):
        for path in folder.rglob("*"):
            relative = path.relative_to(folder)
            if path.is_symlink():
                raise ValueError("WHEEL_PROJECTION_SYMLINK")
            if path.is_dir() or "__pycache__" in relative.parts:
                continue
            name = f"{prefix}/{relative.as_posix()}"
            if name in files or not path.is_file():
                raise ValueError("WHEEL_PROJECTION_SOURCE")
            files[name] = path
    return files


def projection(wheel):
    try:
        expected = json.loads(
            subprocess.check_output(
                [sys.executable, ROOT.parent / "tools/contracts.py", "--identity", "ml"],
                timeout=30,
            )
        )
    except subprocess.CalledProcessError as error:
        raise ValueError("WHEEL_PROJECTION_STAGE") from error

    staged = staged_files()
    with ZipFile(wheel) as archive:
        names = archive.namelist()
        filename = wheel.name.split("-")
        if len(filename) < 2 or filename[0] != "kryvola_ml":
            raise ValueError("WHEEL_PROJECTION_NAME")
        metadata = {
            f"kryvola_ml-{filename[1]}.dist-info/{suffix}"
            for suffix in ("METADATA", "WHEEL", "RECORD", "licenses/LICENSE")
        }
        if len(names) != len(set(names)) or set(names) != staged.keys() | metadata:
            raise ValueError("WHEEL_PROJECTION_INVENTORY")
        for name, path in staged.items():
            entry = archive.getinfo(name)
            if entry.file_size != path.stat().st_size or archive.read(entry) != path.read_bytes():
                raise ValueError("WHEEL_PROJECTION_CONTENT")

        generated = archive.read("kryvola_ml/_spec/manifest.json")
        native = archive.read("kryvola_ml/_wire/manifest.json")
        identity = {
            "schema_version": "kryvola-projection-v1",
            "contract_version": json.loads(generated)["contract_version"],
            "manifest_sha256": hashlib.sha256(generated).hexdigest(),
            "native_manifest_sha256": hashlib.sha256(native).hexdigest(),
        }
        if identity != expected:
            raise ValueError("WHEEL_PROJECTION_IDENTITY")
        return identity
