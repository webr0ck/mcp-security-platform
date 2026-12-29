"""Offline checks for the clean publisher image input."""

import hashlib
import io
import json
import runpy
import tarfile
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[3]
BUILDER = runpy.run_path(str(ROOT / "scripts/build-clean-proxy"))
load_adapter = BUILDER["adapter_files"]


def fixture(path: Path, extra=False, revision=None, drift=False):
    archive = path / "dist/adapter.tar"
    archive.parent.mkdir()
    metadata = {"source_repo": BUILDER["REPOSITORY"], "source_commit": revision or BUILDER["ADAPTER"]}
    entries = {"dark_factory/" + m + ".py": b"test" for m in BUILDER["ADAPTER_FILES"]}
    entries["clean-publish.json"] = json.dumps(metadata).encode()
    if extra:
        entries["extra.py"] = b"test"
    with tarfile.open(archive, "w") as tar:
        for name, data in entries.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    return patch.dict(load_adapter.__globals__, {
        "BUNDLE_SHA256": digest, "source": lambda *_: b"other" if drift else b"test"
    })


def test_adapter(tmp_path):
    with fixture(tmp_path):
        files = load_adapter(tmp_path)
        assert len(files) == 11
        assert "app/services/clean-publish.json" in files
        (tmp_path / "dist/adapter.tar").write_bytes(b"changed")
        with pytest.raises(ValueError, match="digest"):
            load_adapter(tmp_path)


@pytest.mark.parametrize("kwargs", [{"extra": True}, {"revision": "a" * 40}, {"drift": True}])
def test_reject_unexpected_input(tmp_path, kwargs):
    with fixture(tmp_path, **kwargs), pytest.raises(ValueError):
        load_adapter(tmp_path)
