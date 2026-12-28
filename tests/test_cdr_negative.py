import json
import zipfile
from pathlib import Path
import pytest

from updates.atomic_swap import activate_version, rollback
from updates.cdr_stage import disarm_bundle


def test_cdr_strips_extra_fields_and_writes_dual_hash_manifest(tmp_path: Path):
    bundle = tmp_path / "valid.zip"
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("iocs.json", json.dumps({"ips": ["1.2.3.4"], "evil_extra": "drop_me"}))
        zf.writestr("rules.yar", "rule Demo { condition: true }")

    out_dir = tmp_path / "v1"
    manifest = disarm_bundle(bundle, out_dir)

    clean_iocs = json.loads((out_dir / "iocs.json").read_text(encoding="utf-8"))
    assert clean_iocs == {"ips": ["1.2.3.4"], "domains": []}
    assert manifest["raw_bundle_sha256"]
    assert manifest["rebuilt_iocs_sha256"] != manifest["raw_bundle_sha256"]
    assert manifest["rebuilt_rules_sha256"]


def test_cdr_rejects_zip_slip(tmp_path: Path):
    bundle = tmp_path / "zipslip.zip"
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("../evil.py", "print('pwned')")

    with pytest.raises(ValueError, match="CDR REJECTED"):
        disarm_bundle(bundle, tmp_path / "bad")


def test_atomic_swap_and_rollback(tmp_path: Path):
    pointer = tmp_path / "active_version.json"
    for name in ("v1", "v2"):
        d = tmp_path / name
        d.mkdir()
        (d / "manifest.json").write_text("{}", encoding="utf-8")

    activate_version(tmp_path / "v1", pointer_path=pointer)
    activate_version(tmp_path / "v2", pointer_path=pointer)
    assert json.loads(pointer.read_text(encoding="utf-8"))["current"].endswith("v2")

    rolled = rollback(pointer_path=pointer)
    assert rolled["current"].endswith("v1")
