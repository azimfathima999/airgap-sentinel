import hashlib
import json
import tempfile
import zipfile
from pathlib import Path

ALLOWED_FILES = {"iocs.json", "rules.yar"}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def disarm_bundle(zip_path: Path, out_dir: Path) -> dict:
    raw_hash = sha256_file(zip_path)
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in zf.infolist():
                name = Path(info.filename).name
                if info.is_dir() or info.filename != name or name not in ALLOWED_FILES:
                    raise ValueError(f"CDR REJECTED entry: {info.filename}")
                zf.extract(info, tmp_path)

        raw_iocs = json.loads((tmp_path / "iocs.json").read_text(encoding="utf-8"))
        clean_iocs = {
            "ips": sorted({x for x in raw_iocs.get("ips", []) if isinstance(x, str)}),
            "domains": sorted({x for x in raw_iocs.get("domains", []) if isinstance(x, str)}),
        }
        (out_dir / "iocs.json").write_text(json.dumps(clean_iocs, indent=2), encoding="utf-8")
        (out_dir / "rules.yar").write_text(
            (tmp_path / "rules.yar").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

    manifest = {
        "raw_bundle_sha256": raw_hash,
        "rebuilt_iocs_sha256": sha256_file(out_dir / "iocs.json"),
        "rebuilt_rules_sha256": sha256_file(out_dir / "rules.yar"),
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest
