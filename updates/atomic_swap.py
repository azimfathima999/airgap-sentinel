import json
from pathlib import Path


def activate_version(version_dir: Path, pointer_path: Path = Path("active_version.json")) -> dict:
    if not (version_dir / "manifest.json").exists():
        raise FileNotFoundError("Missing manifest.json")
    prev = None
    if pointer_path.exists():
        prev = json.loads(pointer_path.read_text(encoding="utf-8")).get("current")
    state = {"current": str(version_dir), "previous": prev}
    tmp = pointer_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    tmp.replace(pointer_path)
    return state


def rollback(pointer_path: Path = Path("active_version.json")) -> dict:
    state = json.loads(pointer_path.read_text(encoding="utf-8"))
    previous = state.get("previous")
    if not previous:
        raise RuntimeError("No previous version to roll back to")
    return activate_version(Path(previous), pointer_path=pointer_path)
