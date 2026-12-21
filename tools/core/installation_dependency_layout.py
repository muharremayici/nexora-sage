"""One path interpretation for the declared bundled Node installation."""
from __future__ import annotations

from pathlib import Path


def node_dependency_layout(contract, *, root):
    manifest = Path(root) / str(contract.get("package_manifest") or "")
    return {"manifest": manifest,
            "lockfile": manifest.parent / "package-lock.json",
            "marker": Path(root) / str(contract.get("bundled_typescript_marker") or ""),
            "installed_directory": manifest.parent / "node_modules"}
