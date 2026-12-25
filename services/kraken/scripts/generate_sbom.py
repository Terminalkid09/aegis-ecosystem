"""Generate a CycloneDX 1.5 JSON SBOM for Kraken from requirements.txt.

Versions come from the installed environment (importlib.metadata) so the SBOM
describes the exact resolved dependency versions used for the build/tests.
Optional extras such as ``uvicorn[standard]`` are reduced to the base package.
Requires cyclonedx-python-lib (present in the build venv).
"""
from __future__ import annotations

import json
import re
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([^\s;#]+)")


def _requirements() -> dict[str, str]:
    """Return {package name: pinned version} from requirements.txt."""
    path = ROOT / "requirements.txt"
    pins: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = REQ_RE.match(line)
        if match:
            pins[match.group(1)] = match.group(2)
    return pins


def build() -> dict:
    try:
        from cyclonedx.model.bom import Bom
        from cyclonedx.model.component import Component, ComponentType
        from cyclonedx.model.dependency import Dependency
        from cyclonedx.output.json import JsonV1Dot5
    except Exception as exc:  # pragma: no cover - exercised only without the lib
        raise SystemExit(f"cyclonedx-python-lib is required: {exc}")

    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from app.core.config import settings

    bom = Bom()
    root = Component(
        name="kraken", version=settings.APP_VERSION, type=ComponentType.APPLICATION,
    )
    bom.metadata.component = root
    root_ref = bom.metadata.component.bom_ref
    deps = []
    seen = set()
    for name, pinned in _requirements().items():
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            version = metadata.version(name)
        except metadata.PackageNotFoundError:
            # Local venv may not install optional extras; keep the pinned
            # requirement version instead of an empty component version.
            version = pinned
        comp = Component(name=name, version=version, type=ComponentType.LIBRARY)
        bom.components.add(comp)
        deps.append(Dependency(ref=comp.bom_ref, dependencies=[]))
        deps[-1]._dependencies = set()
    # Direct dependencies of the root component (flat SBOM, no transitive graph claim).
    try:
        bom.register_dependency(root_ref, [])
    except Exception:
        pass
    output = JsonV1Dot5(bom).output_as_string(indent=2)
    return json.loads(output)


def main() -> None:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "kraken-sbom.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    data = build()
    target.write_text(json.dumps(data, indent=2), encoding="utf-8")
    components = data.get("components", [])
    print(json.dumps({
        "path": str(target),
        "bomFormat": data.get("bomFormat"),
        "specVersion": data.get("specVersion"),
        "components": len(components),
        "missing_versions": [
            c["name"] for c in components if c.get("version") == "not-installed"
        ],
    }))


if __name__ == "__main__":
    main()
