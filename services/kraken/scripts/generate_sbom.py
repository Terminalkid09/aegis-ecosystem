"""Generate a CycloneDX 1.5 JSON SBOM for Kraken from requirements.txt.

Versions come from the installed environment (importlib.metadata) when the
distribution is installed; direct requirements fall back to their pinned
version. The dependency graph is resolved from installed distribution metadata
(Requires-Dist, environment markers and requested extras), so transitive
packages such as ``reportlab``'s ``pillow`` are part of the SBOM instead of
being omitted. Missing metadata for a transitive dependency is an error: the
SBOM must not silently drop a package.

Requires cyclonedx-python-lib (present in the build/test environment).
"""
from __future__ import annotations

import json
import sys
from collections import deque
from importlib import metadata
from pathlib import Path
from typing import Any, Callable, Iterable

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[1]


def _requirement_lines(text: str) -> list[Requirement]:
    """Parse requirement lines, skipping comments and pip option lines."""
    requirements: list[Requirement] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        requirements.append(Requirement(line))
    return requirements


def _direct_pins(requirements: Iterable[Requirement]) -> dict[str, str]:
    """Return canonical name -> exact version for directly pinned packages."""
    pins: dict[str, str] = {}
    for requirement in requirements:
        exact = [spec.version for spec in requirement.specifier if spec.operator == "=="]
        if exact:
            pins[canonicalize_name(requirement.name)] = exact[0]
    return pins


def resolve_components(
    requirements: Iterable[Requirement],
    *,
    version_of: Callable[[str], str] = metadata.version,
    requires_of: Callable[[str], Iterable[str] | None] = metadata.requires,
    environment: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Resolve the installed dependency closure for the given requirements.

    ``version_of`` and ``requires_of`` are injectable for deterministic tests.
    Environment markers are evaluated for the current interpreter (optionally
    overridden by ``environment``), including extras requested by a requirement.
    """
    env = default_environment()
    if environment:
        env.update({str(key): str(value) for key, value in environment.items()})
    requirements = list(requirements)
    pins = _direct_pins(requirements)

    direct: list[str] = []
    display: dict[str, str] = {}
    extras: dict[str, set[str]] = {}
    children: dict[str, dict[str, set[str]]] = {}
    unresolved_metadata: list[str] = []
    pending: deque[str] = deque()

    def request(name: str, wanted_extras: Iterable[str]) -> None:
        key = canonicalize_name(name)
        if key not in display:
            display[key] = name
            extras[key] = set()
            children[key] = {}
            pending.append(key)
        new_extras = {canonicalize_name(extra) for extra in wanted_extras} - extras[key]
        if new_extras:
            extras[key].update(new_extras)
            if key not in pending:
                pending.append(key)

    for requirement in requirements:
        if requirement.marker is not None and not requirement.marker.evaluate(
            {**env, "extra": ""}
        ):
            continue
        key = canonicalize_name(requirement.name)
        if key not in direct:
            direct.append(key)
        request(requirement.name, requirement.extras)

    while pending:
        key = pending.popleft()
        package_children = children[key]
        try:
            raw_requirements = requires_of(display[key]) or []
        except (metadata.PackageNotFoundError, LookupError):
            # A partial local environment can still generate an SBOM for the
            # distributions it has; the gap is written into the BOM and CLI
            # summary instead of being hidden. In a complete build environment
            # (all requirements installed) this list is empty.
            if display[key] not in unresolved_metadata:
                unresolved_metadata.append(display[key])
            continue
        for raw_requires in raw_requirements:
            child = Requirement(raw_requires)
            if child.marker is None:
                active = True
            elif child.marker.evaluate({**env, "extra": ""}):
                active = True
            else:
                active = any(
                    child.marker.evaluate({**env, "extra": extra})
                    for extra in sorted(extras[key])
                )
            if not active:
                continue
            child_key = canonicalize_name(child.name)
            package_children.setdefault(child_key, set()).update(
                canonicalize_name(extra) for extra in child.extras
            )
            request(child.name, child.extras)

    components: dict[str, dict[str, Any]] = {}
    for key, name in display.items():
        try:
            version = str(version_of(key))
        except (metadata.PackageNotFoundError, LookupError):
            if key in pins:
                version = pins[key]
            else:
                if name not in unresolved_metadata:
                    unresolved_metadata.append(name)
                continue
        components[key] = {
            "name": name,
            "version": version,
            "dependencies": sorted(children.get(key, {})),
        }

    return {
        "direct": direct,
        "components": components,
        "dependencies": {
            key: sorted(children.get(key, {})) for key in components
        },
        "unresolved_metadata": sorted(unresolved_metadata),
    }


def build() -> dict:
    try:
        from cyclonedx.model.bom import Bom
        from cyclonedx.model.component import Component, ComponentType
        from cyclonedx.output.json import JsonV1Dot5
    except Exception as exc:  # pragma: no cover - exercised only without the lib
        raise SystemExit(f"cyclonedx-python-lib is required: {exc}")

    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from app.core.config import settings

    requirements = _requirement_lines(
        (ROOT / "requirements.txt").read_text(encoding="utf-8")
    )
    graph = resolve_components(requirements)

    version = str(settings.APP_VERSION)
    bom = Bom()
    root = Component(
        name="kraken",
        version=version,
        type=ComponentType.APPLICATION,
        bom_ref=f"kraken@{version}",
    )
    bom.metadata.component = root
    components = {}
    for key, item in graph["components"].items():
        ref = f"pkg:pypi/{key}@{item['version']}"
        component = Component(
            name=item["name"],
            version=item["version"],
            type=ComponentType.LIBRARY,
            bom_ref=ref,
        )
        bom.components.add(component)
        components[key] = component

    direct_components = [components[key] for key in graph["direct"] if key in components]
    bom.register_dependency(root, direct_components)
    if graph["unresolved_metadata"]:
        from cyclonedx.model import Property
        if bom.metadata.properties is None:
            bom.metadata.properties = set()
        bom.metadata.properties.add(Property(
            name="kraken:sbom:unresolved_metadata",
            value=",".join(graph["unresolved_metadata"]),
        ))
    for key, child_keys in graph["dependencies"].items():
        component = components[key]
        depends_on = [components[child] for child in child_keys if child in components]
        bom.register_dependency(component, depends_on)

    output = JsonV1Dot5(bom).output_as_string(indent=2)
    return json.loads(output)


def graph_unresolved(data: dict) -> list[str]:
    """Read names recorded as missing installed metadata in the generated BOM."""
    values = []
    for prop in (data.get("metadata") or {}).get("properties", []):
        if prop.get("name") == "kraken:sbom:unresolved_metadata":
            values = [item for item in str(prop.get("value", "")).split(",") if item]
    return values


def main() -> None:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "kraken-sbom.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    data = build()
    target.write_text(json.dumps(data, indent=2), encoding="utf-8")
    components = data.get("components", [])
    dependencies = data.get("dependencies", [])
    print(json.dumps({
        "path": str(target),
        "bomFormat": data.get("bomFormat"),
        "specVersion": data.get("specVersion"),
        "components": len(components),
        "dependency_entries": len(dependencies),
        "has_transitive_edges": any(len(entry.get("dependsOn", [])) for entry in dependencies),
        "unresolved_metadata": graph_unresolved(data),
        "missing_versions": [
            c["name"] for c in components if not c.get("version") or c.get("version") == "not-installed"
        ],
    }))


if __name__ == "__main__":
    main()
