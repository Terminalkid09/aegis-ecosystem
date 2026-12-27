"""SBOM generator: pinned direct requirements plus transitive closure."""
from importlib import metadata

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from scripts import generate_sbom


def test_requirement_parsing_skips_options_and_records_pins():
    requirements = generate_sbom._requirement_lines(
        "# comment\nreportlab==4.2.0\nuvicorn[standard]==0.54.0\n-r other.txt\n\n"
    )
    assert [canonicalize_name(req.name) for req in requirements] == ["reportlab", "uvicorn"]
    assert generate_sbom._direct_pins(requirements) == {
        "reportlab": "4.2.0",
        "uvicorn": "0.54.0",
    }


def test_closure_includes_transitive_dependencies_and_edges():
    requirements = generate_sbom._requirement_lines("reportlab==4.2.0\n")
    versions = {
        "reportlab": "4.2.0",
        "pillow": "13.0.0",
        "charset-normalizer": "3.4.4",
    }
    requires = {
        "reportlab": ["pillow>=9.0.0", "charset-normalizer"],
        "pillow": None,
        "charset-normalizer": None,
    }
    graph = generate_sbom.resolve_components(
        requirements,
        version_of=versions.__getitem__,
        requires_of=requires.get,
    )
    assert graph["direct"] == ["reportlab"]
    assert list(graph["components"]) == ["reportlab", "pillow", "charset-normalizer"]
    assert graph["components"]["pillow"]["version"] == "13.0.0"
    assert graph["dependencies"]["reportlab"] == ["charset-normalizer", "pillow"]
    assert graph["dependencies"]["pillow"] == []


def test_closure_honours_environment_markers_and_requested_extras():
    requirements = [Requirement("uvicorn[standard]==0.54.0")]
    versions = {
        "uvicorn": "0.54.0",
        "httptools": "0.8.0",
        "uvloop": "0.22.1",
        "pyyaml": "6.0.4",
        "click": "8.1.7",
    }
    requires = {
        "uvicorn": [
            "click>=7",
            "httptools>=0.8.0; extra == 'standard'",
            "uvloop>=0.15.1; (sys_platform != 'win32') and extra == 'standard'",
            "pyyaml>=5.1; extra == 'standard'",
            "colorama; (sys_platform == 'win32') and extra == 'standard'",
        ],
        "httptools": None,
        "uvloop": None,
        "pyyaml": None,
        "click": None,
        "colorama": None,
    }
    linux_versions = {**versions, "colorama": "0.4.6"}
    linux = generate_sbom.resolve_components(
        requirements,
        version_of=linux_versions.__getitem__,
        requires_of=requires.get,
        environment={"sys_platform": "linux", "platform_system": "Linux"},
    )
    assert set(linux["components"]) == {"uvicorn", "click", "httptools", "uvloop", "pyyaml"}

    windows_versions = {**versions, "colorama": "0.4.6"}
    windows = generate_sbom.resolve_components(
        requirements,
        version_of=windows_versions.__getitem__,
        requires_of=requires.get,
        environment={"sys_platform": "win32", "platform_system": "Windows"},
    )
    assert set(windows["components"]) == {"uvicorn", "click", "httptools", "pyyaml", "colorama"}
    assert "uvloop" not in windows["components"]


def test_closure_handles_cycles_and_duplicate_references():
    requirements = generate_sbom._requirement_lines("alpha==1.0\nalpha==1.0\n")
    versions = {"alpha": "1.0", "beta": "2.0"}
    requires = {"alpha": ["beta>=2"], "beta": ["alpha>=1"]}
    graph = generate_sbom.resolve_components(
        requirements,
        version_of=versions.__getitem__,
        requires_of=requires.get,
    )
    assert graph["direct"] == ["alpha"]
    assert set(graph["components"]) == {"alpha", "beta"}
    assert graph["dependencies"] == {"alpha": ["beta"], "beta": ["alpha"]}


def test_missing_transitive_metadata_is_reported_not_silently_dropped():
    requirements = [Requirement("reportlab==4.2.0")]

    def version_of(name):
        if name == "reportlab":
            return "4.2.0"
        raise metadata.PackageNotFoundError(name)

    def requires_of(name):
        if name == "reportlab":
            return ["pillow>=9.0.0"]
        raise metadata.PackageNotFoundError(name)

    graph = generate_sbom.resolve_components(
        requirements,
        version_of=version_of,
        requires_of=requires_of,
    )
    assert "pillow" not in graph["components"]
    assert "pillow" in graph["unresolved_metadata"]
    assert graph["unresolved_metadata"] == ["pillow"]


def test_direct_pin_is_used_when_direct_distribution_metadata_is_missing():
    requirements = [Requirement("reportlab==4.2.0")]

    def version_of(name):
        if name == "pillow":
            return "13.0.0"
        raise metadata.PackageNotFoundError(name)

    graph = generate_sbom.resolve_components(
        requirements,
        version_of=version_of,
        requires_of={"reportlab": ["pillow>=9.0.0"], "pillow": None}.get,
    )
    assert graph["components"]["reportlab"]["version"] == "4.2.0"
    assert graph["components"]["pillow"]["version"] == "13.0.0"


def test_real_requirements_closure_contains_reportlab_pillow_dependency():
    requirements = generate_sbom._requirement_lines(
        (generate_sbom.ROOT / "requirements.txt").read_text(encoding="utf-8")
    )
    graph = generate_sbom.resolve_components(requirements)
    assert "reportlab" in graph["components"]
    assert "pillow" in graph["components"]
    assert "pillow" in graph["dependencies"]["reportlab"]
