"""plugin.json must satisfy the Binary Ninja extension repository rules."""

from __future__ import annotations

import json
import os
import re

import pytest

from call_paths import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binja", "plugin", "extension")
PLATFORMS = ["Darwin", "Linux", "Windows"]


@pytest.fixture(scope="module")
def manifest() -> dict:
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8", newline="") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, f"missing key {key}"
        value = manifest[key]
        assert isinstance(value, kind) and not isinstance(value, bool), f"{key} has type {type(value).__name__}"
    assert set(manifest) == set(REQUIRED), "unexpected keys in plugin.json"


def test_metadata_version(manifest):
    assert manifest["pluginmetadataversion"] == 2


def test_api(manifest):
    assert manifest["api"] == ["python3"]


def test_types(manifest):
    types = manifest["type"]
    assert types and set(types) <= ALLOWED_TYPES
    assert len(types) == len(set(types)) and all(isinstance(item, str) for item in types)
    assert types == ["helper"]


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.fullmatch(version)
    assert version == "1.0.2" == __version__


def test_name(manifest):
    name = manifest["name"]
    assert name == "Call Paths"
    assert 1 <= len(name) <= 64 and name.strip() == name
    for word in FORBIDDEN_NAME_WORDS:
        assert word not in name.lower(), f"name must not contain {word!r}"


def test_descriptions(manifest):
    description = manifest["description"]
    assert description == "Finds bounded call paths between functions"
    assert 0 < len(description) <= 50 and "\n" not in description


def test_longdescription_is_shown_instead_of_the_readme(manifest):
    """100+ characters: the Extension Manager shows it, so README.md's relative links never appear there."""
    from call_paths.plugin import COMMANDS

    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000
    assert "## Features" in long and "## Usage" in long
    assert "`Plugins > Call Paths`" in long and "`Settings > Call Paths`" in long
    for _, name, _, _, _ in COMMANDS:
        assert name.split("\\", 1)[1] in long, name
    for target in re.findall(r"\]\(([^)]*)\)", long):
        assert target.startswith("https://"), target  # relative links do not work in the Extension Manager
    plain = long.lower().replace("breadth-first", "").replace("depth-first", "")  # algorithm names
    claims = set(re.findall(r"[a-z]+", plain)) & {"first", "only", "best", "better", "faster", "fastest"}
    assert not claims, claims  # no superiority claims
    assert "\r" not in long and long == long.strip()


def test_platforms_and_install_instructions(manifest):
    assert manifest["platforms"] == PLATFORMS
    instructions = manifest["installinstructions"]
    assert sorted(instructions) == PLATFORMS
    assert all(isinstance(text, str) and text.strip() for text in instructions.values())
    for text in instructions.values():
        assert text == "Install via the Extension Manager (Plugins > Manage Extensions)."


def test_license_matches_license_file(manifest):
    license_info = manifest["license"]
    assert set(license_info) == {"name", "text"} and license_info["name"] == "MIT"
    on_disk = _read("LICENSE")
    assert "\r" not in on_disk
    assert license_info["text"] == on_disk
    assert on_disk.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted")
    assert on_disk.rstrip("\n").endswith("OTHER DEALINGS IN THE\nSOFTWARE.")


def test_author_dependencies_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["dependencies"] == {}
    minimum = manifest["minimumbinaryninjaversion"]
    assert isinstance(minimum, int) and not isinstance(minimum, bool)
    assert minimum == 10601
    assert not os.path.exists(os.path.join(ROOT, "requirements.txt"))


def test_manifest_file_encoding():
    raw = _read("plugin.json")
    assert not raw.startswith("\ufeff") and raw.endswith("\n") and "\r" not in raw
    json.loads(raw)


def test_repository_layout():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", ".gitignore", "pyproject.toml"):
        assert os.path.isfile(os.path.join(ROOT, name)), name
    for name in ("__init__.py", "plugin.py", "bn_adapter.py", "core/__init__.py", "core/graph.py",
                 "core/algorithms.py", "core/matching.py", "core/exporters.py"):
        assert os.path.isfile(os.path.join(ROOT, "call_paths", name)), name
    assert os.path.isfile(os.path.join(ROOT, "tests", "fake_binaryninja", "binaryninja", "__init__.py"))


def test_gitignore_entries():
    entries = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage",
            "htmlcov/"} <= entries


def test_gitattributes_forces_lf():
    with open(os.path.join(ROOT, ".gitattributes"), "rb") as handle:
        assert handle.read() == b"* text=auto eol=lf\n"


def test_pytest_configuration():
    text = _read("pyproject.toml")
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text


def test_coverage_configuration():
    text = _read("pyproject.toml")
    assert "[tool.coverage.run]" in text and "branch = true" in text
    assert 'include = ["call_paths/core/*"]' in text
    assert "fail_under = 90" in text  # without it the CI coverage step enforces nothing


def test_ci_matrix_and_release_workflow():
    ci = _read(os.path.join(".github", "workflows", "ci.yml"))
    for runner in ("ubuntu-latest", "windows-latest"):
        assert runner in ci, runner
    assert "macos" not in ci  # macOS runners are scarce; jobs get cancelled
    for version in ("3.10", "3.11", "3.12", "3.13"):
        assert f'"{version}"' in ci, version
    assert "fail-fast: false" in ci
    assert "Vector35/plugin_actions@v1" in _read(os.path.join(".github", "workflows", "release.yml"))


def test_readme_mentions_every_command_and_no_unbacked_claims():
    from call_paths.plugin import COMMANDS

    readme = _read("README.md")
    for _, name, _, _, _ in COMMANDS:
        label = name.split("\\", 1)[1]
        assert label in readme, label
        assert f"Plugins > Call Paths > {label}" in readme, label
    for image in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", readme):
        assert image.startswith("https://"), image


def test_readme_documents_every_setting():
    from call_paths.plugin import SETTINGS

    readme = _read("README.md")
    for key, properties in SETTINGS:
        assert f"`{key}`" in readme, key
        assert properties["title"] in readme, properties["title"]


def test_readme_has_no_attribution_wording():
    readme = _read("README.md").lower()
    for phrase in ("co-authored" + "-by", "generated " + "with", "anthro" + "pic", "clau" + "de"):
        assert phrase not in readme, phrase


PRIOR_ART = (
    ("IDA Pro", "Hex-Rays", "commercial"),
    ("alleycat", "devttys0", "MIT"),
    ("codepaths", "epinna", "GPL-3.0"),
    ("JARVIS", "carlosgprado", "no license stated"),
    ("Mole", "Cyber-Defence Campus", "Apache-2.0"),
    ("Binja-nxg", "Heersin", "MIT"),
    ("Callgraph", "Josh Watson and Jordan Wiens", "MIT"),
    ("Calltree", "Eric Biazo", "MIT"),
    ("Ariadne", "Mark Griffin", "MIT"),
    ("BNCallGraph", "borzacchiello", "no license stated"),
    ("NetworkX", "NetworkX Developers", "BSD-3-Clause"),
)


def _section(readme: str, heading: str) -> str:
    start = readme.index(f"\n## {heading}\n")
    end = readme.find("\n## ", start + 1)
    return readme[start:end if end != -1 else len(readme)]


def test_readme_credits_prior_art_humbly():
    readme = _read("README.md")
    section = " ".join(_section(readme, "Prior art").split())
    for name, author, license_name in PRIOR_ART:
        assert f"[{name}]" in section, name
        assert author in section and license_name in section, name
    for phrase in (
        "No code from these projects is used; this implementation follows the public descriptions of these "
        "algorithms and the public Binary Ninja API documentation.",
        "not affiliated with or endorsed by",
        "Sincere thanks to their authors",
        "Yen", "Tarjan",
    ):
        assert phrase in section, phrase
    assert readme.index("\n## Prior art\n") < readme.index("\n## Development\n")
    for target in re.findall(r"\]\(([^)]+)\)", section):
        assert target.startswith("https://"), target


def test_readme_makes_no_superiority_claims():
    readme = " ".join(_read("README.md").lower().split())
    for phrase in ("first tool", "first plugin", "first extension", "only tool", "only plugin", "only extension",
                   "the best", "better than", "faster than", "superior", "unlike other", "state of the art"):
        assert phrase not in readme, phrase


def test_readme_license_section():
    readme = _read("README.md")
    section = _section(readme, "License")
    assert "no third-party code or data" in section
    assert readme.rstrip("\n").endswith("MIT, see [LICENSE](LICENSE).")
