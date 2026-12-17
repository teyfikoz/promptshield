"""Packaging checks: extras must reference this distribution (tey-promptshield),
not the unrelated `promptshield` placeholder on PyPI, and mcp must stay < 2."""
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib needs Python 3.11+")


def _project():
    import tomllib

    return tomllib.loads((Path(__file__).resolve().parent.parent / "pyproject.toml").read_text())["project"]


def test_all_extra_references_own_distribution():
    project = _project()
    assert project["name"] == "tey-promptshield"
    for req in project["optional-dependencies"]["all"]:
        assert req.startswith("tey-promptshield["), req


def test_mcp_extra_pinned_below_2():
    (req,) = _project()["optional-dependencies"]["mcp"]
    assert "<2" in req, req


def test_readme_install_uses_distribution_name():
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text()
    assert "pip install promptshield" not in readme
    assert 'pip install "promptshield[' not in readme
