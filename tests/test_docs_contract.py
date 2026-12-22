"""Keep the workspace access guide aligned with the Fleet observer template."""

import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_workspace_guide_matches_template():
    guide = (ROOT / "docs/access.md").read_text(encoding="utf-8")
    raw = (ROOT / "infra/platform-connection.json").read_text(encoding="utf-8")
    template = json.loads(raw)
    for name in (*template["Parameters"], *template["Outputs"]):
        assert f"`{name}`" in guide
    granted = set(re.findall(r"/GET(/management/observer/v1/[a-z/]+)", raw))
    documented = set(re.findall(r"`GET (/management/observer/v1/[a-z/]+)`", guide))
    assert granted
    assert documented == granted


def test_documentation_entry_point():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert project["urls"]["Documentation"] in readme
