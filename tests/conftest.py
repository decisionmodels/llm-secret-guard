import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from llm_secret_guard import proxy  # noqa: E402


@pytest.fixture
def conf(tmp_path, monkeypatch):
    """Private config dir for one test (salt, log, cache, allow list, model)."""
    d = tmp_path / "home"
    monkeypatch.setattr(proxy, "CONF_DIR", str(d))
    return d
