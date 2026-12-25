"""Session-wide test setup: make the suite independent of the invocation directory.

Settings resolve their paths (taxonomy, reports, traces, cache) against the process
working directory by design, and `make test` runs pytest from the repository root.
Running the same suite from an IDE or from `agent/` used to fail with
FileNotFoundError on 'knowledge/taxonomy.yaml'; this fixture removes that trap so a
contributor's first `pytest` run behaves the same everywhere.
"""
import os
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]  # <repo>/agent/tests/conftest.py


@pytest.fixture(scope="session", autouse=True)
def _run_from_repo_root() -> None:
    os.chdir(REPO_ROOT)
