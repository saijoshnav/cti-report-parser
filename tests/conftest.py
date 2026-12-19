from pathlib import Path

import pytest

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _allow_documentation_ip_ranges(monkeypatch):
    monkeypatch.setenv("CTIPARSE_ALLOW_TEST_NETS", "1")


@pytest.fixture
def report_text() -> str:
    return (FIX / "sample_report.md").read_text()
