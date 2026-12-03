import pytest


@pytest.fixture(autouse=True)
def _llm_traces_in_tmp(tmp_path, monkeypatch):
    """Pipeline tests must not write LLM traces into the repository's runs/ directory."""
    monkeypatch.setenv("CROWBAR_LLM_TRACE_DIR", str(tmp_path / "traces"))
