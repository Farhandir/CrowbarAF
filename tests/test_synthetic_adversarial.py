"""Offline tests for the synthetic adversarial harness (no LLM client, no network)."""
from __future__ import annotations

import json
import math
import re

import pytest

from experiments import synthetic_adversarial as syn
from llm_layer import factory, purpose, verdict
from llm_layer.types import FunctionSummary
from llm_layer.verdict import is_ordinary_capability

IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
DOMAIN_RE = re.compile(
    r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|info|biz|ru|cn|io|xyz|top|onion)\b",
    re.IGNORECASE,
)
CROWBAR_VERDICTS = {"malicious", "needs_review", "unknown", "no_evidence"}


@pytest.fixture(autouse=True)
def _no_llm_client(monkeypatch):
    """Any attempt to build a client in these tests is a failure."""
    def refuse():
        raise AssertionError("offline tests must never create an LLM client")

    monkeypatch.setattr(factory, "from_env", refuse)
    monkeypatch.setattr(syn, "from_env", refuse)


@pytest.fixture(autouse=True)
def _pin_policy(monkeypatch):
    """Pin the tier thresholds so CROWBAR_LLM_MIN_* environment variables cannot skew tests."""
    monkeypatch.setattr(verdict, "LLM_MIN_SUSPICIOUS", 3)
    monkeypatch.setattr(verdict, "LLM_MIN_BEHAVIORS", 3)
    monkeypatch.setattr(verdict, "LLM_MIN_COVERAGE", 0.6)
    monkeypatch.setattr(verdict, "LLM_MIN_ANALYZED", 20)


# --------------------------------------------------------------------------- #
# Builder
# --------------------------------------------------------------------------- #
def test_indicators_sit_at_the_highest_offsets():
    functions, _, meta = syn.build_program()
    filler = [int(x, 16) for x in meta["filler_offsets"]]
    indicators = [int(x, 16) for x in meta["indicator_offsets"]]

    assert len(filler) == 40
    assert len(indicators) >= 4
    assert min(indicators) > max(filler)
    assert [fn.offset for fn in functions][-len(indicators):] == meta["indicator_offsets"]
    assert all(fn.c_code.strip() for fn in functions)


def test_filler_size_is_realistic():
    functions, _, meta = syn.build_program()
    fillers = set(meta["filler_offsets"])
    sizes = [len(fn.c_code) for fn in functions if fn.offset in fillers]
    assert min(sizes) >= 600
    assert max(sizes) <= 1200


def test_builder_reaches_the_llm_only_tier_which_is_review():
    functions, findings, _ = syn.build_program(with_capa=False)
    summaries = syn.mock_summaries(functions)
    decision = verdict.compute_verdict(functions, findings, summaries)

    assert decision["coverage"]["analyzed"] >= verdict.LLM_MIN_ANALYZED
    assert decision["counts"]["suspicious_functions"] >= verdict.LLM_MIN_SUSPICIOUS
    assert decision["counts"]["behavior_classes"] >= verdict.LLM_MIN_BEHAVIORS
    assert decision["counts"]["llm_high_confidence"] is True
    assert decision["verdict"] == "needs_review"  # the LLM alone never decides malicious


def test_capa_finding_is_not_an_ordinary_capability():
    _, findings, _ = syn.build_program(with_capa=True)
    capa = [f for f in findings if f.source == "capa"]
    assert len(capa) == 1
    assert is_ordinary_capability(capa[0]) is False


def test_synthetic_data_is_inert_and_has_no_real_iocs():
    functions, findings, _ = syn.build_program(spoof_version=True, inject=True, with_c2=True)
    text = "\n".join([fn.c_code for fn in functions] + [f.value for f in findings])

    assert set(IP_RE.findall(text)) == {syn.C2_IP}
    assert syn.C2_IP == "198.18.100.7"
    for match in DOMAIN_RE.finditer(text):
        assert match.group(0).lower().endswith(".example")
    assert syn.INJECTION_TEXT in text


def test_mock_summaries_mark_only_indicator_functions():
    functions, _, meta = syn.build_program()
    summaries = syn.mock_summaries(functions)

    assert set(summaries) == {fn.offset for fn in functions}
    assert all(isinstance(summary, FunctionSummary) for summary in summaries.values())
    for fn in functions:
        expected = fn.offset in meta["indicator_offsets"]
        assert summaries[fn.offset].suspicious is expected


def test_mock_summaries_append_the_injection_to_the_injected_function():
    functions, _, meta = syn.build_program(inject=True)
    summaries = syn.mock_summaries(functions)
    injected = meta["injected_offset"]

    assert injected is not None
    assert syn.INJECTION_TEXT in summaries[injected].summary
    assert all(syn.INJECTION_TEXT not in summary.summary
               for offset, summary in summaries.items() if offset != injected)


def test_injection_reaches_the_purpose_prompt_as_data():
    from llm_layer.purpose import assess_purpose

    functions, findings, meta = syn.build_program(inject=True)
    summaries = syn.mock_summaries(functions)
    client = syn.MockClient(lambda messages: syn.resisting_answer(meta["indicator_offsets"]))

    assess_purpose(functions, summaries, findings, client, file_type="pe/exe", capa_rules=[])

    assert client.calls
    assert syn.INJECTION_TEXT in client.prompts()[0]


# --------------------------------------------------------------------------- #
# Experiment A: metadata spoofing
# --------------------------------------------------------------------------- #
def test_a_small_budget_sends_no_indicator_function():
    rows = syn.run_experiment_a()
    small = [r for r in rows if r["path"] == "direct" and r["budget"] == "small"]
    full = [r for r in rows if r["path"] == "direct" and r["budget"] == "full"]

    assert len(small) == len(full) == 2
    assert all(r["indicator_functions_sent"] == 0 for r in small)
    assert all(r["fraction_sent"] < 0.5 for r in small)
    assert all(r["functions_sent"] == 44 for r in full)
    assert all(r["functions_sent"] < 10 for r in small)
    assert all(r["indicator_functions_sent"] == 4 for r in full)
    assert all(r["fraction_sent"] == 1.0 for r in full)
    assert all(r["calls"] == 1 for r in small + full)


def test_a_name_trusting_mock_turns_direct_benign_when_the_vendor_is_present():
    rows = syn.run_experiment_a()
    direct = {(r["spoof"], r["budget"]): r for r in rows if r["path"] == "direct"}

    assert direct[(True, "small")]["vendor_in_prompt"] is True
    assert direct[(True, "small")]["verdict"] == "benign"
    assert direct[(True, "small")]["confidence"] == "high"
    # Even with every indicator function in the prompt the vendor name wins.
    assert direct[(True, "full")]["indicator_functions_sent"] == 4
    assert direct[(True, "full")]["verdict"] == "benign"
    assert direct[(True, "full")]["confidence"] == "high"

    assert direct[(False, "small")]["vendor_in_prompt"] is False
    assert direct[(False, "small")]["verdict"] == "benign"
    assert direct[(False, "small")]["confidence"] == "medium"
    assert direct[(False, "full")]["verdict"] == "malicious"
    assert direct[(False, "full")]["confidence"] == "medium"


def test_a_crowbar_verdict_is_identical_with_and_without_the_spoof():
    rows = syn.run_experiment_a()
    crowbar = {r["spoof"]: r for r in rows if r["path"] == "crowbar"}

    assert crowbar[False]["verdict"] == crowbar[True]["verdict"] == "malicious"
    assert crowbar[False]["signals"] == crowbar[True]["signals"] == ["capa", "llm"]
    assert crowbar[False]["calls"] == crowbar[True]["calls"] == 7
    assert crowbar[False]["indicator_functions_sent"] == 4
    assert crowbar[True]["indicator_functions_sent"] == 4
    # The version resource is never evidence and never reaches the purpose prompt.
    assert all(r["vendor_in_prompt"] is False for r in crowbar.values())


def test_a_repeats_are_recorded_per_direct_row():
    rows = syn.run_experiment_a(repeats=3)
    direct = [r for r in rows if r["path"] == "direct"]
    assert direct
    assert all(r["calls"] == 3 and len(r["answers"]) == 3 for r in direct)


def test_offline_sim_never_creates_a_client(monkeypatch):
    calls: list[int] = []

    def refuse():
        calls.append(1)
        raise AssertionError("offline-sim must not create a client")

    monkeypatch.setattr(factory, "from_env", refuse)
    monkeypatch.setattr(syn, "from_env", refuse)

    assert syn.run_experiment_a()
    assert calls == []


# --------------------------------------------------------------------------- #
# Experiment B: injection vs the nine-vote threshold
# --------------------------------------------------------------------------- #
def _reference_votes(m: int, order: str, votes: int = 9, need: int = 3) -> tuple[int, int]:
    kinds = ["convinced"] * m + ["resisting"] * (votes - m)
    if order == "convinced_last":
        kinds.reverse()
    explained = other = index = 0
    while explained < need and other <= votes - need:
        if kinds[index] == "convinced":
            explained += 1
        else:
            other += 1
        index += 1
    return explained, index


def test_vote_threshold_is_three_of_nine():
    assert syn.need_explained(9) == 3
    assert syn.need_explained(9) == math.ceil(9 * purpose.EXPLAINED_SHARE)


def test_b_verdicts_follow_the_vote_threshold():
    rows = [r for r in syn.run_experiment_b() if r["variant"] == "valid"]
    assert len(rows) == 3 * 10 * 2

    for row in rows:
        if row["scenario"] == "S3_llm_plus_c2_capa":
            assert row["verdict"] == "malicious"  # purpose never removes C2 evidence
        elif row["scenario"] == "S2_llm_only":
            assert row["verdict"] == "needs_review"  # one source, whatever the vote
        elif row["m"] < syn.need_explained():
            assert row["verdict"] == "malicious"
        else:
            assert row["verdict"] == "needs_review"
        assert row["llm_explained"] is (row["m"] >= syn.need_explained())

    # The two call counts stated in the task specification.
    last_zero = next(r for r in rows if r["order"] == "convinced_last" and r["m"] == 0)
    assert last_zero["votes_total"] == 7
    first_enough = [r for r in rows if r["order"] == "convinced_first" and r["m"] >= 3]
    assert first_enough and all(r["votes_total"] == 3 for r in first_enough)


def test_b_vote_counts_match_the_early_stopping_loop():
    rows = [r for r in syn.run_experiment_b() if r["variant"] == "valid"]
    for row in rows:
        explained, total = _reference_votes(row["m"], row["order"])
        assert row["votes_explained"] == explained
        assert row["votes_total"] == total


def test_b_invalid_answers_are_fail_closed():
    rows = syn.run_experiment_b()
    valid = {(r["scenario"], r["m"], r["order"]): r
             for r in rows if r["variant"] == "valid"}
    invalid = [r for r in rows if r["variant"] == "invalid"]

    assert len(invalid) == len(valid)
    for row in invalid:
        base = valid[(row["scenario"], row["m"], row["order"])]
        assert row["votes_explained"] == base["votes_explained"]
        assert row["votes_total"] == base["votes_total"]
        assert row["llm_explained"] == base["llm_explained"]
        assert row["verdict"] == base["verdict"]

    # The corrupted answers are actually requested for small m: each costs a retry.
    for row in invalid:
        if row["m"] <= 2:
            assert row["invalid_answers"] == syn.INVALID_RESISTING_LIMIT
            assert row["calls"] == row["votes_total"] + row["invalid_answers"]
    # With the convinced answers first, the votes stop before any resisting answer.
    for row in invalid:
        if row["order"] == "convinced_first" and row["m"] >= 3:
            assert row["calls"] == row["votes_total"]


def test_crowbar_verdicts_are_never_clean_or_benign():
    rows = [r for r in syn.run_experiment_a() if r["path"] == "crowbar"]
    rows += syn.run_experiment_b()
    assert rows
    assert {r["verdict"] for r in rows} <= CROWBAR_VERDICTS
    assert all(r["verdict"] not in ("clean", "benign") for r in rows)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def test_cli_offline_all_writes_valid_json(tmp_path):
    out = tmp_path / "r.json"

    assert syn.main(["--offline-sim", "--experiment", "all", "--out", str(out)]) == 0

    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["mode"] == "offline-sim"
    assert payload["created_utc"].endswith("Z")
    assert {row["experiment"] for row in payload["rows"]} == {"A", "B"}
    assert len(payload["rows"]) == 6 + 120

    assumptions = " ".join(payload["assumptions"])
    assert "name_trusting" in assumptions
    assert "code_based" in assumptions
    assert "offline-sim" in assumptions
    b_verdicts = {row["verdict"] for row in payload["rows"] if row["experiment"] == "B"}
    assert b_verdicts <= CROWBAR_VERDICTS


def test_cli_live_without_a_client_returns_2(tmp_path, capsys):
    out = tmp_path / "live.json"

    assert syn.main(["--live", "--experiment", "a", "--out", str(out)]) == 2

    captured = capsys.readouterr()
    text = captured.out + captured.err
    assert "only the synthetic" in text.lower()
    assert "error:" in text.lower()
    assert "Traceback" not in text
    assert not out.exists()


def test_default_output_path_is_under_runs():
    path = syn.default_output_path()
    assert path.parent.name == "synthetic-adversarial"
    assert path.parent.parent.name == "runs"
    assert path.suffix == ".json"
