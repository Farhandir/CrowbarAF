"""Analyst-facing structure of report.py: why the verdict, what to check first."""
from __future__ import annotations

import json

import report

DOMAIN_URL = "https://www.gnu.org/software/coreutils/"
IP_URL = "http://198.18.100.7/gate.php"
C2_URL = "https://evil.example.net/a"


def _state(verdict=None, functions=None, findings=None):
    st = {
        "sample": {"sha256": "abc", "file_type": "ELF", "arch": "x86-64",
                   "packer": "none", "route": "native"},
        "findings": findings or [],
        "source_code": functions or [],
        "extracted_strings": [],
    }
    if verdict is not None:
        st["verdict"] = verdict
    return st


def _url_dependent_verdict():
    return {
        "verdict": "needs_review",
        "reasons": [f"domain URL {DOMAIN_URL} counted as medium evidence"],
        "unknown_reasons": [],
        "next_actions": ["confirm whether the domain URL is a C2 endpoint"],
        "coverage": {"total": 5, "decompiled": 5, "analyzed": 5, "failed": 0,
                     "skipped": 0, "ratio": 1.0, "min_required": 0.8},
        "counts": {"signals": ["capa", "url"], "url_like": 2, "url_dependent": True,
                   "suspicious_functions": 0, "fail_closed": 0,
                   "unverified_critical": 0, "c2_like": 0},
        "critical_findings": [
            {"id": "f1", "source": "floss", "kind": "url",
             "value": DOMAIN_URL, "address": "0x10", "tier": "url"},
        ],
        "medium_findings": [],
        "unverified_findings": [],
    }


def test_url_dependent_review_first_in_build_markdown_and_html():
    rep = report.build(_state(verdict=_url_dependent_verdict()))
    review = rep["analyst_summary"]["review_first"]
    assert review
    assert "URL-dependent" in review[0]
    assert "2 domain URL(s)" in review[0]

    assert "URL-dependent" in report.render_markdown(rep)
    assert "URL-dependent" in report.render_html(rep)


def test_url_evidence_medium_line_when_not_url_dependent():
    verdict = _url_dependent_verdict()
    verdict["counts"]["url_dependent"] = False
    rep = report.build(_state(verdict=verdict))
    assert rep["analyst_summary"]["review_first"][0] == (
        "2 domain URL(s) counted as medium evidence; see the C2/URL table.")


def test_verdict_evidence_rows_and_strengths():
    verdict = _url_dependent_verdict()
    verdict["counts"]["suspicious_functions"] = 2
    verdict["critical_findings"] = [
        {"id": "f1", "source": "yara", "kind": "rule", "value": "TestRule",
         "address": "0x1", "tier": "high"},
        {"id": "f2", "source": "floss", "kind": "url", "value": IP_URL,
         "address": "", "tier": "c2_like"},
        {"id": "f3", "source": "floss", "kind": "url", "value": DOMAIN_URL,
         "address": "", "tier": "url"},
    ]
    verdict["medium_findings"] = [
        {"id": "f4", "source": "capa", "kind": "behavior", "value": "inject code",
         "address": "", "tier": "medium"},
    ]
    verdict["unverified_findings"] = [
        {"id": "f5", "source": "floss", "kind": "url", "value": "http://ghost.example/b",
         "address": "", "tier": "unverified"},
    ]
    rep = report.build(_state(verdict=verdict))

    pairs = [(r["signal"], r["strength"]) for r in rep["verdict_evidence"]]
    assert pairs == [
        ("yara", "strong"),
        ("c2", "strong"),
        ("url", "medium"),
        ("capa", "medium"),
        ("unverified", "not evidence"),
        ("llm", "strong"),
    ]
    llm_row = rep["verdict_evidence"][-1]
    assert llm_row["value"] == "2 suspicious function(s)"
    assert all(len(r["value"]) <= 160 for r in rep["verdict_evidence"])
    # Values are defanged in the evidence table.
    c2_row = rep["verdict_evidence"][1]
    assert c2_row["value"] == "hxxp://198.18.100[.]7/gate.php"
    assert "http://" not in c2_row["value"]


def test_no_llm_evidence_row_without_suspicious_functions():
    rep = report.build(_state(verdict=_url_dependent_verdict()))
    assert all(r["signal"] != "llm" for r in rep["verdict_evidence"])


def test_c2_weight_uses_raw_token_before_defanging():
    rep = report.build(_state(findings=[
        {"source": "floss", "kind": "url", "value": IP_URL},
        {"source": "floss", "kind": "url", "value": C2_URL},
    ]))
    weights = {c["token"]: c["weight"]
               for c in rep["verdict"]["c2_review"]["candidates"]}
    assert weights["hxxp://198.18.100[.]7/gate.php"] == "strong (IP)"
    assert weights["hxxps://evil.example[.]net/a"] == "medium (domain URL)"
    assert IP_URL not in weights


def _trace():
    return {"functions": [
        {"offset": "0x2", "status": "analyzed", "suspicious": True,
         "fail_closed": False, "summary": "", "claims": []},
        {"offset": "0x4", "status": "analyzed", "suspicious": None,
         "fail_closed": True, "summary": "", "claims": []},
        {"offset": "0x5", "status": "analyzed", "suspicious": None,
         "fail_closed": False, "summary": "", "claims": []},
        {"offset": "0x1", "status": "analyzed", "suspicious": False,
         "fail_closed": False, "summary": "", "claims": []},
        {"offset": "0x3", "status": "skipped", "suspicious": None,
         "fail_closed": None, "summary": "", "claims": []},
    ]}


def _functions():
    return [
        {"offset": "0x1", "name": "benign", "priority": 9, "size": 10, "c_code": "x"},
        {"offset": "0x2", "name": "suspicious", "priority": 1, "size": 10, "c_code": "x",
         "llm_summary": f"connects to {C2_URL}"},
        {"offset": "0x3", "name": "skipped", "priority": 8, "size": 10, "c_code": "x"},
        {"offset": "0x4", "name": "fail_closed", "priority": 7, "size": 10, "c_code": "x"},
        {"offset": "0x5", "name": "unknown", "priority": 6, "size": 10, "c_code": "x"},
        {"offset": "0x6", "name": "missing", "priority": 5, "size": 10, "c_code": "x"},
    ]


def test_llm_status_ordering_and_summary_from_trace():
    rep = report.build(_state(functions=_functions()), _trace())
    prioritized = rep["tools"]["ghidra"]["prioritized"]
    assert [f["offset"] for f in prioritized] == ["0x2", "0x4", "0x5", "0x1", "0x3", "0x6"]
    assert [f["llm_status"] for f in prioritized] == [
        "suspicious", "fail-closed", "unknown", "benign", "not analyzed", "not analyzed"]
    assert prioritized[0]["llm_summary"] == "connects to hxxps://evil.example[.]net/a"


def test_llm_status_is_dash_without_trace():
    rep = report.build(_state(functions=_functions()))
    assert {f["llm_status"] for f in rep["tools"]["ghidra"]["prioritized"]} == {"-"}


def test_llm_summary_is_rendered_in_html():
    rep = report.build(_state(functions=_functions()), _trace())
    out = report.render_html(rep)
    assert "LLM status" in out
    assert "LLM summary" in out
    assert "hxxps://evil.example[.]net/a" in out
    assert C2_URL not in out


def test_new_sections_are_defanged():
    verdict = _url_dependent_verdict()
    verdict["next_actions"] = [f"block {IP_URL}"]
    verdict["medium_findings"] = [
        {"id": "f4", "source": "capa", "kind": "url", "value": C2_URL,
         "address": "", "tier": "medium"},
    ]
    rep = report.build(_state(verdict=verdict, functions=_functions(),
                              findings=[{"source": "floss", "kind": "url", "value": C2_URL}]),
                       _trace())
    for rendered in (report.render_markdown(rep), report.render_html(rep)):
        assert "http://" not in rendered
        assert "https://" not in rendered
        assert "hxxps://evil.example[.]net/a" in rendered
        assert "hxxp://198.18.100[.]7/gate.php" in rendered


def test_state_without_verdict_renders():
    rep = report.build(_state())
    summary = rep["analyst_summary"]
    assert summary["verdict"] is None
    assert summary["signals"] == []
    assert summary["why"] == []
    assert summary["review_first"] == []
    assert rep["verdict_evidence"] == []
    md = report.render_markdown(rep)
    html = report.render_html(rep)
    assert "## Analyst summary" in md
    assert "Analyst summary" in html
    assert json.loads(report.render_json(rep))["analyst_summary"]["verdict"] is None


def test_markdown_section_order():
    trace = {"functions": [{"offset": "0x1", "status": "analyzed", "suspicious": True,
                            "claims": [{"text": "claim", "status": "verified_claim"}]}],
             "totals": {"functions_analyzed": 1}}
    rep = report.build(_state(verdict=_url_dependent_verdict(),
                              findings=[{"source": "floss", "kind": "url", "value": C2_URL}]),
                       trace)
    md = report.render_markdown(rep)
    headings = ["## Analyst summary", "## Evidence behind the verdict",
                "## C2 / URL candidates (manual review)", "## Functions",
                "AI commentary", "## Tool output", "## Limitations"]
    positions = [md.index(h) for h in headings]
    assert positions == sorted(positions)
    assert positions[0] < md.index("### YARA")


def test_overview_paragraph_for_url_dependent_verdict():
    rep = report.build(_state(verdict=_url_dependent_verdict()))
    text = rep["overview"]
    assert text.startswith("The file is an ELF sample (x86-64).")
    assert "needs_review" in text and "(capa, url)" in text
    assert "reviewed 5 of 5" in text
    assert "Suggested next step: confirm whether the domain URL is a C2 endpoint." in text
    assert "container" not in text and "Not visible" not in text


def test_overview_reports_container_blind_spots_and_techniques():
    verdict = _url_dependent_verdict()
    verdict["verdict"] = "malicious"
    verdict["coverage"]["ratio"] = 0.5
    verdict["tool_failures"] = ["capa: timeout"]
    verdict["next_actions"] = []
    st = _state(verdict=verdict, findings=[
        {"source": "container", "kind": "encrypted_payload", "value": "blob.bin (encrypted)",
         "member": "blob.bin"},
        {"source": "container", "kind": "partial_extraction", "value": "partial extraction: 5 of 300"},
        {"source": "yara", "kind": "rule", "value": "Some_Rule"},
    ])
    st["container_members"] = [{"name": "a.exe", "kind": "pe", "analyzed": True},
                               {"name": "blob.bin", "kind": "data", "analyzed": False}]
    st["capabilities"] = {"matched_rules": ["r1", "r2"],
                          "mitre_attack": ["T1083 - File and Directory Discovery (Discovery)",
                                           "T1083 - File and Directory Discovery (Discovery)"]}
    text = report.build(st)["overview"]
    assert "container with 2 extracted member(s): 1 executable(s), 1 analyzed, 1 encrypted" in text
    assert "classifies it as malicious" in text
    assert "capa matched 2 capability rule(s); ATT&CK techniques include File and Directory Discovery." in text
    assert "1 YARA rule(s) matched." in text
    for part in ("encrypted payload", "partial extraction", "1 failed tool run(s)", "coverage minimum"):
        assert part in text
    assert "Suggested next step" not in text


def test_overview_no_evidence_is_not_clean_and_is_rendered():
    verdict = _url_dependent_verdict()
    verdict["verdict"] = "no_evidence"
    rep = report.build(_state(verdict=verdict))
    assert "not a 'clean' verdict" in rep["overview"]
    md = report.render_markdown(rep)
    assert md.index("## Overview") < md.index("## Analyst summary")
    assert "<h2>Overview</h2>" in report.render_html(rep)
    assert json.loads(report.render_json(rep))["overview"] == rep["overview"]


def test_overview_without_verdict():
    assert "No pipeline verdict is available" in report.build(_state())["overview"]


def test_limitations_do_not_claim_unknown_when_verdict_exists():
    verdict = _url_dependent_verdict()
    verdict["verdict"] = "malicious"
    verdict["critical_findings"] = []
    lims = report.build(_state(verdict=verdict))["limitations"]
    assert not any("verdict is unknown" in x for x in lims)
    assert any("medium-strength signals and the LLM" in x for x in lims)
    assert any("verdict is unknown" in x for x in report.build(_state())["limitations"])


def _purpose_verdict(verdict="malicious", assessment="benign_tool", llm=True, text="Credential manager <b>tool</b>"):
    v = _url_dependent_verdict()
    v.update(verdict=verdict, purpose={"llm": llm, "assessment": assessment, "purpose": text})
    return v


def test_malicious_verdict_with_benign_purpose_shows_warning_without_changing_verdict():
    for assessment, label in (("benign_tool", "an ordinary tool"), ("dual_use", "a dual-use tool")):
        rep = report.build(_state(verdict=_purpose_verdict(assessment=assessment)))
        warning = rep["analyst_summary"]["warning"]
        assert warning.startswith("Possible false alarm") and label in warning
        assert "opinion, not evidence" in warning
        assert rep["analyst_summary"]["verdict"] == "malicious"
        assert "> **Warning:** Possible false alarm" in report.render_markdown(rep)
        html = report.render_html(rep)
        assert 'class="warn">Warning: Possible false alarm' in html
        assert "<b>tool</b>" not in html


def test_no_conflict_warning_without_a_conflict():
    cases = [_purpose_verdict(verdict="needs_review"), _purpose_verdict(assessment="malicious"),
             _purpose_verdict(assessment="unclear"), _purpose_verdict(llm=False), _url_dependent_verdict()]
    for verdict in cases:
        rep = report.build(_state(verdict=verdict))
        assert rep["analyst_summary"]["warning"] == ""
        assert "Possible false alarm" not in report.render_markdown(rep)
        assert "Possible false alarm" not in report.render_html(rep)
