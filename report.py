"""Tool-first report: deterministic tool output + (optional) AI commentary.

Principles:
  * **Tool output** (DIE/YARA/capa/FLOSS/import/entropy/Ghidra) is the main content.
  * **AI commentary** is separate and marked ("may be unverified").
  * If there is no evidence, the verdict is **"unknown"** — never "clean".

Usage:
    python report.py <state.json> [--format md|html|json] [--out reports/]
    python report.py --db <sha256> [--format md] [--out reports/]
"""
from __future__ import annotations

import argparse
import datetime as _dt
import html
import json
import os
import re
import sys

from utils import defang_ioc, defang_text
from llm_layer.c2_triage import (collect_c2_candidates, deterministic_review,
                                 sort_review)
from llm_layer.types import Finding as LLMFinding
from llm_layer.types import FunctionInfo as LLMFunctionInfo
from llm_layer.verdict import token_has_ip_host

FLOSS_CAP = 60
IMPORT_CAP = 80
FUNC_CAP = 40

# Signal strength classes (see llm_layer.verdict): malicious needs two signal classes,
# at least one strong.
STRONG_SIGNALS = frozenset({"llm", "yara", "c2"})
# Critical finding tier -> (signal name, strength) shown to the analyst.
CRITICAL_TIERS = {"high": ("yara", "strong"), "c2_like": ("c2", "strong"),
                  "url": ("url", "medium")}
# Function ordering group by LLM status.
FUNCTION_GROUPS = {"suspicious": 0, "fail-closed": 1, "unknown": 2}

CLAIM_GROUPS = [
    ("verified_claim", "Verified claims (function-local evidence)"),
    ("verified_observation", "Observations (code-quote based)"),
    ("file_level", "File-level evidence (function attribution unclear)"),
    ("unverified", "Unverified claims (not sure)"),
]


def _by_source(findings: list[dict], source: str) -> list[dict]:
    return [f for f in findings if f.get("source") == source]


def _interesting(fn: dict) -> bool:
    return bool(fn.get("capa_hits")) or (fn.get("priority") or 0) >= 4


def _to_llm_finding(d: dict) -> LLMFinding:
    """State finding dict -> LLM layer type (same mapping as llm_layer.nodes)."""
    return LLMFinding(
        source=str(d.get("source") or ""),
        kind=str(d.get("kind") or ""),
        value=str(d.get("value") or ""),
        address=d.get("address") or None,
        confidence=float(d.get("confidence") or 0.0),
        finding_id=str(d.get("finding_id") or ""),
        verified=bool(d.get("verified", True)),
    )


def _to_llm_function(d: dict) -> LLMFunctionInfo:
    """State function dict -> LLM layer type (same mapping as llm_layer.nodes)."""
    return LLMFunctionInfo(
        offset=str(d.get("offset") or ""),
        name=str(d.get("name") or ""),
        c_code=str(d.get("c_code") or ""),
        priority=int(d.get("priority") or 0),
        size=int(d.get("size") or 0),
        is_library=bool(d.get("is_library", False)),
        callees=list(d.get("callees") or []),
        xrefs=list(d.get("xrefs") or []),
        decompile_warnings=list(d.get("decompile_warnings") or []),
        iocs=list(d.get("iocs") or []),
    )


def _c2_review(v4: dict, findings: list[dict], functions: list[dict]) -> dict:
    """Advisory C2 candidate list; falls back to deterministic labels without an LLM run.

    Tokens/context are defanged here (presentation layer); the state/DB keep raw values.
    """
    review = (v4 or {}).get("c2_review")
    if not isinstance(review, dict) or not isinstance(review.get("candidates"), list):
        review = deterministic_review(collect_c2_candidates(
            [_to_llm_finding(f) for f in findings],
            [_to_llm_function(f) for f in functions],
        ))
    entries = sort_review([dict(c) for c in review.get("candidates") or []
                           if isinstance(c, dict)])
    for entry in entries:
        # Weight must be computed on the raw token: defanged text is not parseable.
        raw_token = str(entry.get("token") or "")
        entry["weight"] = ("strong (IP)" if token_has_ip_host(raw_token)
                           else "medium (domain URL)")
        entry["token"] = defang_text(raw_token)
        entry["context"] = defang_text(str(entry.get("context") or ""))
        entry["reason"] = defang_text(str(entry.get("reason") or ""))
    return {
        "candidates": entries,
        "llm": bool(review.get("llm")),
        "prompt_tokens": review.get("prompt_tokens"),
        "completion_tokens": review.get("completion_tokens"),
        "error": defang_text(str(review.get("error") or "")),
    }



def _as_int(value) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _as_float(value) -> float:
    try:
        return float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _conflict_warning(v4: dict) -> str:
    """Warn when a malicious verdict conflicts with the LLM's whole-program purpose assessment.

    Display only: the verdict, its level and its signals are never changed here.
    """
    purpose = v4.get("purpose") or {}
    label = {"benign_tool": "an ordinary tool", "dual_use": "a dual-use tool"}.get(
        str(purpose.get("assessment") or ""))
    if v4.get("verdict") != "malicious" or not purpose.get("llm") or not label:
        return ""
    text = defang_text(str(purpose.get("purpose") or "")).strip().rstrip(".")
    return (f"Possible false alarm: the verdict is malicious, but the LLM describes the program as {label}"
            + (f" ({text})" if text else "")
            + ". This is an opinion, not evidence, and version information can be forged: "
              "verify the signature, hash and origin of the file before acting.")


def _analyst_summary(
    v4: dict,
    state_v: str | None,
    c2_review: dict,
    findings: list[dict] | None = None,
    container: dict | None = None,
) -> dict:
    """Deterministic "why this verdict / what to check first" block for the analyst."""
    counts = v4.get("counts") or {}
    cov = v4.get("coverage") or {}
    url_like = _as_int(counts.get("url_like"))
    signals = [{"name": str(s), "strength": "strong" if str(s).lower() in STRONG_SIGNALS
                and not (str(s).lower() == "llm" and counts.get("llm_explained"))
                else "medium"} for s in (counts.get("signals") or [])]
    why = [defang_text(str(x)) for x in
           (v4.get("reasons") or v4.get("unknown_reasons") or [])]

    review_first: list[str] = []
    for failure in v4.get("tool_failures") or []:
        review_first.append(
            f"Tool failure: {defang_text(str(failure))[:200]} - evidence from this tool is "
            "missing; re-run it before trusting the verdict.")
    if v4:
        if counts.get("url_dependent"):
            review_first.append(
                f"Verdict is URL-dependent: check the {url_like} domain URL(s) in the C2/URL "
                "table first; if any is a C2 endpoint, treat the sample as malicious.")
        elif url_like > 0:
            review_first.append(f"{url_like} domain URL(s) counted as medium evidence; "
                                "see the C2/URL table.")
        plausible = sum(1 for c in (c2_review.get("candidates") or [])
                        if isinstance(c, dict) and c.get("label") == "plausible_c2")
        if plausible:
            review_first.append(f"{plausible} C2 candidate(s) labelled plausible_c2 by the "
                                "advisory triage (advisory only).")
        fail_closed = _as_int(counts.get("fail_closed"))
        if fail_closed > 0:
            review_first.append(f"{fail_closed} function(s) forced to unknown (fail-closed over "
                                "a benign LLM verdict).")
        unverified = _as_int(counts.get("unverified_critical"))
        if unverified > 0:
            review_first.append(f"{unverified} critical string(s) not found in the file bytes "
                                "(not evidence).")
        try:
            ratio = float(cov.get("ratio"))
            min_required = float(cov.get("min_required"))
        except (TypeError, ValueError):
            ratio = min_required = None
        if ratio is not None and min_required is not None and ratio < min_required:
            not_analyzed = cov.get("skipped")
            if not_analyzed is None:
                not_analyzed = _as_int(cov.get("total")) - _as_int(cov.get("analyzed"))
            review_first.append(f"Coverage {ratio:.0%} is below {min_required:.0%}: "
                                f"{_as_int(not_analyzed)} function(s) not analyzed.")
        for item in ((v4.get("purpose") or {}).get("unexplained") or [])[:5]:
            review_first.append(f"Not explained by the program's purpose (LLM): {item.get('offset')} "
                                + defang_text(str(item.get("behavior") or "")))
        review_first += [defang_text(str(x)) for x in (v4.get("next_actions") or [])]

    blobs = [f for f in (findings or [])
             if str(f.get("source") or "").lower() == "container"
             and str(f.get("kind") or "").lower() == "encrypted_payload"]
    if blobs:
        example = blobs[0].get("member") or str(blobs[0].get("value") or "").split(" (")[0]
        review_first.append(
            f"{len(blobs)} encrypted/compressed payload blob(s) inside the container could not be "
            f"analyzed statically (e.g. {defang_text(str(example))}); recover the payload or analyze "
            "dynamically in a sandbox.")
    partial = [f for f in (findings or [])
               if str(f.get("source") or "").lower() == "container"
               and str(f.get("kind") or "").lower() == "partial_extraction"]
    for f in partial:
        review_first.append("Container only partially extracted (" + defang_text(str(f.get("value") or ""))
                            + "); members outside the selection were not analyzed.")
    skipped = [m for m in ((container or {}).get("members") or [])
               if isinstance(m, dict) and m.get("kind") in ("pe", "elf")
               and not m.get("analyzed")]
    if skipped:
        review_first.append(f"{len(skipped)} executable member(s) not analyzed "
                            "(cap CROWBAR_CONTAINER_MAX_ANALYZED).")

    return {"verdict": state_v, "signals": signals, "why": why,
            "review_first": review_first, "warning": _conflict_warning(v4)}


def _technique_name(entry) -> str:
    """'T1083 - File and Directory Discovery (Discovery)' -> 'File and Directory Discovery'."""
    text = str(entry or "").strip()
    if " - " in text:
        text = text.split(" - ", 1)[1]
    return re.sub(r"\s*\([^()]*\)\s*$", "", text).strip()


def _overview(state: dict, v4: dict, container: dict, yara_count: int) -> str:
    """Deterministic narrative paragraph summarizing the whole file (template, no LLM call)."""
    sample = state.get("sample", {}) or {}
    caps = state.get("capabilities", {}) or {}
    findings = state.get("findings", []) or []
    counts = v4.get("counts") or {}
    cov = v4.get("coverage") or {}
    S: list[str] = []

    ftype = str(sample.get("file_type") or "unknown")
    arch = str(sample.get("arch") or "unknown")
    packer = str(sample.get("packer") or "none")
    article = "an" if ftype[:1].upper() in "AEIOU" else "a"
    first = f"The file is {article} {defang_text(ftype)} sample ({defang_text(arch)})"
    if packer.lower() not in ("", "none", "unknown"):
        first += f", packed with {defang_text(packer)}"
    S.append(first + ".")

    members = container.get("members") or []
    if members:
        exe = sum(1 for m in members if m.get("kind") in ("pe", "elf"))
        line = (f"It is a container with {len(members)} extracted member(s): {exe} executable(s), "
                f"{container.get('analyzed', 0)} analyzed")
        if container.get("encrypted"):
            line += f", {container['encrypted']} encrypted/compressed blob(s) that static analysis cannot open"
        S.append(line + ".")

    verdict = str(v4.get("verdict") or "") if v4 else ""
    signals = [str(s) for s in (counts.get("signals") or [])]
    sig = ", ".join(signals) if signals else "no signal"
    if verdict == "malicious":
        S.append(f"CrowbarAF classifies it as malicious because independent signals agree ({sig}).")
    elif verdict == "needs_review":
        S.append(f"CrowbarAF marks it as needs_review: there is suspicious evidence ({sig}) but not "
                 "enough independent corroboration for a malicious verdict.")
    elif verdict == "unknown":
        reason = (v4.get("unknown_reasons") or v4.get("reasons") or ["the evidence is inconclusive"])[0]
        S.append(f"CrowbarAF could not decide and reports unknown ({defang_text(str(reason))}).")
    elif verdict == "no_evidence":
        S.append("No evidence of malicious behaviour was found. This is not a 'clean' verdict: "
                 "it only means the static tools saw nothing suspicious.")
    elif not v4:
        S.append("No pipeline verdict is available for this file.")

    total = _as_int(cov.get("total") or counts.get("total_functions"))
    if total:
        analyzed = _as_int(cov.get("analyzed"))
        line = (f"The LLM reviewed {analyzed} of {total} prioritized decompiled function(s) and "
                f"flagged {_as_int(counts.get('suspicious_functions'))} as suspicious")
        unknown = _as_int(counts.get("unknown_functions"))
        if unknown:
            line += f"; {unknown} stayed unknown"
        fail_closed = _as_int(counts.get("fail_closed"))
        if fail_closed:
            line += f"; {fail_closed} were forced to unknown by fail-closed rules"
        S.append(line + ".")

    purpose = v4.get("purpose") or {}
    if purpose.get("llm") and purpose.get("purpose"):
        S.append("Apparent purpose according to the LLM (opinion, not evidence): "
                 + defang_text(str(purpose["purpose"])).rstrip(".") + ".")

    techniques: list[str] = []
    for entry in caps.get("mitre_attack") or []:
        name = _technique_name(entry)
        if name and name not in techniques:
            techniques.append(name)
    rules = caps.get("matched_rules") or []
    if rules:
        line = f"capa matched {len(rules)} capability rule(s)"
        if techniques:
            line += "; ATT&CK techniques include " + ", ".join(techniques[:4])
        S.append(line + ".")
    if yara_count:
        S.append(f"{yara_count} YARA rule(s) matched.")

    blind: list[str] = []
    if container.get("encrypted"):
        blind.append("the encrypted payload inside the container")
    if any(str(f.get("source") or "").lower() == "container"
           and str(f.get("kind") or "").lower() == "partial_extraction" for f in findings):
        blind.append("container members outside the partial extraction")
    if v4.get("tool_failures"):
        blind.append(f"output of {len(v4['tool_failures'])} failed tool run(s)")
    try:
        if float(cov.get("ratio")) < float(cov.get("min_required")):
            blind.append("functions below the coverage minimum")
    except (TypeError, ValueError):
        pass
    if blind:
        S.append("Not visible to static analysis: " + "; ".join(blind) + ".")
    actions = v4.get("next_actions") or []
    if actions:
        S.append("Suggested next step: " + defang_text(str(actions[0])).rstrip(".") + ".")
    return " ".join(S)


def _evidence_row(signal: str, strength: str, finding: dict, member: str = "") -> dict:
    value = str(finding.get("value") or "")
    if member:
        value = f"[{member}] {value}"
    return {
        "signal": signal,
        "strength": strength,
        "source": str(finding.get("source") or ""),
        "kind": str(finding.get("kind") or ""),
        "value": defang_text(value)[:160],
        "address": str(finding.get("address") or ""),
    }


def _verdict_evidence(v4: dict, member_by_id: dict[str, str] | None = None) -> list[dict]:
    """Rows behind the verdict: critical/medium/unverified findings plus the LLM signal."""
    member_by_id = member_by_id or {}

    def members_for(finding: dict) -> str:
        return member_by_id.get(str(finding.get("id") or ""), "")

    rows: list[dict] = []
    for finding in v4.get("critical_findings") or []:
        signal, strength = CRITICAL_TIERS.get(str(finding.get("tier") or ""),
                                              ("c2", "strong"))
        rows.append(_evidence_row(signal, strength, finding, members_for(finding)))
    for finding in v4.get("medium_findings") or []:
        rows.append(_evidence_row(str(finding.get("source") or "").lower(), "medium", finding,
                                  members_for(finding)))
    for finding in v4.get("unverified_findings") or []:
        rows.append(_evidence_row("unverified", "not evidence", finding, members_for(finding)))
    suspicious = _as_int((v4.get("counts") or {}).get("suspicious_functions"))
    if suspicious > 0:
        rows.append({"signal": "llm", "strength": "strong", "source": "llm",
                     "kind": "suspicious functions",
                     "value": f"{suspicious} suspicious function(s)", "address": ""})
    return rows


def _llm_status(offset, trace_by_offset: dict, has_trace: bool) -> str:
    if not has_trace:
        return "-"
    record = trace_by_offset.get(str(offset or ""))
    if record is None or str(record.get("status") or "") != "analyzed":
        return "not analyzed"
    if record.get("fail_closed"):
        return "fail-closed"
    suspicious = record.get("suspicious")
    if suspicious is True:
        return "suspicious"
    if suspicious is False:
        return "benign"
    return "unknown"


def _container_section(state: dict, findings: list[dict]) -> dict:
    """Container members for the report (names/notes defanged; raw values stay in state)."""
    members = []
    for member in state.get("container_members") or []:
        if not isinstance(member, dict):
            continue
        members.append({
            "name": defang_text(str(member.get("name") or "")),
            "kind": str(member.get("kind") or ""),
            "size": _as_int(member.get("size")),
            "sha256": str(member.get("sha256") or ""),
            "entropy": _as_float(member.get("entropy")),
            "analyzed": bool(member.get("analyzed")),
            "note": defang_text(str(member.get("note") or "")),
        })
    encrypted = sum(1 for f in findings
                    if str(f.get("source") or "").lower() == "container"
                    and str(f.get("kind") or "").lower() == "encrypted_payload")
    return {"members": members,
            "analyzed": sum(1 for m in members if m["analyzed"]),
            "encrypted": encrypted}


def build(state: dict, trace: dict | None = None) -> dict:
    sample = state.get("sample", {}) or {}
    findings = state.get("findings", []) or []
    caps = state.get("capabilities", {}) or {}
    functions = state.get("source_code", []) or []
    strings = state.get("extracted_strings", []) or []

    yara = [{"rule": f.get("value"), "address": f.get("address")} for f in _by_source(findings, "yara")]
    imports = [f.get("value") for f in _by_source(findings, "import")]
    combos = [f.get("value") for f in _by_source(findings, "import_combo")]
    entropy = [{"value": f.get("value"), "kind": f.get("kind")} for f in
               (_by_source(findings, "entropy") + _by_source(findings, "pefile_entropy")
                + _by_source(findings, "elf_entropy"))]
    imphash = next((f.get("value") for f in _by_source(findings, "imphash")), "")
    tlsh_hash = next((f.get("value") for f in _by_source(findings, "tlsh")), "")
    pe_metadata = [{"kind": f.get("kind"), "value": defang_text(f.get("value") or "")}
                   for f in _by_source(findings, "pe_metadata")]
    floss_findings = _by_source(findings, "floss")

    ghidra_funcs = [f for f in functions if (f.get("c_code") or "").strip()]
    edges = sum(len(f.get("callees", []) or []) for f in functions)
    warnings = sum(len(f.get("decompile_warnings", []) or []) for f in functions)

    trace_by_offset: dict[str, dict] = {}
    if trace is not None:
        for record in trace.get("functions") or []:
            if isinstance(record, dict) and record.get("offset") is not None:
                trace_by_offset.setdefault(str(record.get("offset")), record)
    has_trace = trace is not None

    # Base order: priority desc, then offset. Group by LLM status (stable inside each group).
    # Code-less call-graph stubs (c_code "") are hidden from the analyst function table.
    hidden_stubs = len(functions) - len(ghidra_funcs)
    prioritized = []
    for f in sorted(ghidra_funcs, key=lambda x: (-(x.get("priority") or 0),
                                                 x.get("offset") or "")):
        prioritized.append({
            "offset": f.get("offset"), "name": f.get("name"),
            "priority": f.get("priority", 0), "size": f.get("size", 0),
            "interesting": _interesting(f),
            "capa_hits": f.get("capa_hits", []), "callees": f.get("callees", []),
            "llm_summary": defang_text(str(f.get("llm_summary") or ""))[:220],
            "llm_status": _llm_status(f.get("offset"), trace_by_offset, has_trace),
        })
    prioritized = sorted(prioritized,
                         key=lambda x: FUNCTION_GROUPS.get(x["llm_status"], 3))

    deterministic = bool(yara or caps.get("matched_rules") or combos or imports or entropy)
    if deterministic:
        level, note = "high", "Deterministic tool(s) produced findings."
    elif floss_findings or strings:
        level, note = "medium", "Only string/IoC-level output is available."
    else:
        level, note = "unknown", ("No tool output. This file is NOT 'clean'; it is "
                                  "'unknown' and requires manual review.")

    v4 = state.get("verdict") or {}
    c2_review = _c2_review(v4, findings, functions)
    container = _container_section(state, findings)
    member_by_id = {str(f.get("finding_id")): str(f.get("member") or "")
                    for f in findings if f.get("finding_id") and f.get("member")}
    state_v = None
    if v4:
        state_v = v4.get("verdict", "unknown")
        level = {"malicious": "high", "needs_review": "medium",
                 "unknown": "unknown", "no_evidence": "unknown"}.get(state_v, "unknown")
        note = defang_text("; ".join(v4.get("reasons") or v4.get("unknown_reasons") or []))
        deterministic = bool(v4.get("critical_findings"))

    ai = None
    if trace:
        claims = []
        for fn in trace.get("functions", []):
            for c in fn.get("claims", []):
                claim = {"offset": fn.get("offset"), "name": fn.get("name"), **c}
                if isinstance(claim.get("text"), str):
                    claim["text"] = defang_text(claim["text"])  # analyst safety
                claims.append(claim)
        ai = {"claims": claims, "functions_analyzed": trace.get("totals", {}).get("functions_analyzed", 0)}

    return {
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "identity": {
            "sha256": sample.get("sha256", ""), "file_type": sample.get("file_type", "unknown"),
            "arch": sample.get("arch", "unknown"), "packer": sample.get("packer", "unknown"),
            "route": sample.get("route", "unknown"),
        },
        "verdict": {
            "level": level, "note": note,
            "state": state_v,
            "has_deterministic_evidence": deterministic,
            "coverage": (v4.get("coverage") or {}),
            "c2_review": c2_review,
            "unknown_reasons": [defang_text(x) for x in (v4.get("unknown_reasons") or [])],
            "next_actions": [defang_text(x) for x in (v4.get("next_actions") or [])],
        },
        "overview": _overview(state, v4, container, len(yara)),
        "analyst_summary": _analyst_summary(v4, state_v, c2_review, findings, container),
        "verdict_evidence": _verdict_evidence(v4, member_by_id),
        "container": container,
        "tools": {
            "die": {"file_type": sample.get("file_type", "unknown"), "arch": sample.get("arch", "unknown"),
                    "packer": sample.get("packer", "unknown")},
            "yara": yara,
            "capa": {
                "matched_rules": caps.get("matched_rules", []),
                "mitre_attack": caps.get("mitre_attack", []),
                "malware_behavior": caps.get("malware_behavior", []),
            },
            # IoCs are defanged (so they are not clickable links); the raw value stays in state/DB.
            "floss": {"strings": [defang_text(s) for s in strings[:FLOSS_CAP]],
                      "string_count": len(strings),
                      "ioc_findings": [defang_ioc(f.get("value") or "") for f in floss_findings],
                      # verified == False: string not found in the file bytes (may be a tool error/fabricated)
                      "ioc_unverified": [defang_ioc(f.get("value") or "") for f in floss_findings
                                         if f.get("verified") is False]},
            "imports": {"list": imports[:IMPORT_CAP], "import_count": len(imports), "combos": combos,
                        "imphash": imphash, "tlsh": tlsh_hash},
            "entropy": entropy,
            "pe_metadata": pe_metadata,
            "ghidra": {
                "function_count": len(functions), "decompiled": len(ghidra_funcs),
                "call_edges": edges, "decompile_warnings": warnings,
                "hidden_stubs": hidden_stubs,
                "prioritized": prioritized[:FUNC_CAP],
            },
        },
        "counts": {
            "findings": len(findings), "functions": len(functions),
            "analyzed": len(ghidra_funcs),
            "ai_claims": len(ai["claims"]) if ai else 0,
            "ai_unverified": sum(1 for c in (ai["claims"] if ai else []) if c.get("status") == "unverified"),
            "ai_file_level": sum(1 for c in (ai["claims"] if ai else []) if c.get("status") == "file_level"),
        },
        "ai": ai,
        "limitations": _limitations(level, bool(deterministic), ai, bool(v4)),
    }


def _limitations(level: str, deterministic: bool, ai: dict | None,
                 has_verdict: bool = False) -> list[str]:
    out = ["Static analysis only; the sample was not executed.",
           "Decompiled code may be inaccurate; identifiers may be placeholders."]
    if has_verdict and not deterministic:
        out.append("No strong deterministic finding (YARA, high-confidence IoC or C2): the verdict "
                   "rests on medium-strength signals and the LLM.")
    elif not deterministic:
        out.append("No deterministic tool output -> verdict is unknown.")
    if ai and ai.get("claims"):
        n = sum(1 for c in ai["claims"] if c.get("status") == "unverified")
        if n:
            out.append(f"{n} AI claim(s) could not be verified (not authoritative).")
        nf = sum(1 for c in ai["claims"] if c.get("status") == "file_level")
        if nf:
            out.append(f"{nf} AI claim(s) have file-level evidence but unclear function attribution.")
    return out


def render_json(rep: dict) -> str:
    return json.dumps(rep, ensure_ascii=False, indent=2)


def _md_cell(value) -> str:
    """Single-line Markdown table cell (pipes escaped, newlines collapsed)."""
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ").strip()


def render_markdown(rep: dict) -> str:
    ident, v, t = rep["identity"], rep["verdict"], rep["tools"]
    analyst = rep.get("analyst_summary") or {}
    L = [
        "# CrowbarAF — Tool Report", "", f"_{rep['generated_at']}_", "",
        "## Identity",
        f"- **SHA-256:** `{ident['sha256']}`",
        f"- **DIE:** {ident['file_type']} / {ident['arch']}  |  **Packer:** {ident['packer']}  |  **Route:** {ident['route']}",
        "",
    ]
    if rep.get("overview"):
        L += ["## Overview", "", rep["overview"], ""]
    L.append("## Analyst summary")
    if analyst.get("warning"):
        L += [f"> **Warning:** {analyst['warning']}", ""]
    if analyst.get("verdict") or v.get("state"):
        L.append(f"- **State:** `{analyst.get('verdict') or v['state']}`")
    L.append(f"- **Level:** `{v['level']}` — {v['note']}")
    signals = analyst.get("signals") or []
    L.append("- **Signals:** " + (", ".join(f"{s.get('name')} ({s.get('strength')})"
                                            for s in signals) if signals else "(none)"))
    if v.get("coverage"):
        cov = v["coverage"]
        ratio = float(cov.get("ratio", 0.0) or 0.0)
        line = (f"- **Coverage:** {cov.get('analyzed', 0)}/{cov.get('total', 0)} "
                f"({ratio:.0%})")
        if cov.get("min_required") is not None:
            line += f" — minimum required {float(cov['min_required']):.0%}"
        L.append(line)
    if v.get("unknown_reasons"):
        L.append("- **Unknown because:** " + "; ".join(v["unknown_reasons"]))

    if analyst.get("why"):
        L += ["", "### Why"] + [f"- {x}" for x in analyst["why"]]
    if analyst.get("review_first"):
        L += ["", "### Review first"] + [f"- {x}" for x in analyst["review_first"]]

    rows = rep.get("verdict_evidence") or []
    L += ["", "## Evidence behind the verdict"]
    if rows:
        L += ["", "| signal | strength | source | kind | value | address |",
              "|---|---|---|---|---|---|"]
        for r in rows:
            cells = [_md_cell(r.get(k)) for k in
                     ("signal", "strength", "source", "kind", "value", "address")]
            L.append("| " + " | ".join(cells) + " |")
    else:
        L.append("- (no evidence rows)")

    container = rep.get("container") or {}
    container_members = container.get("members") or []
    if container_members:
        L += ["", "## Container members",
              f"- Executable members analyzed: {container.get('analyzed', 0)} of {len(container_members)}",
              f"- Encrypted/compressed blobs: {container.get('encrypted', 0)}",
              "", "| name | kind | size | sha256 | entropy | analyzed | note |",
              "|---|---|---|---|---|---|---|"]
        for m in container_members:
            L.append(f"| {_md_cell(m.get('name'))} | {_md_cell(m.get('kind'))} | {m.get('size', 0)} | "
                     f"`{_md_cell(str(m.get('sha256') or '')[:16])}` | "
                     f"{_as_float(m.get('entropy')):.2f} | "
                     f"{'yes' if m.get('analyzed') else 'no'} | {_md_cell(m.get('note'))} |")

    c2_review = v.get("c2_review") or {}
    c2_candidates = c2_review.get("candidates") or []
    if c2_candidates:
        L += ["", "## C2 / URL candidates (manual review)",
              "LLM labels are advisory; they do not change the verdict.", "",
              "| label | token | weight | verified | functions | reason |",
              "|---|---|---|---|---|---|"]
        for c in c2_candidates:
            funcs = ", ".join(_md_cell(x) for x in (c.get("functions") or [])) or "—"
            L.append(f"| {_md_cell(c.get('label') or 'unclear')} | `{_md_cell(c.get('token'))}` | "
                     f"{_md_cell(c.get('weight'))} | "
                     f"{'yes' if c.get('verified') else 'no'} | {funcs} | "
                     f"{_md_cell(c.get('reason'))} |")

    g = t["ghidra"]
    hidden_stubs = int(g.get("hidden_stubs") or 0)
    L += ["", "## Functions",
          f"- Functions: {g['function_count']} (decompiled: {g['decompiled']})  |  call edges: {g['call_edges']}  |  decompile warnings: {g['decompile_warnings']}",
          *([f"- {hidden_stubs} code-less import/thunk stub(s) hidden"] if hidden_stubs else []),
          "", "| offset | name | pri | size | interesting | LLM status | LLM summary |",
          "|---|---|---|---|---|---|---|"]
    for f in g["prioritized"][:25]:
        L.append(f"| `{f['offset']}` | {_md_cell(f['name'])} | {f['priority']} | {f['size']} | "
                 f"{'yes' if f['interesting'] else '—'} | {_md_cell(f.get('llm_status'))} | "
                 f"{_md_cell(f.get('llm_summary'))} |")
    if not g["prioritized"]:
        L.append("| - | (no functions) | | | | | |")

    if rep["ai"]:
        L += ["", "## AI commentary (not authoritative — read with caution)"]
        claims = rep["ai"]["claims"]
        for status, title in CLAIM_GROUPS:
            bucket = [c for c in claims if c.get("status") == status]
            if not bucket:
                continue
            L += ["", f"### {title} — {len(bucket)}"]
            for c in bucket[:30]:
                L.append(f"- `{c.get('offset')}` {str(c.get('text',''))[:120]}")
        if not claims:
            L.append("- (no claims)")

    L += ["", "## Tool output", "", "### YARA"]
    L += [f"- `{y['rule']}`" + (f" @ {y['address']}" if y.get("address") else "") for y in t["yara"]] or ["- (no matches)"]

    L += ["", "### capa (capabilities)"]
    capa = t["capa"]
    if capa["matched_rules"] or capa["mitre_attack"] or capa["malware_behavior"]:
        for r in capa["matched_rules"]:
            L.append(f"- rule: `{r}`")
        for a in capa["mitre_attack"]:
            L.append(f"- ATT&CK: {a}")
        for m in capa["malware_behavior"]:
            L.append(f"- MBC: {m}")
    else:
        L.append("- (no capabilities found)")

    L += ["", f"### FLOSS (strings/IoC) — total {t['floss']['string_count']}"]
    if t["floss"]["ioc_findings"]:
        unverified = set(t["floss"].get("ioc_unverified") or [])
        L += [f"- **IoC:** {x}" + (" **(Unverified)** — not found in the file bytes; may be a tool "
                                    "error or fabricated, cannot support a malicious verdict"
                                    if x in unverified else "")
              for x in t["floss"]["ioc_findings"]]
    L += [f"- `{s[:90]}`" for s in t["floss"]["strings"][:20]] or ["- (no strings)"]

    L += ["", f"### Import analysis — {t['imports']['import_count']} imports"]
    if t["imports"]["combos"]:
        L += [f"- **combination:** {c}" for c in t["imports"]["combos"]]
    if t["imports"].get("imphash"):
        L.append(f"- **imphash:** `{t['imports']['imphash']}`")
    if t["imports"].get("tlsh"):
        L.append(f"- **TLSH:** `{t['imports']['tlsh']}`")
    L += [f"- `{i}`" for i in t["imports"]["list"][:20]] or ["- (no imports)"]

    if t["entropy"]:
        L += ["", "### Entropy / section"]
        L += [f"- {e['value']} ({e['kind']})" for e in t["entropy"]]

    if t.get("pe_metadata"):
        L += ["", "### PE metadata (signature presence is NOT verified)"]
        L += [f"- {m['kind']}: {m['value']}" for m in t["pe_metadata"]]

    L += ["", "## Limitations"] + [f"- {x}" for x in rep["limitations"]]
    return "\n".join(L)


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def _table(headers: list[str], rows: list[list[str]]) -> str:
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def render_html(rep: dict) -> str:
    """Readable, self-contained HTML report (no scripts, no external assets)."""
    ident = rep["identity"]
    v = rep["verdict"]
    t = rep["tools"]
    analyst = rep.get("analyst_summary") or {}
    level = str(v.get("level") or "unknown")
    color = {"high": "#b42318", "medium": "#b54708", "unknown": "#667085"}.get(level, "#667085")
    parts: list[str] = []
    parts.append(f'<header><div><h1>CrowbarAF Analysis Report</h1>'
                 f'<p class="muted">Generated {_esc(rep.get("generated_at", ""))}</p></div>'
                 f'<span class="badge" style="background:{color}">{_esc(level)}</span></header>')
    parts.append('<section class="card"><h2>Identity</h2><div class="grid">')
    for label, key in (("SHA-256", "sha256"), ("File type", "file_type"),
                       ("Architecture", "arch"), ("Packer", "packer"),
                       ("Route", "route")):
        parts.append(f'<div><span class="label">{_esc(label)}</span><code>{_esc(ident.get(key, ""))}</code></div>')
    parts.append("</div></section>")

    if rep.get("overview"):
        parts.append('<section class="card"><h2>Overview</h2>'
                     f'<p>{_esc(rep["overview"])}</p></section>')
    state = analyst.get("verdict") or v.get("state") or ""
    parts.append('<section class="card"><h2>Analyst summary</h2>')
    if analyst.get("warning"):
        parts.append(f'<p class="warn">Warning: {_esc(analyst["warning"])}</p>')
    parts.append(f'<p><span class="badge" style="background:{color}">{_esc(level)}</span> '
                 + (f'<code>{_esc(state)}</code>' if state else "") + '</p>')
    if v.get("note"):
        parts.append(f'<p>{_esc(v["note"])}</p>')
    signals = analyst.get("signals") or []
    parts.append('<p class="muted">Signals: '
                 + _esc(", ".join(f"{s.get('name')} ({s.get('strength')})"
                                  for s in signals) or "(none)") + '</p>')
    cov = v.get("coverage") or {}
    if cov:
        ratio = float(cov.get("ratio", 0) or 0)
        line = (f'Coverage: {_esc(cov.get("analyzed", 0))}/{_esc(cov.get("total", 0))} '
                f'({ratio:.0%}); decompiled: {_esc(cov.get("decompiled", "?"))}; '
                f'skipped: {_esc(cov.get("skipped", "?"))}')
        if cov.get("min_required") is not None:
            line += f'; minimum required: {float(cov["min_required"]):.0%}'
        parts.append(f'<p class="muted">{line}</p>')
    if v.get("unknown_reasons"):
        parts.append('<h3>Unknown reasons</h3><ul>' + "".join(f"<li>{_esc(x)}</li>" for x in v["unknown_reasons"]) + "</ul>")
    if analyst.get("why"):
        parts.append('<h3>Why</h3><ul>' + "".join(f"<li>{_esc(x)}</li>" for x in analyst["why"]) + "</ul>")
    if analyst.get("review_first"):
        parts.append('<h3>Review first</h3><ul>'
                     + "".join(f"<li>{_esc(x)}</li>" for x in analyst["review_first"]) + "</ul>")
    parts.append("</section>")

    parts.append('<section class="card"><h2>Evidence behind the verdict</h2>')
    evidence_rows = []
    for r in rep.get("verdict_evidence") or []:
        evidence_rows.append([
            _esc(r.get("signal")), _esc(r.get("strength")), _esc(r.get("source")),
            _esc(r.get("kind")), _esc(r.get("value")), f"<code>{_esc(r.get('address'))}</code>",
        ])
    parts.append(_table(["Signal", "Strength", "Source", "Kind", "Value", "Address"],
                        evidence_rows) if evidence_rows
                 else '<p class="empty">No evidence rows.</p>')
    parts.append("</section>")

    container = rep.get("container") or {}
    container_members = container.get("members") or []
    if container_members:
        parts.append('<section class="card"><h2>Container members</h2>')
        parts.append(f'<p class="muted">Executable members analyzed: '
                     f'{_esc(container.get("analyzed", 0))} of {len(container_members)}; '
                     f'encrypted/compressed blobs: {_esc(container.get("encrypted", 0))}</p>')
        container_rows = []
        for m in container_members:
            container_rows.append([
                _esc(m.get("name")), _esc(m.get("kind")), _esc(m.get("size", 0)),
                f"<code>{_esc(str(m.get('sha256') or '')[:16])}</code>",
                f"{_as_float(m.get('entropy')):.2f}",
                "yes" if m.get("analyzed") else "no",
                _esc(m.get("note")),
            ])
        parts.append(_table(["Name", "Kind", "Size", "SHA-256 (16)", "Entropy", "Analyzed",
                             "Note"], container_rows))
        parts.append("</section>")

    c2_review = v.get("c2_review") or {}
    c2_rows = []
    for c in c2_review.get("candidates") or []:
        funcs = ", ".join(str(x) for x in (c.get("functions") or []))
        c2_rows.append([
            _esc(c.get("label") or "unclear"),
            f"<code>{_esc(c.get('token'))}</code>",
            _esc(c.get("weight") or "—"),
            "yes" if c.get("verified") else "no",
            _esc(funcs or "—"),
            _esc(str(c.get("reason") or "")[:200]),
        ])
    if c2_rows:
        parts.append('<section class="card"><h2>C2 / URL candidates (manual review)</h2>'
                     '<p class="muted">LLM labels are advisory; they do not change the verdict.</p>')
        parts.append(_table(["Label", "Token", "Weight", "Verified", "Functions", "Reason"], c2_rows))
        parts.append("</section>")

    g = t.get("ghidra") or {}
    parts.append('<section class="card"><h2>Functions</h2>')
    parts.append(f'<p class="muted">Functions: {_esc(g.get("function_count", 0))}; '
                 f'decompiled: {_esc(g.get("decompiled", 0))}; '
                 f'call edges: {_esc(g.get("call_edges", 0))}; '
                 f'warnings: {_esc(g.get("decompile_warnings", 0))}</p>')
    hidden_stubs = int(g.get("hidden_stubs") or 0)
    if hidden_stubs:
        parts.append(f'<p class="muted">{hidden_stubs} code-less import/thunk stub(s) hidden</p>')
    rows = []
    for fn in (g.get("prioritized") or [])[:100]:
        rows.append([f"<code>{_esc(fn.get('offset', ''))}</code>", _esc(fn.get("name", "")),
                     _esc(fn.get("priority", 0)), _esc(fn.get("size", 0)),
                     "yes" if fn.get("interesting") else "-",
                     _esc(fn.get("llm_status") or "-"),
                     _esc(str(fn.get("llm_summary") or "")[:220])])
    parts.append(_table(["Offset", "Name", "Priority", "Size", "Interesting", "LLM status",
                         "LLM summary"], rows)
                 if rows else '<p class="empty">No functions.</p>')
    parts.append("</section>")

    ai = rep.get("ai")
    if ai:
        parts.append('<section class="card"><h2>AI commentary</h2><p class="warn">Model output is not authoritative; verify against evidence.</p>')
        claims = ai.get("claims") or []
        for status, title in CLAIM_GROUPS:
            bucket = [c for c in claims if c.get("status") == status]
            if not bucket:
                continue
            parts.append(f"<h3>{_esc(title)} ({len(bucket)})</h3><ul>")
            for c in bucket[:50]:
                parts.append(f"<li><code>{_esc(c.get('offset', ''))}</code> {_esc(str(c.get('text', ''))[:240])}</li>")
            parts.append("</ul>")
        if not claims:
            parts.append('<p class="empty">No claims.</p>')
        parts.append("</section>")

    parts.append('<section class="card"><h2>Tool output</h2>')
    yara = t.get("yara") or []
    parts.append(f'<h3>YARA ({len(yara)})</h3>')
    parts.append(_table(["Rule", "Address"], [[_esc(y.get("rule", "")), f"<code>{_esc(y.get('address', ''))}</code>"] for y in yara]) if yara else '<p class="empty">No YARA matches.</p>')
    capa = t.get("capa") or {}
    capa_rows = ([[_esc("rule"), _esc(x)] for x in capa.get("matched_rules", [])]
                 + [[_esc("ATT&CK"), _esc(x)] for x in capa.get("mitre_attack", [])]
                 + [[_esc("MBC"), _esc(x)] for x in capa.get("malware_behavior", [])])
    parts.append(f'<h3>capa ({len(capa_rows)})</h3>')
    parts.append(_table(["Type", "Value"], capa_rows) if capa_rows else '<p class="empty">No capabilities found.</p>')
    floss = t.get("floss") or {}
    parts.append(f'<h3>FLOSS ({_esc(floss.get("string_count", 0))} strings)</h3>')
    unverified = set(floss.get("ioc_unverified") or [])
    ioc_rows = []
    for x in floss.get("ioc_findings") or []:
        flag = ' <span class="warn">(Unverified)</span>' if x in unverified else ""
        ioc_rows.append([f"<code>{_esc(x)}</code>{flag}"])
    if ioc_rows:
        parts.append(_table(["IoC"], ioc_rows))
    strings = floss.get("strings") or []
    if strings:
        parts.append('<details><summary>String sample</summary><pre>' + _esc("\n".join(str(x) for x in strings[:50])) + '</pre></details>')

    imports = t.get("imports") or {}
    parts.append('<h3>Imports and grouping</h3>')
    meta = []
    if imports.get("imphash"):
        meta.append(f'<div><span class="label">imphash</span><code>{_esc(imports["imphash"])}</code></div>')
    if imports.get("tlsh"):
        meta.append(f'<div><span class="label">TLSH</span><code>{_esc(imports["tlsh"])}</code></div>')
    if meta:
        parts.append('<div class="grid">' + "".join(meta) + "</div>")
    if imports.get("combos"):
        parts.append('<ul>' + "".join(f"<li>{_esc(x)}</li>" for x in imports["combos"]) + "</ul>")
    parts.append(f'<p class="muted">Imports: {_esc(imports.get("import_count", 0))}</p>')
    if imports.get("list"):
        parts.append('<details><summary>Import list</summary><pre>' + _esc("\n".join(str(x) for x in imports["list"][:80])) + '</pre></details>')

    entropy = t.get("entropy") or []
    if entropy:
        parts.append('<h3>Entropy / section</h3><ul>'
                     + "".join(f"<li>{_esc(e.get('value'))} ({_esc(e.get('kind'))})</li>"
                               for e in entropy) + "</ul>")
    pe_metadata = t.get("pe_metadata") or []
    if pe_metadata:
        parts.append('<h3>PE metadata (signature presence is NOT verified)</h3><ul>'
                     + "".join(f"<li>{_esc(m.get('kind'))}: {_esc(m.get('value'))}</li>"
                               for m in pe_metadata) + "</ul>")
    parts.append("</section>")

    parts.append('<section class="card"><h2>Limitations</h2><ul>')
    for x in rep.get("limitations") or []:
        parts.append(f"<li>{_esc(x)}</li>")
    parts.append("</ul></section>")
    parts.append('<footer>CrowbarAF - deterministic evidence first. No result here is a guarantee of safety.</footer>')

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CrowbarAF report - {_esc(ident.get('sha256', '')[:16])}</title>
<style>
:root {{ --bg:#f5f7fb; --card:#fff; --text:#1d2939; --muted:#667085; --line:#e4e7ec; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--text); font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }}
header {{ max-width:1100px; margin:0 auto; padding:28px 24px 8px; display:flex; justify-content:space-between; gap:16px; align-items:flex-start; }}
h1 {{ margin:0; font-size:24px; letter-spacing:-.2px; }}
h2 {{ margin:0 0 12px; font-size:16px; }}
h3 {{ margin:18px 0 8px; font-size:14px; }}
main {{ max-width:1100px; margin:0 auto; padding:0 24px 40px; }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:18px 20px; margin-top:14px; box-shadow:0 1px 2px rgba(16,24,40,.04); }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:12px; }}
.label {{ display:block; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.5px; }}
code {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12.5px; overflow-wrap:anywhere; }}
pre {{ background:#0f172a; color:#e2e8f0; border-radius:8px; padding:12px; white-space:pre-wrap; overflow-wrap:anywhere; max-height:420px; overflow:auto; }}
.table-wrap {{ overflow:auto; }}
table {{ width:100%; border-collapse:collapse; }}
th, td {{ text-align:left; padding:7px 9px; border-bottom:1px solid var(--line); vertical-align:top; }}
th {{ color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.4px; }}
tr:last-child td {{ border-bottom:0; }}
.badge {{ display:inline-block; padding:4px 10px; border-radius:999px; color:#fff; font-weight:700; }}
.muted {{ color:var(--muted); }}
.warn {{ color:#b54708; font-weight:600; }}
.empty {{ color:var(--muted); }}
details {{ margin-top:10px; }} summary {{ cursor:pointer; color:var(--muted); }}
footer {{ max-width:1100px; margin:0 auto; padding:18px 24px 40px; color:var(--muted); font-size:12px; }}
@media print {{ body {{ background:#fff; }} .card {{ box-shadow:none; break-inside:avoid; }} details {{ display:block; }} }}
</style></head><body>
{''.join(parts)}
</body></html>"""

def _from_db(sha256: str) -> dict:
    import db
    detail = db.get_sample_details(sha256)
    if detail is None:
        raise SystemExit(f"Not found in DB: {sha256}")
    return {"sample": detail["sample"], "findings": detail["findings"],
            "source_code": detail["functions"], "analysis_report": detail.get("supervisor_report", ""),
            "verdict": detail.get("verdict", {})}


def main() -> None:
    ap = argparse.ArgumentParser(description="CrowbarAF tool report")
    ap.add_argument("state_json", nargs="?", help="state JSON (main.py output)")
    ap.add_argument("--db", help="sample sha256 in the DB")
    ap.add_argument("--trace", help="LLM trace JSON (for AI commentary)")
    ap.add_argument("--format", choices=["md", "html", "json"], default="md")
    ap.add_argument("--out", help="output directory (stdout if omitted)")
    args = ap.parse_args()

    if args.db:
        state = _from_db(args.db)
    elif args.state_json:
        with open(args.state_json, encoding="utf-8") as fh:
            state = json.load(fh)
    else:
        ap.error("state_json or --db is required")

    trace = None
    trace_path = args.trace
    if not trace_path:
        m = re.search(r"Trace:\s*(\S+\.json)", state.get("intent_analysis", "") or "")
        if m:
            trace_path = m.group(1)
    if trace_path and os.path.isfile(trace_path):
        with open(trace_path, encoding="utf-8") as fh:
            trace = json.load(fh)

    rep = build(state, trace)
    out = {"md": render_markdown, "html": render_html, "json": render_json}[args.format](rep)

    if args.out:
        os.makedirs(args.out, exist_ok=True)
        ext = {"md": "md", "html": "html", "json": "json"}[args.format]
        path = os.path.join(args.out, f"{rep['identity']['sha256'][:16] or 'report'}.{ext}")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(out)
        print(path)
    else:
        sys.stdout.write(out + "\n")


if __name__ == "__main__":
    main()
