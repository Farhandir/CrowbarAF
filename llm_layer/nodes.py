"""LLM counterparts of the LangGraph nodes.

The ai_* functions in nodes.py call this module. This keeps the LLM layer
separate from the pipeline code and testable.
"""
from __future__ import annotations

import logging
import os

from .anonymize import anonymize_functions
from .c2_triage import (collect_c2_candidates, deterministic_review, sort_review,
                        triage_c2_candidates)
from .factory import from_env
from .pipeline import analyze
from .purpose import vote_purpose
from .types import Finding, FunctionInfo
from .verdict import GHIDRA_FIRST_ACTION, SCRIPT_INCONCLUSIVE_REASON, compute_verdict

logger = logging.getLogger(__name__)


def _c2_triage_enabled() -> bool:
    """Advisory C2 triage is off by default (it would send sample URL/IP candidates to the LLM);
    CROWBAR_LLM_C2_TRIAGE=1 enables it."""
    return os.getenv("CROWBAR_LLM_C2_TRIAGE", "").strip().lower() in (
        "1", "true", "yes", "on")


def _anonymize_enabled() -> bool:
    """Author-chosen names are hidden from the LLM by default; CROWBAR_LLM_ANONYMIZE=0 disables it."""
    return os.getenv("CROWBAR_LLM_ANONYMIZE", "1").strip().lower() not in (
        "0", "false", "no", "off")


def _purpose_enabled() -> bool:
    """Whole-program purpose assessment is on by default; CROWBAR_LLM_PURPOSE=0 disables it."""
    return os.getenv("CROWBAR_LLM_PURPOSE", "1").strip().lower() not in (
        "0", "false", "no", "off")


def _to_function_infos(state, include_empty: bool = False) -> list[FunctionInfo]:
    out = []
    for d in getattr(state, "source_code", []) or []:
        # Call-graph records Ghidra did not decompile (c_code "") are not sent to
        # the LLM, but they must still count in coverage.
        if not include_empty and not (getattr(d, "c_code", "") or "").strip():
            continue
        out.append(FunctionInfo(
            offset=getattr(d, "offset", ""),
            name=getattr(d, "name", ""),
            c_code=getattr(d, "c_code", ""),
            priority=getattr(d, "priority", 0),
            size=getattr(d, "size", 0),
            is_library=getattr(d, "is_library", False),
            callees=list(getattr(d, "callees", []) or []),
            xrefs=list(getattr(d, "xrefs", []) or []),
            decompile_warnings=list(getattr(d, "decompile_warnings", []) or []),
            iocs=list(getattr(d, "iocs", []) or []),
        ))
    return out


def _to_findings(state) -> list[Finding]:
    """Convert state.findings to the LLM layer type (merging is done in the pipeline)."""
    findings = [
        Finding(
            source=f.source,
            kind=f.kind,
            value=f.value,
            address=f.address or None,  # empty address = global finding (applies to all functions)
            confidence=f.confidence,
            finding_id=getattr(f, "finding_id", "") or "",
            verified=bool(getattr(f, "verified", True)),
        )
        for f in getattr(state, "findings", []) or []
    ]
    # Per-function capa hits are evidence for that function even when no global
    # capa finding carried the address.
    seen = {(f.source, f.value, f.address) for f in findings}
    for d in getattr(state, "source_code", []) or []:
        offset = getattr(d, "offset", "") or ""
        for rule in getattr(d, "capa_hits", []) or []:
            value = str(rule)
            address = offset or None
            key = ("capa", value, address)
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(source="capa", kind="rule", value=value,
                                    address=address, confidence=1.0))
    return findings


def _c2_review(findings, functions, client, lazy_client: bool = False) -> dict:
    """Advisory C2 candidate review; never changes the verdict.

    With ``lazy_client`` the LLM client is created only when there are candidates and the
    triage is enabled; if it cannot be created the deterministic labels are kept.
    """
    candidates = collect_c2_candidates(findings, functions)
    review = None
    if candidates and _c2_triage_enabled():
        if client is None and lazy_client:
            try:
                client = from_env()
            except Exception as exc:  # noqa: BLE001 - advisory step must not break the verdict
                logger.warning("[c2_triage] no LLM client (%s); deterministic labels only",
                               type(exc).__name__)
        if client is not None:
            review = triage_c2_candidates(candidates, client)
    if review is None:
        review = deterministic_review(candidates)
    return {
        "candidates": sort_review(review["candidates"]),
        "llm": review["llm"],
        "prompt_tokens": review["prompt_tokens"],
        "completion_tokens": review["completion_tokens"],
        "error": review["error"],
    }


def run_reverser(state, client=None, budget_tokens: int = 6000) -> dict:
    """ai_reverser_agent: bottom-up function summarization."""
    import time

    all_functions = _to_function_infos(state, include_empty=True)
    functions = [f for f in all_functions if (f.c_code or "").strip()]
    findings = _to_findings(state)
    tool_failures = list(getattr(state, "tool_errors", None) or [])
    # Older states (before tool_errors existed) only carry the capa error in capabilities.
    capabilities = getattr(state, "capabilities", None)
    if (isinstance(capabilities, dict) and capabilities.get("error")
            and not any(str(f).startswith("capa:") for f in tool_failures)):
        tool_failures.append(f"capa: {capabilities['error']}")
    if not functions:
        verdict = compute_verdict(all_functions, findings, {}, tool_failures=tool_failures)
        route = (getattr(getattr(state, "sample", None), "route", "") or "").lower()
        if route == "script":
            # Scripts are never decompiled: the Ghidra hint does not apply.
            verdict["next_actions"] = [a for a in verdict["next_actions"] if a != GHIDRA_FIRST_ACTION]
            # Only an unknown verdict needs this explanation; a review or malicious verdict
            # already rests on the static script findings.
            if (verdict["verdict"] == "unknown"
                    and SCRIPT_INCONCLUSIVE_REASON not in verdict["unknown_reasons"]):
                verdict["unknown_reasons"].append(SCRIPT_INCONCLUSIVE_REASON)
        # Scripts (and empty decompiles) still get the advisory C2 triage; the client is
        # created only when there is something to triage.
        verdict["c2_review"] = _c2_review(findings, all_functions, client, lazy_client=True)
        return {"intent_analysis": "No functions to analyze (empty Ghidra output).",
                "verdict": verdict}

    # The LLM and the claim verifier see neutral names; verdict and state keep the originals.
    llm_functions, c2_functions = functions, all_functions
    if _anonymize_enabled():
        symbols = getattr(state, "author_symbols", None) or {}
        llm_functions = anonymize_functions(functions, all_functions, symbols)
        c2_functions = anonymize_functions(all_functions, all_functions, symbols)

    client = client or from_env()
    max_workers = int(os.getenv("CROWBAR_LLM_MAX_WORKERS", "1"))
    cache_path = os.getenv("CROWBAR_LLM_CACHE", "")
    cache = None
    if cache_path:
        from .cache import SummaryCache
        cache = SummaryCache(cache_path)
    low_budget = int(os.getenv("CROWBAR_LLM_LOW_PRIORITY_BUDGET", "0")) or None
    min_priority = int(os.getenv("CROWBAR_LLM_MIN_PRIORITY", "0"))
    batch_size = int(os.getenv("CROWBAR_LLM_BATCH_SIZE", "1"))
    single_pass = os.getenv("CROWBAR_LLM_SINGLE_PASS", "0").strip().lower() \
        in ("1", "true", "yes", "on")
    single_pass_max = int(os.getenv("CROWBAR_LLM_SINGLE_PASS_MAX", "40"))
    use_single_pass = single_pass and len(functions) <= single_pass_max
    batch_size = max(1, batch_size)
    result = analyze(llm_functions, findings, client, budget_tokens=budget_tokens,
                     max_workers=max_workers, cache=cache,
                     low_priority_budget=low_budget, min_priority=min_priority,
                     batch_size=batch_size, single_pass=use_single_pass)

    # write llm_summary values back to state
    updated = []
    for d in state.source_code:
        s = result.summaries.get(d.offset)
        updated.append(d.model_copy(update={"llm_summary": s.summary if s else ""}))

    # save the trace
    trace_path = None
    if result.trace is not None:
        try:
            outdir = os.getenv("CROWBAR_LLM_TRACE_DIR", "runs")
            ts = time.strftime("%Y%m%d-%H%M%S")
            trace_path = result.trace.save(os.path.join(outdir, f"llm_trace_{ts}.json"))
        except Exception:  # noqa: BLE001 - trace saving must not crash the flow
            trace_path = None

    # intent analysis: suspicious functions + verified claims
    lines = []
    for off, s in result.summaries.items():
        if s.suspicious:
            lines.append(f"- {s.name_or_offset()} ({off}): {s.summary[:160]}")
    verified = sum(1 for s in result.summaries.values()
                   for c in s.claims if c.status.startswith("verified"))
    unverified = sum(1 for s in result.summaries.values()
                     for c in s.claims if c.status == "unverified")
    intent = (
        f"{len(result.summaries)} functions summarized; "
        f"suspicious={sum(1 for s in result.summaries.values() if s.suspicious)}; "
        f"verified claims={verified}, unverified={unverified}; "
        f"tokens={result.token_total()}."
        + (f" Trace: {trace_path}" if trace_path else "")
        + "\n"
        + ("\n".join(lines) if lines else "No suspicious functions found.")
    )
    packer = (getattr(getattr(state, "sample", None), "packer", "") or "").lower()
    packed = packer not in ("", "none", "unknown") and (
        not functions or all(f.is_library for f in functions))
    two_signal = os.getenv("CROWBAR_TWO_SIGNAL_MALICIOUS", "1").strip().lower() \
        not in ("0", "false", "no", "off")
    # Only needed when a function looks suspicious: it can explain that signal, nothing else.
    purpose = None
    if _purpose_enabled() and any(s.suspicious for s in result.summaries.values()):
        caps = capabilities.get("matched_rules") if isinstance(capabilities, dict) else None
        purpose = vote_purpose(
            llm_functions, result.summaries, findings, client,
            file_type=getattr(getattr(state, "sample", None), "file_type", "") or "",
            capa_rules=[str(r) for r in caps or []],
            votes=int(os.getenv("CROWBAR_LLM_PURPOSE_VOTES", "9")))
    verdict = compute_verdict(all_functions, findings, result.summaries,
                              packed=packed, analysis_failures=result.failures,
                              tool_failures=tool_failures,
                              require_two_signals=two_signal, purpose=purpose,
                              program_functions=getattr(state, "program_functions", 0) or 0)
    if purpose is not None:
        verdict["purpose"] = purpose
    truncated = getattr(client, "truncated_calls", 0)
    if isinstance(truncated, int) and truncated:
        verdict["llm_truncated_calls"] = truncated
    retries = getattr(client, "http_retries", None)
    if isinstance(retries, int):
        verdict["llm_http_retries"] = retries  # measurement only, not evidence
    # Advisory only: the labels are reported, never fed back into the verdict.
    verdict["c2_review"] = _c2_review(findings, c2_functions, client)
    return {"source_code": updated, "intent_analysis": intent, "verdict": verdict}


def run_supervisor(state) -> dict:
    """ai_supervisor_agent: deterministic synthesis (evidence vs no-evidence)."""
    summaries = list(getattr(state, "source_code", []) or [])

    evidence = [
        f"{f.source}/{f.kind}: {f.value}" + (f" @ {f.address}" if f.address else "")
        for f in getattr(state, "findings", []) or []
    ]

    summarized = [d for d in summaries if getattr(d, "llm_summary", "")]
    confidence = "high" if evidence else ("medium" if summarized else "low")

    lines = ["# CrowbarAF Analysis Report", ""]
    v = getattr(state, "verdict", {}) or {}
    if v:
        cov = v.get("coverage", {}) or {}
        lines += [
            f"- **Verdict:** `{v.get('verdict', 'unknown')}`",
            f"- **Coverage:** {cov.get('analyzed', 0)}/{cov.get('total', 0)} functions "
            f"({float(cov.get('ratio', 0.0)):.0%})",
        ]
    lines += [
        f"- **Evidence items:** {len(evidence)}",
        f"- **Summarized functions:** {len(summarized)}",
        f"- **Overall confidence:** {confidence}",
    ]
    if v.get("reasons"):
        lines.append("- **Reasons:** " + "; ".join(v["reasons"]))
    if v.get("unknown_reasons"):
        lines.append("- **Unknown because:** " + "; ".join(v["unknown_reasons"]))
    if v.get("next_actions"):
        lines.append("- **Next:** " + "; ".join(v["next_actions"]))
    lines += ["", "## Deterministic evidence"]
    lines += [f"- {e}" for e in evidence] or ["- (no evidence found)"]
    lines += ["", "## Function summaries"]
    lines += [f"- `{d.offset}` {getattr(d, 'name', '')}: {d.llm_summary[:160]}" for d in summarized] \
        or ["- (no summaries)"]
    if not evidence:
        lines += ["", "> **Warning:** No deterministic evidence. This sample is "
                      "'unknown', not 'clean'; manual review is required."]
    return {"analysis_report": "\n".join(lines)}
