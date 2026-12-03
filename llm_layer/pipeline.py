"""LLM layer orchestration: bottom-up, level-by-level parallel summarization + cache."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from .batch import summarize_batch
from .cache import SummaryCache
from .client import LLMClient, LLMResult
from .context import (findings_for, must_include_offsets, normalize_address,
                      select_with_reasons)
from .summarize import summarize_function
from .trace import Tracer
from .traverse import scc_levels
from .types import Finding, FunctionInfo, FunctionSummary
from .verdict import apply_fail_closed, linked_critical_ids
ZERO_RESULT = LLMResult(content="", prompt_tokens=0, completion_tokens=0)


@dataclass
class AnalysisResult:
    summaries: dict[str, FunctionSummary] = field(default_factory=dict)
    total_prompt_tokens: int = 0
    total_completion_tokens: int = 0
    calls: int = 0
    cache_hits: int = 0
    total_cost_usd: float = 0.0
    total_allowance: float = 0.0
    billing_source: str = ""
    truncated_calls: int = 0
    failures: list[str] = field(default_factory=list)
    per_function: dict[str, dict] = field(default_factory=dict)
    must_include: list[str] = field(default_factory=list)
    trace: Tracer | None = None

    def token_total(self) -> int:
        return self.total_prompt_tokens + self.total_completion_tokens


def analyze(
    functions: list[FunctionInfo],
    findings: list[Finding],
    client: LLMClient,
    budget_tokens: int = 6000,
    skip_library: bool = True,
    tracer: Tracer | None = None,
    total_budget_tokens: int | None = None,
    max_workers: int = 1,
    cache: SummaryCache | None = None,
    max_retries: int = 2,
    low_priority_budget: int | None = None,
    low_priority_threshold: int = 1,
    min_priority: int = 0,
    batch_size: int = 1,
    single_pass: bool = False,
) -> AnalysisResult:
    """Summarize all functions bottom-up.

    budget_tokens       : per-function context budget
    total_budget_tokens : (optional) selection budget for the run; low priorities are skipped
    max_workers         : parallelism for independent functions at the same level
    cache               : SummaryCache (memoization)
    low_priority_budget : (optional) small budget for functions below the threshold
                          (soft elimination instead of SKIP)
    """
    tracer = tracer or Tracer(
        model=getattr(client, "model", ""), provider=getattr(client, "provider", ""),
        budget_tokens=budget_tokens, skip_library=skip_library,
    )

    must = must_include_offsets(functions, findings)
    # Address-less critical findings tied to specific functions fail-close only those (S13).
    linked = linked_critical_ids(findings, functions)
    must_norm = {normalize_address(x) for x in must}
    if must:
        tracer.event("must_include", offsets=sorted(must))

    if total_budget_tokens is not None:
        fns, skipped = select_with_reasons(functions, total_budget_tokens, skip_library,
                                           min_priority, must)
        for fn, reason in skipped:
            tracer.skipped(fn, reason)
    else:
        fns = []
        for f in functions:
            is_must = normalize_address(f.offset) in must_norm
            if skip_library and f.is_library and not is_must:
                tracer.skipped(f, "library")
            elif (f.priority or 0) < min_priority and not is_must:
                tracer.skipped(f, "priority")
            else:
                fns.append(f)

    by_offset = {f.offset: f for f in fns}
    result = AnalysisResult(must_include=sorted(must))

    if single_pass:
        # One prompt for the whole (small) sample. Bypass SCC levels because the
        # point is to avoid per-level prompt overhead; use only when it fits.
        batch_size = max(1, len(fns))
        levels = [[set(by_offset)]]
    else:
        levels = scc_levels(fns)

    for level_idx, level in enumerate(levels):
        tasks = [off for scc in level for off in scc]
        tracer.event("level", level=level_idx, tasks=len(tasks))
        snapshot = dict(result.summaries)  # functions at the same level must not affect each other

        if batch_size > 1:
            chunks = [tasks[start:start + batch_size]
                      for start in range(0, len(tasks), batch_size)]

            def run_batch(chunk: list[str]):
                group = [by_offset[o] for o in chunk]
                notes: dict[str, list[str]] = {}
                for fn in group:
                    notes[fn.offset] = [
                        snapshot[c].note() for c in fn.callees
                        if c in snapshot and not snapshot[c].analysis_failed
                    ]
                t0 = time.monotonic()
                try:
                    summaries, res, stats = summarize_batch(
                        client, group, findings, budget_tokens, max_retries,
                        callee_notes=notes)
                except Exception as exc:  # noqa: BLE001
                    return (chunk, None, None, {}, time.monotonic() - t0,
                            f"{type(exc).__name__}: {exc}")
                return (chunk, summaries, res, stats, time.monotonic() - t0, None)

            if max_workers > 1 and len(chunks) > 1:
                with ThreadPoolExecutor(max_workers=max_workers) as ex:
                    futures = [ex.submit(run_batch, chunk) for chunk in chunks]
                    # Collect in submission order so merging stays deterministic.
                    batch_outcomes = [f.result() for f in futures]
            else:
                batch_outcomes = [run_batch(chunk) for chunk in chunks]

            for chunk, summaries, res, stats, duration, error in batch_outcomes:
                if error or summaries is None or res is None:
                    result.failures.extend(f"{o}: {error}" for o in chunk)
                    for o in chunk:
                        result.summaries[o] = FunctionSummary(offset=o, summary="(could not be analyzed)",
                                                         analysis_failed=True)
                    tracer.event("batch_error", offsets=chunk, error=(error or "")[:200])
                    continue
                group = [by_offset[o] for o in chunk]
                result.calls += 1
                result.total_prompt_tokens += (res.prompt_tokens or 0)
                result.total_completion_tokens += (res.completion_tokens or 0)
                result.total_cost_usd += (res.cost_usd or 0)
                result.total_allowance += (res.allowance or 0)
                if res.billing_source:
                    result.billing_source = res.billing_source
                if res.finish_reason == "length":
                    result.truncated_calls += 1
                # Batch prompts have no individual child summaries; keep the
                # same trace shape so coverage/claim reports stay correct.
                per_fn_stats = {
                    **stats,
                    "estimated_tokens": max(0, (stats.get("estimated_tokens") or 0) // len(group)),
                    "batch": True,
                    "json_ok": stats.get("json_ok"),
                }
                for fn in group:
                    summary = summaries.get(fn.offset) or FunctionSummary(
                        offset=fn.offset, summary="(could not be analyzed)", analysis_failed=True)
                    summary = apply_fail_closed(summary, fn, findings, linked)
                    result.summaries[fn.offset] = summary
                    result.per_function[fn.offset] = {
                        **per_fn_stats,
                        "prompt_tokens": res.prompt_tokens,
                        "completion_tokens": res.completion_tokens,
                        "cached": False,
                        "fail_closed": summary.fail_closed,
                    }
                    tracer.analyzed(
                        fn, {**per_fn_stats, "fail_closed": summary.fail_closed}, res, summary, duration,
                        children=[],
                        n_findings=len(findings_for(fn, findings)),
                    )
                tracer.event("batch", offsets=chunk, tokens=res.prompt_tokens or 0)
            continue

        def run_one(offset: str):
            fn = by_offset[offset]
            callee_summaries = [snapshot[c] for c in fn.callees if c in snapshot]
            if cache is not None:
                hit = cache.get(fn)
                if hit is not None:
                    return offset, hit, ZERO_RESULT, {"cached": True, "json_ok": True}, 0.0, None
            fn_budget = budget_tokens
            if low_priority_budget is not None and (fn.priority or 0) < low_priority_threshold:
                fn_budget = low_priority_budget
            if normalize_address(fn.offset) in must_norm:
                fn_budget = budget_tokens  # must-include gets the full budget
            t0 = time.monotonic()
            try:
                summary, res, stats = summarize_function(
                    client, fn, callee_summaries, findings, fn_budget, max_retries)
                summary = apply_fail_closed(summary, fn, findings, linked)
                stats["fail_closed"] = summary.fail_closed
                return offset, summary, res, stats, time.monotonic() - t0, None
            except Exception as exc:  # noqa: BLE001
                return offset, None, None, {}, time.monotonic() - t0, f"{type(exc).__name__}: {exc}"

        if max_workers > 1 and len(tasks) > 1:
            with ThreadPoolExecutor(max_workers=max_workers) as ex:
                futures = [ex.submit(run_one, off) for off in tasks]
                outcomes = [f.result() for f in as_completed(futures)]
        else:
            outcomes = [run_one(off) for off in tasks]

        for offset, summary, res, stats, duration, error in outcomes:
            fn = by_offset[offset]
            if error or summary is None:
                result.failures.append(f"{offset}: {error}")
                result.summaries[offset] = FunctionSummary(offset=offset, summary="(could not be analyzed)",
                                                            analysis_failed=True)
                tracer.event("error", offset=offset, error=(error or "")[:200])
                continue
            cached = bool(stats.get("cached"))
            result.summaries[offset] = summary
            if cached:
                result.cache_hits += 1
            else:
                result.calls += 1
                result.total_prompt_tokens += (res.prompt_tokens or 0)
                result.total_completion_tokens += (res.completion_tokens or 0)
                result.total_cost_usd += (res.cost_usd or 0)
                result.total_allowance += (res.allowance or 0)
                if res.billing_source:
                    result.billing_source = res.billing_source
                if res.finish_reason == "length":
                    result.truncated_calls += 1
                if cache is not None:
                    cache.put(fn, summary)
            result.per_function[offset] = {
                **stats,
                "prompt_tokens": res.prompt_tokens,
                "completion_tokens": res.completion_tokens,
                "cached": cached,
            }
            tracer.analyzed(
                fn, stats, res, summary, duration,
                children=[c.offset for c in snapshot.values() if c.offset in fn.callees],
                n_findings=len(findings_for(fn, findings)),
                cached=cached,
            )

    if cache is not None:
        cache.save()

    tracer.finalize(result)
    result.trace = tracer
    return result
