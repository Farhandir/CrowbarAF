"""Deterministic file-level verdict and fail-closed policy.

Four states (never "clean"):
  malicious     : suspicious function(s) or a high-authority (YARA) finding
  needs_review  : medium-authority evidence (capa/import combo/IoC), a C2-like
                  URL/IP token, or a conflict
  unknown       : coverage too low, packed, tool failure, no functions
  no_evidence   : covered surface analyzed, no malicious evidence found

C2-like detection is token based: a finding is only critical when it contains a
URL/IP that is not a known schema/signature host or a version-like dotted number.
In the file verdict, an IP (raw or URL host) is the strong "c2" signal; a finding whose
only tokens are domain-name URLs is the medium "url" signal (still critical/fail-closed).
The LLM is one source and never makes a sample malicious on its own. Its
high-confidence tier (a large enough analyzed surface, several suspicious functions,
at least three canonical behavior classes; free-text behavior strings do not count)
only adds an explanation to a needs_review verdict.

Integrity: a critical finding with ``verified=False`` (a statically extracted text IoC
that is not present in the file bytes) is never evidence for "malicious"; it only
escalates the verdict to needs_review (and still overrides a benign LLM verdict).
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
from urllib.parse import urlsplit

from .types import Finding, FunctionInfo, FunctionSummary

MALICIOUS = "malicious"
NEEDS_REVIEW = "needs_review"
UNKNOWN = "unknown"
NO_EVIDENCE = "no_evidence"

# URL schemes that can carry a C2 endpoint. Trailing punctuation is stripped.
_URL_TOKEN_RE = re.compile(r"\b(?:https?|ftp|tcp)://[^\s'\"<>]+", re.IGNORECASE)
# Strict dotted-quad: four 0-255 octets that are not part of a longer dotted or
# numeric sequence (so "1.2.3.4.5" and "311.2.3.4" are not addresses).
_IPV4_RE = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)){3}(?![\d]|\.\d)"
)
_VERSION_CONTEXT_RE = re.compile(
    r"(?:version|ver|fileversion|productversion|assemblyversion)\s*[=:]?\s*[\"']?$",
    re.IGNORECASE,
)
_VERSION_V_CONTEXT_RE = re.compile(r"\bv$", re.IGNORECASE)
# Documentation ranges (RFC 5737): never routable, they only appear in examples and comments.
_DOC_NETS = tuple(ipaddress.ip_network(n) for n in
                  ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
_DER_TAIL_RE = re.compile(r"(?<=[a-z])0[0-9a-z]{0,2}$")

# XML namespaces / signature infrastructure that regularly appears in PE
# manifests and version resources; a URL on one of these hosts is not C2.
BENIGN_URL_HOSTS = (
    "schemas.microsoft.com", "schemas.xmlsoap.org", "schemas.openxmlformats.org",
    "w3.org", "nsis.sf.net", "ns.adobe.com", "purl.org", "crl.microsoft.com",
    "digicert.com", "verisign.com", "symcb.com", "symcd.com", "globalsign.com",
    "globalsign.net", "sectigo.com", "usertrust.com", "comodoca.com",
)

_BENIGN_CLAIM = ("benign", "clean", "not malicious", "no malicious", "signed",
                 "harmless", "no threat", "0/70", "safe")

# YARA is the only source that can stand alone as "malicious".
HIGH_AUTHORITY = {"yara"}
# Dual-use / supporting signals: they can require review, not a malicious verdict.
MEDIUM_AUTHORITY = {"capa", "import_combo", "ioc", "script"}
# Sources whose URL/IPv4 values are checked for C2-like tokens.
C2_SOURCES = ("floss", "ioc", "script")
# Static script analysis: only a dangerous API chain is a behavior signal of its own;
# script url/ip findings feed the C2 check, so one string never counts twice.
# A dangerous chain found after static deobfuscation and an embedded PE are behavior signals too,
# as is an LNK deception trick (padded hidden arguments, document icon on an interpreter).
SCRIPT_SIGNAL_KINDS = {"combo", "deobf_combo", "embedded_pe", "lnk_deception"}
# Encrypted blob the script carries: explains an "unknown", never counts as evidence.
ENCRYPTED_PAYLOAD_KIND = "encrypted_payload"
# Opaque data after a clean script prefix (S-13): explains the layout, never evidence.
APPENDED_DATA_KIND = "appended_data"
# Script samples have no decompiled functions; an "unknown" means the static script findings
# were inconclusive (for example obfuscation that static deobfuscation could not open).
SCRIPT_INCONCLUSIVE_REASON = "script sample: static script findings inconclusive (no decompilable code)"
GHIDRA_FIRST_ACTION = "run Ghidra decompilation first"
# Plain file I/O: almost every program does it, so on its own it is not a reason for review.
# Deliberately short; any capa value that is not listed here still requires review.
ORDINARY_CAPA = frozenset({
    "create or open file", "read file on linux", "read file on windows",
    "write file on linux", "write file on windows",
    "c0016 - create file (file system)", "c0051 - read file (file system)",
    "c0052 - writes file (file system)",
})
CONFIDENCE_FLOOR = 0.7
LLM_MIN_SUSPICIOUS = int(os.getenv("CROWBAR_LLM_MIN_SUSPICIOUS", "3"))
LLM_MIN_BEHAVIORS = int(os.getenv("CROWBAR_LLM_MIN_BEHAVIORS", "3"))
LLM_MIN_COVERAGE = float(os.getenv("CROWBAR_LLM_MIN_COVERAGE", "0.6"))
# A handful of functions is too small a surface for the LLM high-confidence tier.
LLM_MIN_ANALYZED = int(os.getenv("CROWBAR_LLM_MIN_ANALYZED", "20"))

# LLM summaries are one signal; multiple distinct behavior classes are required
# before a single-source LLM verdict may be promoted to malicious. Only these
# canonical labels count (not free-text behavior strings).
BEHAVIOR_KEYWORDS = {
    "persistence": ("persist", "cron", "systemd", "rc.local", "watchdog", "init"),
    "execution": ("exec", "system(", "shell", "spawn", "fork", "subprocess"),
    "network": ("socket", "connect", "c2", "http", "dns", "bot", "network"),
    "process": ("kill", "process", "pid", "locker", "watchdog"),
    "file": ("file", "unlink", "delete", "hidden", "copy", "drop"),
    "memory": ("mmap", "memory", "inject", "virtualalloc", "protect"),
}


def finding_id(f: Finding) -> str:
    if f.finding_id:  # nodes.compute_finding_id: same identity as DB/state
        return f.finding_id
    raw = f"{f.source}|{f.kind}|{f.value}|{f.address}"
    return "f_" + hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:12]


def _ip_token_is_benign(token: str, before: str) -> bool:
    """True for infrastructure/version-like addresses, not routable C2 endpoints."""
    try:
        ip = ipaddress.ip_address(token)
    except ValueError:
        return False
    if not isinstance(ip, ipaddress.IPv4Address):
        return False
    if (ip.is_multicast or ip.is_loopback or ip.is_unspecified
            or ip.is_reserved or ip.is_link_local or any(ip in net for net in _DOC_NETS)):
        return True
    octets = token.split(".")
    # Last octet 0/255: network/broadcast, and what 4-part versions look like.
    if octets[-1] in ("0", "255"):
        return True
    # All single-digit octets ("7.4.1.3", "1.1.2.1"): versions/OIDs. This also drops public
    # resolvers such as 1.1.1.1 / 8.8.8.8, which are not C2 endpoints either.
    if all(len(o) == 1 for o in octets):
        return True
    # Version context: "FileVersion 6.1.7601.17514", "v2.4.1.3".
    if _VERSION_CONTEXT_RE.search(before) or _VERSION_V_CONTEXT_RE.search(before):
        return True
    return False


def _url_token_is_benign(token: str) -> bool:
    try:
        host = (urlsplit(token).hostname or "").lower()
    except ValueError:
        return False  # malformed: keep fail-closed
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if isinstance(ip, ipaddress.IPv4Address):
        return _ip_token_is_benign(host, "")
    if ip is not None:
        return False  # IPv6 literal: keep fail-closed
    # No dot: not a resolvable public host ("http://Mozilla/5.0", "https://H"); typically Go
    # string-table fragments glued to a scheme.
    if "." not in host:
        return True
    # Certificate (DER) data glues the next ASN.1 byte to the URL: "ocsp.digicert.com0A".
    # Only used for the allowlist check.
    candidates = {host, _DER_TAIL_RE.sub("", host)}
    return any(h == benign or h.endswith("." + benign)
               for h in candidates for benign in BENIGN_URL_HOSTS)


def c2_like_tokens(value: str) -> list[str]:
    """Non-benign URL/IPv4 tokens in ``value``, deduplicated and in source order.

    Manifest namespaces, schema/signature URLs and version-like dotted numbers
    are excluded so they do not become critical "c2" findings.
    """
    text = value or ""
    found: list[tuple[int, str]] = []
    url_spans: list[tuple[int, int]] = []
    for match in _URL_TOKEN_RE.finditer(text):
        token = match.group(0).rstrip(".,;)]}")
        if not token:
            continue
        url_spans.append((match.start(), match.end()))
        if _url_token_is_benign(token):
            continue
        found.append((match.start(), token))
    for match in _IPV4_RE.finditer(text):
        # An IP that is part of a URL was already handled (or excluded) above.
        if any(start <= match.start() < end for start, end in url_spans):
            continue
        token = match.group(0)
        if _ip_token_is_benign(token, text[:match.start()]):
            continue
        found.append((match.start(), token))

    found.sort(key=lambda item: item[0])
    out: list[str] = []
    seen: set[str] = set()
    for _, token in found:
        if token not in seen:
            seen.add(token)
            out.append(token)
    return out


def token_has_ip_host(token: str) -> bool:
    """True for a raw IP token or a URL whose host is an IP literal; malformed URLs count as IP."""
    host = token
    if "://" in token:
        try:
            host = urlsplit(token).hostname or ""
        except ValueError:
            return True  # malformed: keep fail-closed (strong)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


# Private (RFC 1918) ranges. Explicit list: ``ip.is_private`` also covers documentation ranges.
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in
                      ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
# Text before a token that sits inside an SVG path attribute (d="M2 9 ... 0-1.5.75.75").
_SVG_PATH_RE = re.compile(r"<path\b[^<>]*\bd=[\"'][^\"'<>]*$", re.IGNORECASE)

# X.509 attribute/extension and Curve25519/448 OIDs ("2.5.4.10", "2.5.29.17", "1.3.101.110").
_OID_RE = re.compile(r"(?:2\.5\.4|2\.5\.29|1\.3\.101)\.\d{1,3}")
# JSON version field ("version": "1.14.4.1") and the bounds of a version range ("[,2.2.185.7]").
_JSON_VERSION_RE = re.compile(r"\"version\"\s*:\s*\"$", re.IGNORECASE)
_VERSION_RANGE_OPEN = "[,"


def _is_version_or_path_context(text: str, start: int, end: int) -> bool:
    """The dotted number at ``text[start:end]`` is a version field/range or an SVG coordinate."""
    before = text[:start]
    if _SVG_PATH_RE.search(before):
        return True
    if _JSON_VERSION_RE.search(before) and text[end:end + 1] == '"':
        return True
    return before.endswith(_VERSION_RANGE_OPEN) and text[end:end + 1] == "]"


def _is_weak_ip_token(token: str, text: str) -> bool:
    """A LAN address, OID, version field or SVG coordinate run: not a strong C2 endpoint on its own.

    The token is kept as medium evidence, never dropped: an attacker can also write an address
    in a version field.
    """
    host = token
    if "://" in token:
        try:
            host = urlsplit(token).hostname or ""
        except ValueError:
            return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if any(ip in net for net in _PRIVATE_NETS):
        return True
    # Every occurrence must be in such a context; one use outside it keeps the token strong.
    # A port or path after an OID-like number ("2.5.4.10:443") means it is used as an address.
    spots = [m.span() for m in re.finditer(re.escape(token), text)]
    if _OID_RE.fullmatch(token):
        return not any(re.match(r":\d|/", text[end:]) for _, end in spots)
    return bool(spots) and all(_is_version_or_path_context(text, a, b) for a, b in spots)


def is_domain_url_finding(f: Finding) -> bool:
    """A critical finding whose only C2-like evidence is domain-name URL(s) or weak IPs.

    Such a finding stays critical (must-include, fail-closed), but in the file verdict it is a
    medium ``url`` signal, not the strong ``c2`` signal: documentation, license and project URLs
    are common in benign binaries. Private (LAN) IPs and SVG path coordinates that look like an IP
    are treated the same way. Public raw IPs, IP-host URLs and high-confidence IoCs without a
    URL token keep the strong ``c2`` signal. OIDs and version fields/ranges are weak too.
    """
    tokens = c2_like_tokens(f.value or "")
    return bool(tokens) and not any(
        token_has_ip_host(t) and not _is_weak_ip_token(t, f.value or "") for t in tokens)


# An address inside a sentence of this many words is text (a section number, a doc example).
PROSE_WORDS = 8


def _is_prose_ip(f: Finding, functions: list[FunctionInfo]) -> bool:
    """A port-less raw IP inside a sentence that no function uses: medium evidence, like a URL."""
    value = f.value or ""
    tokens = [t for t in c2_like_tokens(value) if token_has_ip_host(t)]
    if (not tokens or len(value.split()) < PROSE_WORDS or f.address
            or any("://" in t or re.search(re.escape(t) + r"(?::\d|/)", value) for t in tokens)):
        return False
    return not linked_critical_ids([f], functions)


def is_critical_finding(f: Finding) -> bool:
    """Findings that force must-include / fail-closed (YARA, high IOC, C2-like)."""
    src = (f.source or "").lower()
    if src == "yara":
        return True
    if src == "ioc" and (f.confidence or 0) >= CONFIDENCE_FLOOR:
        return True
    # C2-like tokens are critical even from FLOSS; benign schema/version strings are not.
    if src in C2_SOURCES and c2_like_tokens(f.value or ""):
        return True
    return False


def is_high_authority(f: Finding) -> bool:
    return (f.source or "").lower() in HIGH_AUTHORITY


def is_medium_authority(f: Finding) -> bool:
    src = (f.source or "").lower()
    return src in MEDIUM_AUTHORITY and (f.confidence or 0) >= CONFIDENCE_FLOOR


def is_ordinary_capability(f: Finding) -> bool:
    """A capa finding that only says the program opens, reads or writes files."""
    return ((f.source or "").lower() == "capa"
            and (f.value or "").strip().lower() in ORDINARY_CAPA)


def _claims_benign(value: str) -> bool:
    low = (value or "").lower()
    return any(m in low for m in _BENIGN_CLAIM)


def _unique_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple] = set()
    out: list[Finding] = []
    for f in findings:
        key = ((f.source or "").lower(), (f.kind or "").lower(),
               re.sub(r"\s+", " ", (f.value or "").strip().lower()))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


# Short/ambiguous keywords that must match as a whole word ("init" != "initialize").
_EXACT_KEYWORDS = frozenset({"init", "pid", "bot", "c2", "dns", "file", "copy", "drop"})


def _keyword_matches(word: str, text: str) -> bool:
    """Prefix match at a word start ("persist" -> "persistence", not "profile" -> "file");
    whole-word match for ``_EXACT_KEYWORDS``; plain substring for non-alphanumeric keywords."""
    if word.isalnum():
        tail = r"\b" if word in _EXACT_KEYWORDS else ""
        return re.search(r"\b" + re.escape(word) + tail, text) is not None
    return word in text


def linked_critical_ids(findings: list[Finding], functions: list[FunctionInfo]) -> frozenset[str]:
    """Ids of address-less critical findings that can be tied to at least one function.

    A finding is tied to a function by ``context.finding_matches_function`` (its value appears
    in the function's code or in the function's IoC list: Ghidra string xrefs, .NET ldstr).
    """
    from .context import finding_matches_function  # local import: context imports verdict

    ids = set()
    for f in findings:
        if f.address or not is_critical_finding(f):
            continue
        if any(finding_matches_function(f, fn) for fn in functions):
            ids.add(finding_id(f))
    return frozenset(ids)


def _only_domain_urls(f: Finding) -> bool:
    """A C2-source string whose only tokens are domain-name URLs (no IP, not even a private one)."""
    tokens = c2_like_tokens(f.value or "")
    return ((f.source or "").lower() in C2_SOURCES and bool(tokens)
            and not any(token_has_ip_host(t) for t in tokens))


def _relevant_to(f: Finding, fn: FunctionInfo, linked: frozenset[str] | None) -> bool:
    if f.address:
        return f.address == fn.offset
    # S13: an address-less finding that is tied to some functions applies only to them;
    # one that cannot be tied to any function stays global (fail-closed for all).
    # Revisit if a sample hides its use of an IoC (e.g. through a decoded pointer).
    if linked is None:
        return True
    if finding_id(f) not in linked:
        # A domain URL that no function uses (license text, embedded docs) is file-level evidence only:
        # it keeps the file at needs_review but does not distrust every function. IPs/YARA stay global.
        return not _only_domain_urls(f)
    from .context import finding_matches_function

    return finding_matches_function(f, fn)


def apply_fail_closed(summary: FunctionSummary, fn: FunctionInfo,
                      findings: list[Finding],
                      linked: frozenset[str] | None = None) -> FunctionSummary:
    """If the LLM says benign but a critical finding is relevant, return unknown.

    ``linked`` (from ``linked_critical_ids``) localizes address-less critical findings to the
    functions they are tied to; ``None`` keeps the old rule (every address-less finding is global).
    """
    if summary.suspicious is not False:
        return summary
    relevant = [f for f in findings if _relevant_to(f, fn, linked)]
    critical = [f for f in relevant if is_critical_finding(f)]
    if not critical:
        return summary
    # An unverified (not found in the binary) critical finding also invalidates a "clean" decision
    # (fail-closed: unknown), but cannot produce malicious in the file verdict (compute_verdict).
    summary.suspicious = None
    summary.fail_closed = True
    note = ("fail-closed: critical finding present" if any(f.verified for f in critical)
            else "fail-closed: unverified critical finding present")
    if note not in summary.behaviors:
        summary.behaviors = (list(summary.behaviors) + [note])[:4]
    return summary


def purpose_explains_behavior(purpose: dict | None) -> bool:
    """True only for a valid whole-program assessment that leaves nothing unexplained.

    Fail-closed: no answer, an unclear/malicious assessment, any listed behavior (even one with an
    unusable offset), or a suspicious function the model was not shown keeps the llm signal strong.
    """
    return bool(purpose and purpose.get("llm") is True
                and purpose.get("assessment") in ("benign_tool", "dual_use")
                and not purpose.get("unexplained")
                and not purpose.get("dropped_unexplained")
                and not purpose.get("suspicious_omitted"))


def compute_verdict(
    functions: list[FunctionInfo],
    findings: list[Finding],
    summaries: dict[str, FunctionSummary] | None = None,
    packed: bool = False,
    tool_failures: list[str] | None = None,
    analysis_failures: list[str] | None = None,
    min_coverage: float = 0.8,
    require_two_signals: bool = True,
    purpose: dict | None = None,
    program_functions: int = 0,
) -> dict:
    """Compute the file-level verdict with explicit coverage and reasons."""
    summaries = summaries or {}
    tool_failures = [x for x in (tool_failures or []) if x]
    analysis_failures = [x for x in (analysis_failures or []) if x]
    # Coverage is over the whole analyzed surface, not only decompiled functions.
    # Empty c_code records are call-graph stubs; they still count as skipped
    # functions so a 100/170 run cannot be reported as 100% coverage.
    total_functions = [f for f in functions if not f.is_library]
    decompiled = [f for f in total_functions if (f.c_code or "").strip()]
    # A failed call (rate limit, bad JSON) or a function the model omitted is not
    # analyzed: it must not count toward coverage.
    failed = [f for f in decompiled
              if f.offset in summaries and getattr(summaries[f.offset], "analysis_failed", False)]
    failed_offsets = {f.offset for f in failed}
    analyzed = [f for f in decompiled if f.offset in summaries and f.offset not in failed_offsets]
    # Coverage is reported over the whole program. ``program_functions`` is the real function count;
    # the exported list is only a selection (0 = unknown, older states).
    selected = len(total_functions)
    total = max(selected, program_functions) if selected else 0
    coverage = round(len(analyzed) / total, 3) if total else 0.0
    selected_coverage = len(analyzed) / selected if selected else 0.0

    susp = [f for f in analyzed if summaries[f.offset].suspicious is True]
    unknown_fns = [f for f in analyzed if summaries[f.offset].suspicious is None]
    fail_closed = [f for f in analyzed if summaries[f.offset].fail_closed]

    all_critical = [f for f in findings if is_critical_finding(f)]
    # Integrity: a critical finding whose text IoC is NOT present in the file bytes
    # (verified=False) is not evidence. It can never support "malicious" (alone or as a
    # corroborating signal); it only escalates to needs_review.
    critical = _unique_findings([f for f in all_critical if f.verified])
    unverified = _unique_findings([f for f in all_critical if not f.verified])
    high = [f for f in critical if is_high_authority(f)]
    low = [f for f in critical if not is_high_authority(f)]
    # Domain-name URLs: medium "url" signal; IPs and other critical IoCs: strong "c2" signal.
    low_url = [f for f in low if is_domain_url_finding(f) or _is_prose_ip(f, functions)]
    low_c2 = [f for f in low if f not in low_url]
    medium = [f for f in _unique_findings([f for f in findings if is_medium_authority(f)])
              if not is_critical_finding(f)]
    # Ordinary capabilities stay in ``signals`` (they can corroborate) but do not force a review.
    review_medium = [f for f in medium if not is_ordinary_capability(f)]

    # Independent evidence classes. A malicious verdict needs at least one
    # strong signal (LLM-suspicious function, YARA, or IP/IoC C2 string) plus a
    # second independent class. A single strong signal is escalated to review.
    # A domain-name URL is a medium "url" class: it can corroborate, never stand in as strong.
    signals: set[str] = set()
    if susp:
        signals.add("llm")
    if high:
        signals.add("yara")
    if low_c2:
        signals.add("c2")
    if low_url:
        signals.add("url")
    if any((f.source or "").lower() == "capa" for f in medium):
        signals.add("capa")
    if any((f.source or "").lower() == "import_combo" for f in medium):
        signals.add("import_combo")
    if any((f.source or "").lower() == "ioc" for f in medium):
        signals.add("ioc")
    if any((f.source or "").lower() == "script"
           and (f.kind or "").lower() in SCRIPT_SIGNAL_KINDS for f in medium):
        signals.add("script")
    # Functions are judged one by one, so legitimate tools look suspicious. When the whole-program
    # assessment explains every behavior, the llm signal is medium: it can corroborate, not decide.
    # It never removes evidence: YARA/C2 signals are untouched and the verdict stays needs_review.
    llm_explained = bool(susp) and purpose_explains_behavior(purpose)
    strong = signals & ({"yara", "c2"} if llm_explained else {"llm", "yara", "c2"})
    # c2 (IP/IoC string) and url (domain URL) are both network strings from the file: one class.
    independent = signals - {"url"} if "c2" in signals else signals
    two_signal = len(independent) >= 2 and bool(strong)
    # The script combo and a script URL come from the same analyzer (one pass over the
    # same text), so together they are not two independent signals: cap at review.
    script_only = ("script" in signals and signals <= {"script", "c2", "url"}
                   and all((f.source or "").lower() == "script" for f in low))
    if script_only:
        two_signal = False

    # LLM high-confidence tier: several suspicious functions, at least three canonical
    # behavior classes, enough coverage and a large enough analyzed surface. Free-text
    # behavior strings are not classes. It is still one source: it never makes a sample
    # malicious on its own (a deterministic tool must corroborate), it only explains
    # a needs_review verdict.
    behavior_classes: set[str] = set()
    for fn in susp:
        summary = summaries[fn.offset]
        text = " ".join(
            [summary.summary or ""] + [str(b) for b in (summary.behaviors or [])]
        ).lower()
        for label, words in BEHAVIOR_KEYWORDS.items():
            if any(_keyword_matches(word, text) for word in words):
                behavior_classes.add(label)
    llm_high = (require_two_signals and bool(susp) and not llm_explained
                and len(susp) >= LLM_MIN_SUSPICIOUS
                and len(behavior_classes) >= LLM_MIN_BEHAVIORS
                and selected_coverage >= LLM_MIN_COVERAGE
                and len(analyzed) >= LLM_MIN_ANALYZED)
    llm_small_surface = (not llm_high and bool(susp)
                         and strong == {"llm"}
                         and len(susp) >= LLM_MIN_SUSPICIOUS
                         and len(behavior_classes) >= LLM_MIN_BEHAVIORS
                         and selected_coverage >= LLM_MIN_COVERAGE
                         and len(analyzed) < LLM_MIN_ANALYZED)

    conflicts = []
    if high or susp:
        conflicts = [
            {"finding": {"id": finding_id(f), "source": f.source, "value": (f.value or "")[:160]}}
            for f in findings if _claims_benign(f.value)
        ]

    reasons: list[str] = []
    unknown_reasons: list[str] = []
    next_actions: list[str] = []

    if require_two_signals and two_signal:
        verdict = MALICIOUS
        reasons.append("corroborated signals: " + ", ".join(sorted(signals)))
    elif require_two_signals and strong:
        verdict = NEEDS_REVIEW
        if script_only:
            reasons.append("script findings only (combo + C2-like URL from one analyzer); "
                           "an independent source is required for malicious")
        reasons.append("single strong signal (" + ", ".join(sorted(strong))
                       + "); corroboration required")
        if llm_high:
            reasons.append(
                f"LLM high-confidence: {len(susp)} suspicious function(s), "
                f"{len(behavior_classes)} behavior class(es); not corroborated by a "
                "deterministic tool, so it cannot make the sample malicious"
            )
        if llm_small_surface:
            reasons.append(
                f"LLM-only signal on small surface ({len(analyzed)} analyzed function(s) "
                f"< {LLM_MIN_ANALYZED}); manual review"
            )
    elif require_two_signals and llm_explained:
        verdict = NEEDS_REVIEW
    elif not require_two_signals and susp:
        verdict = MALICIOUS
        reasons.append(f"{len(susp)} suspicious function(s)")
    elif not require_two_signals and high:
        verdict = MALICIOUS
        reasons.append(f"{len(high)} high-authority (YARA) finding(s)")
    elif conflicts:
        verdict = NEEDS_REVIEW
        reasons.append(f"{len(conflicts)} benign claim(s) conflict with evidence")
    elif unverified:
        verdict = NEEDS_REVIEW
        reasons.append(f"{len(unverified)} unverified critical finding(s) (string not found in the "
                       "file bytes); cannot support a malicious verdict")
    elif review_medium:
        verdict = NEEDS_REVIEW
        reasons.append(f"{len(medium)} medium-authority finding(s) (capa/import/IoC/script)")
    elif low:
        verdict = NEEDS_REVIEW
        reasons.append(f"{len(low)} C2-like string(s) without corroborating code evidence")
    elif analyzed and len(unknown_fns) == len(analyzed):
        verdict = UNKNOWN
        unknown_reasons.append("all analyzed functions returned unknown")
    elif total == 0:
        verdict = UNKNOWN
        unknown_reasons.append("no analyzable functions")
    elif packed:
        verdict = UNKNOWN
        unknown_reasons.append("packed sample; analysis surface incomplete")
    elif tool_failures:
        verdict = UNKNOWN
        unknown_reasons.append(f"{len(tool_failures)} tool failure(s): " + "; ".join(tool_failures[:3]))
    elif analysis_failures:
        verdict = UNKNOWN
        unknown_reasons.append(f"{len(analysis_failures)} analysis failure(s)")
    elif coverage < min_coverage:
        verdict = UNKNOWN
        unknown_reasons.append(f"coverage {coverage:.0%} < {min_coverage:.0%}")
    else:
        verdict = NO_EVIDENCE
        reasons.append("covered surface analyzed; no malicious evidence found")

    if llm_explained and verdict == NEEDS_REVIEW:
        reasons.append(f"{len(susp)} suspicious function(s) are consistent with the program's "
                       "apparent purpose (LLM assessment, not proof of safety)")

    # A failed tool (capa killed, YARA rules not compiled, Ghidra timeout) means its evidence is
    # missing. It must be visible whatever the verdict; it can only make "no_evidence" unknown.
    if tool_failures and verdict != UNKNOWN:
        reasons.append(f"{len(tool_failures)} tool failure(s); their evidence is missing: "
                       + "; ".join(tool_failures[:3]))
        next_actions.append("inspect/re-run failed tools")

    # Tell the analyst why a sample with URL evidence is not malicious, and whether the URLs
    # are the deciding factor (old policy: a domain URL was a strong C2 signal).
    url_dependent = False
    if low_url and verdict != MALICIOUS:
        url_dependent = (require_two_signals and not strong and len(signals) >= 2)
        reasons.append(f"{len(low_url)} domain URL finding(s) counted as medium evidence, not as "
                       "C2 (documentation/project URLs and LAN addresses are common in "
                       "benign files); "
                       "check the C2/URL candidate table")
        if url_dependent:
            reasons.append("URL-dependent: the verdict would be malicious if these domain URL(s) "
                           "are C2 endpoints; review them first")
    if verdict == NEEDS_REVIEW and signals and not strong:
        reasons.append("not malicious: no strong signal (LLM-suspicious function, YARA, "
                       "IP/IoC C2); only medium signal(s): " + ", ".join(sorted(signals)))

    if unverified and verdict != NEEDS_REVIEW:
        reasons.append(f"{len(unverified)} unverified critical finding(s) ignored as evidence")
    if fail_closed:
        reasons.append(f"{len(fail_closed)} function(s) fail-closed over a benign LLM verdict")
    if unknown_fns:
        unknown_reasons.append(f"{len(unknown_fns)} function(s) returned unknown")
    encrypted = [f for f in _unique_findings(findings)
                 if (f.source or "").lower() == "script"
                 and (f.kind or "").lower() == ENCRYPTED_PAYLOAD_KIND]
    if encrypted:
        note = (f"{len(encrypted)} encrypted payload(s) in the script could not be decoded "
                "statically (not counted as evidence)")
        (unknown_reasons if verdict == UNKNOWN else reasons).append(note)
        next_actions.append("recover the payload key from the script or analyze the payload "
                            "dynamically in a sandbox")
    # Installer/SFX containers: high-entropy member blobs the static tools cannot open (the payload
    # of many loaders). Explains a weak verdict; never counted as evidence.
    blobs = [f for f in _unique_findings(findings)
             if (f.source or "").lower() == "container"
             and (f.kind or "").lower() == ENCRYPTED_PAYLOAD_KIND]
    if blobs:
        note = (f"{len(blobs)} encrypted/compressed blob(s) inside the container could not be "
                "analyzed statically (not counted as evidence)")
        (unknown_reasons if verdict == UNKNOWN else reasons).append(note)
        next_actions.append("recover the container payload or analyze it dynamically in a sandbox")
    # Non-text data appended after a clean script prefix (S-13): only the prefix was analyzed.
    appended = [f for f in _unique_findings(findings)
                if (f.source or "").lower() == "script"
                and (f.kind or "").lower() == APPENDED_DATA_KIND]
    if appended:
        note = (f"{len(appended)} block(s) of non-text data appended after the script were not "
                "analyzed (not counted as evidence)")
        (unknown_reasons if verdict == UNKNOWN else reasons).append(note)
        next_actions.append("carve and inspect the appended data after the script")

    if verdict == UNKNOWN:
        if packed:
            next_actions.append("unpack the sample and re-run static analysis")
        if total and coverage < min_coverage:
            next_actions.append("analyze the skipped functions (raise budget or priority)")
        if tool_failures or analysis_failures:
            next_actions.append("inspect/re-run failed tools or functions")
        if not total:
            next_actions.append(GHIDRA_FIRST_ACTION)
        if not any("dynamic" in a for a in next_actions):
            next_actions.append("run dynamic analysis")

    return {
        "verdict": verdict,
        "reasons": reasons,
        "unknown_reasons": unknown_reasons,
        "next_actions": next_actions,
        "coverage": {
            "total": total,
            "decompiled": len(decompiled),
            "analyzed": len(analyzed),
            "failed": len(failed),
            "skipped": total - len(analyzed),
            "ratio": coverage,
            "min_required": min_coverage,
        },
        "counts": {
            "suspicious_functions": len(susp),
            "unknown_functions": len(unknown_fns),
            "failed_functions": len(failed),
            "fail_closed": len(fail_closed),
            "critical_findings": len(critical),
            "unverified_critical": len(unverified),
            "high_authority": len(high),
            "medium_findings": len(medium),
            "c2_like": len(low),
            "url_like": len(low_url),
            "url_dependent": url_dependent,
            "conflicts": len(conflicts),
            "signals": sorted(signals),
            "two_signal": two_signal,
            "single_strong_signal": bool(strong) and not two_signal,
            "llm_high_confidence": llm_high,
            "llm_explained": llm_explained,
            "behavior_classes": len(behavior_classes),
            "total_functions": total,
            "decompiled_functions": len(decompiled),
            "skipped_functions": total - len(analyzed),
        },
        "critical_findings": [
            {"id": finding_id(f), "source": f.source, "kind": f.kind,
             "value": (f.value or "")[:160], "address": f.address,
             "tier": ("high" if is_high_authority(f)
                      else "url" if f in low_url else "c2_like")}
            for f in critical[:20]
        ],
        "unverified_findings": [
            {"id": finding_id(f), "source": f.source, "kind": f.kind,
             "value": (f.value or "")[:160], "address": f.address, "tier": "unverified"}
            for f in unverified[:20]
        ],
        "medium_findings": [
            {"id": finding_id(f), "source": f.source, "kind": f.kind,
             "value": (f.value or "")[:160], "address": f.address, "tier": "medium"}
            for f in medium[:20]
        ],
        "conflicts": conflicts[:20],
        "tool_failures": tool_failures[:20],
        "analysis_failures": analysis_failures[:20],
    }
