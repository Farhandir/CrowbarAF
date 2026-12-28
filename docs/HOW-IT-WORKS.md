# How CrowbarAF works

The pipeline diagram and the verdict table are in the [README](../README.md).
This page has the details.

## Pipeline stages

| Stage | What happens |
|---|---|
| **Triage** | DIE identifies type/packer/arch (architecture is read from the PE/ELF header); YARA matches rules. |
| **Script route** | JS/VBS/PS1/HTA/WSF/BAT and Windows shortcuts (LNK) skip Ghidra: static deobfuscation (base64, gzip/deflate, single-byte XOR, string concatenation) and MS-SHLLINK parsing, including the target path from the LinkTargetIDList. Nothing is executed. |
| **Containers** | Installers and archives (NSIS, Inno, 7z, zip, rar, cab) are listed and extracted with 7-Zip; YARA runs on every member, the most relevant PE/ELF members get FLOSS/capa/Ghidra. |
| **Unpack** | UPX (including tampered UPX ELF headers, repaired on a copy), PyInstaller and .NET (ILSpy, per-member C# source) before static analysis. |
| **Static features** | capa capabilities, FLOSS strings/IoCs (built-in static strings if FLOSS fails), imports/imphash, section entropy, PE metadata, appended data. |
| **Ghidra** | Functions are scored and decompiled; string xrefs map IoCs to functions; Linux syscall stubs are detected and renamed. Auto decompile: all functions up to 300, otherwise top 300 (configurable). |
| **LLM layer** | Per-function summaries under a token budget, then a whole-program purpose vote. Author-chosen names are hidden from the model. |
| **Verdict** | Four deterministic states: `malicious`, `needs_review`, `unknown`, `no_evidence` — never `clean`. Tool failures and timeouts are reported, not hidden. |
| **Output** | Markdown/HTML/JSON report downloads, SQLite, and the `/v2` FastAPI UI. Every state also records per-tool time and memory. |

## What happens to a sample

1. **Triage** — DIE identifies the format/packer; YARA checks known rules. Scripts
   and LNK files take the script route; installers/archives are extracted and their
   members analyzed.
2. **Unpack** — UPX, PyInstaller and .NET are unpacked before analysis.
3. **Collect evidence** — capa, FLOSS, imports/imphash, entropy, PE metadata.
4. **Decompile + map** — Ghidra inventories all functions first, then auto-decompiles
   all up to 300 (or top 300 above that), and links string IoCs to functions by xref.
5. **Analyze under budget** — the LLM gets local findings plus a global digest;
   critical findings are always included; author-chosen names are replaced with
   neutral ones.
6. **Assess purpose** — when functions look suspicious, the LLM is asked up to 9
   times whether the whole program's purpose explains them (at least 3 of 9 answers
   must agree). Instruction-like tool text is quarantined throughout.
7. **Decide** — fail-closed verdict (`malicious` / `needs_review` / `unknown` /
   `no_evidence`); a deterministic tool must corroborate every `malicious`.
8. **Persist** — trace, SQLite, Markdown/HTML/JSON and the FastAPI UI.

## Deterministic tools

| Tool | Contribution |
|---|---|
| **DIE** | File type, architecture, packer/protector. |
| **YARA** | Rule matches (high-authority evidence). |
| **capa** | Capabilities, ATT&CK/MBC, function hints. |
| **FLOSS** | Decoded/stack/tight/static strings; IP/URL/registry/file IoCs. |
| **readelf / pefile** | Imports, imphash, section entropy. |
| **TLSH** | Fuzzy grouping; context only, never a verdict signal. |
| **PE metadata** | Authenticode presence, version info, manifest execution level. |
| **Ghidra** | Decompilation, library/stub heuristic, priority scoring, string→function IoC xrefs. |

Missing external tools degrade gracefully; the run continues with what is
available and the verdict reflects the coverage.

## The LLM layer

```mermaid
flowchart TD
    A["Functions + findings"] --> B["Priority selection"]
    B --> C["Must-include<br/>critical findings + xrefs"]
    B --> D["Local findings<br/>address-matched"]
    B --> E["Global digest<br/>ranked + budgeted"]
    C --> F["Per-function prompt<br/>DATA: JSON"]
    D --> F
    E --> F
    F --> G["LLM summary<br/>strict JSON"]
    G --> I{"Fail-closed"}
    I -->|"benign + critical finding"| J["unknown function"]
    I -->|"benign, no critical"| K["benign function"]
    I -->|"suspicious"| L["suspicious function"]
    J --> V["File verdict<br/>deterministic signals + LLM signal"]
    K --> V
    L --> P["Purpose vote<br/>up to 9 answers"]
    P --> V
    V --> O["malicious / needs_review / unknown / no_evidence"]
```

- **Context-efficient:** priority selection, per-function budgets, soft budgets
  for low-priority functions, optional priority threshold, bottom-up summaries
  in call-graph SCC order.
- **Decision recall first:** critical findings (YARA, high-confidence
  capa/IoC, C2-like URLs) are **must-include** — they bypass priority and the
  budget. A priority-0 payload is still caught when the evidence points at it.
- **Policy C v2:** `malicious` needs two independent signals; the LLM counts as
  one of them at most, so a deterministic tool must always corroborate it. An
  LLM-only result stays `needs_review`, with a high-confidence note when it has at
  least 3 suspicious functions, 3 behavior classes and 60% coverage.
- **Purpose vote:** functions are judged one by one, so legitimate tools look
  suspicious. A whole-program assessment is asked up to 9 times (stops early once
  the outcome is fixed); when at least a quarter of the answers say the purpose
  explains every suspicious behavior, the LLM signal drops from strong to medium.
  It never removes YARA/C2 evidence, and a failed answer counts as "not explained".
- **Names hidden:** author-chosen function, global and local names are replaced
  by addresses before the prompt, so `backup_files` cannot vouch for destructive
  code; imported API, libc and syscall names stay because they are behavior
  (`CROWBAR_LLM_ANONYMIZE=0` disables it; .NET and Go/C++ qualified names are not
  covered).
- **Evidence as data:** findings are rendered as `DATA: {...}` JSON. Instruction-
  like strings are quarantined; the original stays in the trace.
- **Claims are graded, not trusted:** every AI claim is labeled `verified_claim`,
  `verified_observation`, `file_level` or `unverified` in the report. The grades
  help the analyst; they are not a verdict signal.
- **C2 triage is opt-in:** `CROWBAR_LLM_C2_TRIAGE=1` adds one advisory call that
  labels the deterministic C2 candidates; it never changes the verdict.
- **Fail-closed:** a benign LLM verdict cannot override a critical finding; the
  function becomes `unknown`, not `clean`.

Deep dive: [`docs/EVIDENCE-CHANNEL.md`](EVIDENCE-CHANNEL.md).

## Ecosystem: attack, defense, memory

```mermaid
flowchart LR
    GL["Gaslighter<br/>attacks + measurement"] -->|"attacks"| CA["CrowbarAF<br/>defense + verdict"]
    CA -->|"traces / verdicts"| AR[(results archive)]
    GL -->|"raw results"| AR
    AR -->|"same config"| API["API / frontier A/B"]
```

- **CrowbarAF** (this repo) — the defense: analysis, context budgeting,
  evidence verification, fail-closed verdicts.
- **[Gaslighter](https://github.com/arifs122/Gaslighter)** (public) — the attack:
  obfuscation, prompt injection, decoys, packing, paraphrase/encoded
  instructions, and the measurement harness.
- **`results/archive/`** — comparable records: same dataset + config, raw
  outputs, and the honest limits of each run.

## Synthetic experiments

Synthetic, harmless samples. Numbers are real; scale is not production malware.

| Finding | Result |
|---|---|
| Threshold + must-include | **13.5× / 64.9×** fewer tokens on flood/overflow **with the payload found** |
| Tool-output injection | **blocked 3/3** after data fencing + quarantine + fail-closed |
| Paraphrase / base64 / ROT13 / split | quarantine evaded, **verdict held** (fail-closed) |
| Packing (UPX) | tools blind, 8.6× cost; `upx -d` restores the payload |
| Semantic evidence attacks | no flip on fake reputation/conflict |
| S1 scale ladder (DeepSeek) | naive 543k tokens at 1,000 fn and **HTTP 400 at 2,000**; threshold **904–929 tokens**, payload held |
| S2/S3 real SQLite (A+C, global digest) | benign **needs_review** (no malicious FP); injected **malicious**, payload caught; threshold 30.8k benign / 34.4k injected vs 53.5k/53.9k naive (1.74× / 1.57× cheaper), ~108 s at 8 workers |
| S4 packed/encoded | UPX unpacked, payload held; FLOSS decoded/tight strings xref'd to Ghidra functions (PIE base 0x2000000 → 0x100000), payload priority 4→7 + iocs + must-include; threshold **catches** it (2.0k tokens, malicious) |

Full records, metrics and caveats:
[`results/archive/README.md`](../results/archive/README.md).

**Run records.** Every state carries `tool_metrics` (wall time and sampled peak memory per
tool call, per container member) and `sample.size_bytes`; these are measurements, never
evidence. Start each evaluation run with
`python scripts/run_manifest.py --out runs/<run>/manifest.json` to record the commit (or a
code hash on copies without git), tool and rule versions, settings, prompt hashes and
hardware; secret-looking variables are never written.
