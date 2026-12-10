<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/crowbaraf-banner-dark.png">
    <img src="docs/assets/crowbaraf-banner-light.png" alt="CrowbarAF" width="480">
  </picture>
</p>

<p align="center">
  <b>Pry the sample open. Keep the evidence. Never fake certainty.</b><br>
  Deterministic-first static malware analysis with a context-efficient,
  fail-closed LLM layer.
</p>

<p align="center">
  LangGraph · Ghidra · capa · FLOSS · YARA · SQLite ·
  Ollama / vLLM / OpenCode Go
</p>

<p align="center">
  Attack/measurement companion: <a href="https://github.com/arifs122/Gaslighter">Gaslighter</a>
</p>

---

## Why

Static malware analysis produces a lot of evidence and very little certainty.
CrowbarAF runs the deterministic tools first, then gives an LLM **only the
evidence it needs** — with provenance, token budgets, and a verdict that fails
closed instead of guessing.

The design goal is not "an AI that decides". It is:

> **Deterministic tools observe. The LLM explains. The evidence decides.**

---

## Responsible Use and Disclaimer

> **CrowbarAF is intended solely for educational, research, and defensive
> security purposes.** Use it only on files, systems, networks and data you own
> or are explicitly authorized to analyze. Do not execute untrusted samples on
> production systems; use an isolated, offline analysis environment. Never
> distribute malware or make it available to unauthorized parties.

The software is provided **“AS IS”**, without warranty of any kind. To the
maximum extent permitted by law, the authors and contributors are not liable for
misuse, damage, false positives/negatives, data loss, legal consequences, or any
other harm arising from use of the software. LLM summaries and verdicts are
decision support, **not authoritative**, and must be reviewed by a human; the
tool never guarantees that a sample is “clean”.

See [`DISCLAIMER.md`](DISCLAIMER.md) for the full English/Turkish text. This is
not legal or professional security advice.

---

## Architecture

```mermaid
flowchart LR
    S["Sample"] --> T["DIE + YARA triage"]
    T -->|"JS / VBS / PS1 / HTA / BAT / LNK"| SC["Script route<br/>static deobfuscation + LNK parsing"]
    SC --> L
    T --> C{"Container?"}
    C -->|"NSIS / Inno / 7z / zip / rar / cab"| M["Members<br/>extracted, never executed"]
    M --> U
    C -->|"no"| U{"Packed?"}
    U -->|"UPX / PyInstaller / .NET"| V["Unpacked sample"]
    U -->|"native"| V
    V --> F1["capa"]
    V --> F2["FLOSS"]
    V --> F3["imports / imphash"]
    V --> F4["entropy"]
    V --> F5["PE metadata"]
    F1 --> G["Ghidra<br/>priority + IoC xref"]
    F2 --> G
    F3 --> G
    F4 --> G
    F5 --> G
    G --> L["LLM layer<br/>budgeted + evidence-grounded"]
    L --> R["Verdict + report<br/>MD / HTML / JSON"]
    R --> D[(SQLite)]
    D --> UI["FastAPI UI"]
```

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


### What happens to a sample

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

---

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

Deep dive: [`docs/EVIDENCE-CHANNEL.md`](docs/EVIDENCE-CHANNEL.md).

---

## Evidence and verdicts

| Verdict | Meaning |
|---|---|
| `malicious` | Two independent signal classes, at least one strong (YARA, IP/C2 string, or an LLM signal the purpose vote did not explain). The LLM is one class at most, so a deterministic tool always corroborates. Domain-name URLs count as medium evidence (`url`), not as strong C2; a script's combo and its URLs come from one analyzer and count once. |
| `needs_review` | Medium-authority evidence (capa/import/IoC/domain URL), a single strong signal, an LLM-only result (even a high-confidence one), a C2-like string, or a conflict. The reasons say when the verdict is URL-dependent or when the purpose vote explained the behavior. |
| `unknown` | Coverage too low, packed sample, all functions unknown, tool/analysis failure. Undecodable encrypted payloads (script or container) are named in the reasons. |
| `no_evidence` | Fully covered surface analyzed; no malicious evidence found. |

**There is no `clean`.** Absence of evidence is reported as a scoped
`no_evidence` or `unknown`, with coverage and reasons attached.

---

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

---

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

---

## Measured, not promised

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
[`results/archive/README.md`](results/archive/README.md).

**Run records.** Every state carries `tool_metrics` (wall time and sampled peak memory per
tool call, per container member) and `sample.size_bytes`; these are measurements, never
evidence. Start each evaluation run with
`python scripts/run_manifest.py --out runs/<run>/manifest.json` to record the commit (or a
code hash on copies without git), tool and rule versions, settings, prompt hashes and
hardware; secret-looking variables are never written.

---

## Split VM / host usage (real malware)

For real malware, keep the API key and network **out of the malware-analysis
VM**. Run the deterministic tools offline; run the LLM stage on the host.

```mermaid
flowchart LR
    S["Malware sample"] --> V["Offline analysis VM<br/>Ghidra / capa / FLOSS / YARA / UPX<br/>no key · no network"]
    V -->|"state.json<br/>functions + findings"| H["Host / LLM side<br/>llm_layer + policy C + verdict<br/>key only here"]
    H --> O["state.llm.json<br/>verdict + report"]
```

### 1. VM side: deterministic state, no LLM

```bash
# Required tools: Ghidra, capa, FLOSS, YARA, UPX, pefile...
python main.py /samples/sample.bin --no-llm --no-db --out /out/state.json

# or use the sandbox wrapper:
./sandbox/run_offline_analysis.sh /samples/sample.bin /out/state.json
```

- `--no-llm` sets `CROWBAR_SKIP_LLM=1`: the LLM node is skipped and **no LLM
  client is created**.
- `--no-db` sets `CROWBAR_SKIP_DB=1`: no SQLite write.
- No `CROWBAR_LLM_API_KEY` is needed or read in this mode.
- The sample is never executed; only static parsers read it.
- `state.json` contains decompiled code and findings. It may contain C2 strings:
  keep it `600`, encrypted/temporary, and **out of git**.

### 2. Transfer the state (one way)

Copy only `state.json` from the VM to the host. The `/v2` UI can use
`VBoxManage guestcontrol` (no network, clipboard, shared folder or USB), with
manual export/import as a fallback. For real malware, use the **VM path** mode
so the host never receives the sample binary. On the host:

```bash
chmod 600 state.json
```

### 3. Host side: LLM + verdict + report

Local model (recommended first for real malware; no cloud key):

```bash
CROWBAR_LLM_PROVIDER=ollama \
CROWBAR_LLM_MODEL=qwen2.5-coder:7b \
python host_analyze.py --state state.json --out state.llm.json

# or:
./sandbox/run_host_analysis.sh state.json state.llm.json

# render the report:
python report.py state.llm.json --format md --out reports/
```

Cloud/OpenAI-compatible provider (only for synthetic, benign or approved
samples — sending real-malware code to a cloud API is a separate ToS/privacy
decision):

```bash
export CROWBAR_LLM_PROVIDER=openai
export CROWBAR_LLM_BASE_URL=https://opencode.ai/inference/go/openai
export CROWBAR_LLM_MODEL=deepseek-v4.1-flash
export CROWBAR_LLM_API_KEY=...        # host environment only; never CLI/VM
python host_analyze.py --state state.json --out state.llm.json --max-workers 8
```

`host_analyze.py`:

- validates the state (Pydantic + size limit), never executes the sample;
- runs the LLM layer, recomputes the verdict with Policy C v2, and builds the
  deterministic report;
- reads the API key only from the environment, never from a CLI flag;
- writes the output atomically with `600` permissions.

### 4. Security model

| Location | API key | Network | Sample execution |
|---|---|---|---|
| Offline analysis VM | **no** | **no** | **no** (static only) |
| Host / LLM side | yes (env only) | yes | no |
| `state.json` | no | — | — |

- A parser exploit in the VM cannot steal the host API key.
- The VM cannot exfiltrate samples because it is offline.
- If you must run the host script inside another VM, keep it separate from the
  malware VM; API and network isolation are what matter.
- Full threat model and transfer rules: [`sandbox/README.md`](sandbox/README.md).

---

## Quick start

```bash
# One command: venv + core Python dependencies (+ optional pip analysis tools)
./scripts/setup.sh --with-tools
source .venv/bin/activate
python scripts/check_tools.py              # shows missing system tools (Ghidra, UPX, ...)

cp .env.example .env
# edit .env (local Ollama or an API provider)
set -a; . ./.env; set +a

python main.py <sample>                    # analysis + state JSON
python main.py --serve                     # legacy UI at http://127.0.0.1:8000 (analyzes on the host: synthetic samples only, use /v2 for real malware)
# non-loopback --host requires --allow-remote (the API has no authentication)
# split UI: http://127.0.0.1:8000/v2
#   Offline / Host-LLM / History-Compare / Setup
#   auto decompile, VM-path sample input, HTML/MD/JSON report downloads
python report.py <state.json> --format md --out reports/
```

### Split VM / host mode

See [Split VM / host usage](#split-vm--host-usage-real-malware) above for the
offline-VM + host-LLM workflow, state transfer and key rules.

### Using OpenCode Go (OpenAI-compatible)

```bash
export CROWBAR_LLM_PROVIDER="openai"
export CROWBAR_LLM_BASE_URL="https://opencode.ai/inference/go/openai"
export CROWBAR_LLM_MODEL="deepseek-v4.1-flash"
export CROWBAR_LLM_API_KEY="..."           # never commit
export CROWBAR_LLM_USER_AGENT="crowbaraf/0.1"
export CROWBAR_LLM_SESSION_ID="crowbaraf-run-1"
```

`LLMClient` sends the Go-required user agent/session headers and falls back to
prompt-only JSON if `response_format` is rejected.

### Scale knobs

For large samples, raise the decompile cap and tool timeouts instead of guessing:

```bash
export CROWBAR_DECOMPILE_MODE=auto        # <=300 functions: all; larger: top 300
export CROWBAR_AUTO_ALL_CAP=300
export CROWBAR_AUTO_TOP_N=300
export CROWBAR_MAX_DECOMPILE=100           # used only in top mode
export CROWBAR_LLM_MAX_WORKERS=8           # per-level LLM parallelism
export CROWBAR_LLM_MAX_RETRIES=5           # retry 429/502/503/504 (honors Retry-After, else backoff)
export CROWBAR_LLM_TIMEOUT=300             # per-request socket timeout (s); hung requests are retried
# Token controls: 1 = legacy one-call-per-function
# 10 = group up to ten functions per call (shared evidence/system prompt); recommended,
# about half the calls of 4 with the same verdicts (results/real-malware-study.md 5.9-5.10)
export CROWBAR_LLM_BATCH_SIZE=10
export CROWBAR_LLM_SINGLE_PASS=1           # one prompt when it fits
export CROWBAR_LLM_SINGLE_PASS_MAX=40      # only for small samples
export CROWBAR_LLM_MIN_SUSPICIOUS=3        # LLM high-confidence note (never malicious alone)
export CROWBAR_LLM_MIN_BEHAVIORS=3        # canonical behavior classes
export CROWBAR_LLM_MIN_ANALYZED=20        # high-confidence note needs this many analyzed functions
export CROWBAR_LLM_C2_TRIAGE=0            # advisory C2 candidate triage, off by default; 1 = one LLM call, never changes the verdict
export CROWBAR_LLM_PURPOSE=1              # whole-program purpose vote (0 = off)
export CROWBAR_LLM_PURPOSE_VOTES=9        # at most this many answers; a quarter must explain the behavior
export CROWBAR_LLM_ANONYMIZE=1            # hide author-chosen names from the LLM (0 = off)
export CROWBAR_LLM_MIN_COVERAGE=0.6
export CROWBAR_TWO_SIGNAL_MALICIOUS=1      # 0 restores strict single-signal policy
export CROWBAR_GHIDRA_TIMEOUT=1200        # seconds
export CROWBAR_GHIDRA_MAXMEM=5g           # Ghidra JVM heap (-Xmx); empty = JVM default
export CROWBAR_CAPA_TIMEOUT=3600
export CROWBAR_CAPA_MAX_MEMORY_MB=8192  # capa address-space cap; 0 = no limit (over it: tool failure)
export CROWBAR_FLOSS_TIMEOUT=600
export CROWBAR_READELF_TIMEOUT=60
export CROWBAR_SCRIPT_DEOBF=1           # static script deobfuscation (0 = off; nothing is executed)
export CROWBAR_CONTAINER_MAX_ANALYZED=4 # PE/ELF container members analyzed with FLOSS/capa/Ghidra (YARA runs on all)
export CROWBAR_CONTAINER_MAX_BYTES=314572800  # skip extraction above this total member size (bytes)
export CROWBAR_CONTAINER_MAX_FILES=200  # skip extraction above this entry count
export CROWBAR_CONTAINER_TIMEOUT=300    # 7-Zip extraction timeout (s)
```

Measured on the local real-malware check (same deterministic state, same
model and policy): `8.exe` (33 decompiled functions) dropped from 50,941 to
23,177 tokens with a single pass; Mirai (224 functions) dropped from 334,172 to
201,959 tokens with batch size 4. These are not universal savings: batching
reduces prompt overhead but the model can omit functions or truncate JSON, so a
missing function stays `unknown` and a truncated batch is rejected rather than
treated as evidence. Batch prompts are intentionally concise; use the
per-function mode when maximum per-function detail is required.

Full setup: [`docs/SETUP.md`](docs/SETUP.md).

---

## Project layout

```text
CrowbarAF/
├── main.py / graph.py / nodes.py    # LangGraph pipeline
├── analyzers/                       # tool runners + parsers (DIE/YARA, PE/ELF, capa/FLOSS, unpack, findings)
├── uploads.py                       # shared upload sanitizing/saving
├── web_v2.py / ui_v2.html           # split UI API + four-tab frontend
├── vm_transport.py                  # VBoxManage guestcontrol transport
├── host_analyze.py                  # host-side LLM stage (split mode)
├── sandbox/                         # offline VM scripts + threat model
├── scripts/                         # setup, environment checks, run manifest
├── experiments/                     # cost/fidelity/adversarial harnesses (synthetic)
├── llm_layer/                       # context, prompts, verifier, verdict
├── export_functions.py              # Ghidra: priority + IoC xref
├── db.py / report.py                # SQLite + MD/HTML/JSON reports
├── docs/                            # Turkish internal/paper docs
├── tests/                           # pipeline + LLM-layer tests (1,600+, no real samples)
├── results/archive/                 # comparable experiment records (synthetic)
├── results/real-malware-study.md    # real-sample study log (aggregates only)
└── docs/assets/                     # logo
```

---

## Docs

- [`docs/SETUP.md`](docs/SETUP.md) — installation, tools, environment
- [`docs/LLM-LAYER.md`](docs/LLM-LAYER.md) — LLM layer design and usage
- [`docs/EVIDENCE-CHANNEL.md`](docs/EVIDENCE-CHANNEL.md) — evidence hardening,
  fail-closed verdicts, injection/recall notes
- [`docs/PIPELINE-HANDOFF.md`](docs/PIPELINE-HANDOFF.md) — data contract and TODOs
- [`docs/HANDOFF-VM-SMOKE.md`](docs/HANDOFF-VM-SMOKE.md) — split-mode VM smoke
  handoff for a teammate (benign samples, no keys)
- [`docs/HANDOFF-FULL-STUDY.md`](docs/HANDOFF-FULL-STUDY.md) — full remaining
  study package (items 1–5) with ownership and safety gates
- [`docs/PUBLISHING.md`](docs/PUBLISHING.md) — public-repo checklist, secret/
  sample/personal-data audit, licensing and branch protection
- [`docs/CI.md`](docs/CI.md) — GitHub Actions CI and branch-protection setup
- [`docs/UI-V2.md`](docs/UI-V2.md) — split-mode UI (`/v2`): Offline / Host-LLM / History / Setup
- [`docs/TOOL-ADDITIONS.md`](docs/TOOL-ADDITIONS.md) — how to add analysis tools
- [`results/archive/README.md`](results/archive/README.md) — experiment setup,
  records, metrics and pitfalls
- [`results/real-malware-study.md`](results/real-malware-study.md) — real-sample
  study log (Turkish): problems, root causes, fixes and evasion techniques

---

## Status and limits

- **Code freeze:** the evaluation runs use tag `freeze-2026-12-09`. Later
  changes are documented, not mixed into those runs.
- Development set (real PE/ELF/script samples in an offline VM, verdicts
  recomputed on the final policy from the saved LLM outputs): 36/36 benign samples
  `needs_review` (no false `malicious`), 19/25 malicious samples `malicious`;
  a separate control set of 43 benign samples gave 2 false `malicious`. Per-run
  notes, problems and fixes (sample numbers and aggregate metrics only):
  [`results/real-malware-study.md`](results/real-malware-study.md).
- Known misses stay `needs_review` and are reported as limits: payloads that are
  encrypted inside the file or fetched at run time (side-loading with an encrypted
  blob, GuLoader-style NSIS) cannot be recovered statically.
- MIPS is a known coverage boundary: capa supports x86 only; Ghidra still
  decompiles MIPS, but deterministic capability evidence can be absent; without YARA or
  C2 evidence the result is `needs_review` at most.
- LLM answers vary between runs on the same code. The LLM is never the only
  signal for `malicious`, but when one deterministic signal is present a
  borderline sample can still move between `needs_review` and `malicious` from
  run to run.
- Real malware in production has thousands of functions and stronger
  packers/obfuscation; auto-decompile is capped at 300.
- Unknown is not clean: every negative is scoped by coverage and reasons.
- Internal docs (`docs/`) are intentionally Turkish for paper/advisor use; code,
  UI, logs and tests are English.

---

## License

CrowbarAF is licensed under the **Apache License 2.0**. See [`LICENSE`](LICENSE)
and [`NOTICE`](NOTICE). Academic citation metadata is in [`CITATION.cff`](CITATION.cff).

The paper text, figures and datasets may use separate licenses; do not assume the
code license covers third-party tools, samples or paper text.
