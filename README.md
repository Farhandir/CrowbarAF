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

CrowbarAF analyzes a suspicious file **without running it**. It runs established tools first (YARA, capa,
FLOSS, Ghidra and others), then asks an LLM to explain the decompiled code function by function.
At the end you get a verdict, the evidence behind it, and a list of what to check first.

- **The LLM cannot call a file malicious on its own.** At least one deterministic tool has to back it up.
- **It never says "clean".** If it finds nothing, it says how much of the file it covered.
- **Failures are visible.** Tool errors and timeouts appear in the reasons instead of disappearing.
- **You choose the model.** Use a local model with Ollama, or any OpenAI-compatible API.

It is a tool for analysts, not a replacement for antivirus. Read [Results](#results) before you rely on a verdict.

**Contents:** [Example](#example-report) · [Install](#install) · [First analysis](#first-analysis) ·
[Reading the result](#reading-the-result) · [Web UI](#web-ui) · [Real malware](#real-malware) ·
[How it works](#how-it-works) · [Results](#results) · [Limits](#limits) · [Docs](#documentation)

## Example report

This is the top of the HTML report for the harmless [demo program](examples/demo.c), made with a small local model:

<p align="center"><img src="docs/assets/example-report.png" alt="CrowbarAF report with the verdict, coverage, reasons and evidence table" width="760"></p>

The demo only looks like a beacon, and nothing in it runs. CrowbarAF sees the code but not whether it is ever
called, so it still says `malicious`. That is why every verdict comes with evidence that you can check.

## What it can analyze

| Input | What happens |
|---|---|
| Windows PE and Linux ELF | capa, FLOSS, imports, entropy, and Ghidra decompilation |
| .NET | C# source per method with ILSpy, and a call graph |
| PyInstaller | extracted and decompiled to Python source |
| JS, VBS, PowerShell, HTA, WSF, BAT, LNK | static deobfuscation and URL extraction |
| Installers and archives (NSIS, Inno, 7z, zip, rar, cab) | members are extracted and analyzed |
| UPX-packed files | unpacked first, including ELF files with tampered UPX headers |

## Install

You need Linux and Python 3.12. This takes about a minute:

```bash
git clone https://github.com/Farhandir/CrowbarAF.git
cd CrowbarAF
./scripts/setup.sh --with-tools     # creates .venv and installs capa, FLOSS and YARA
source .venv/bin/activate
python scripts/check_tools.py       # shows what is still missing
```

Three things have to be installed separately:

| What | Why | Variable to set |
|---|---|---|
| [Ghidra 12.1.x](https://github.com/NationalSecurityAgency/ghidra/releases) + JDK 21 | decompiles native code | `GHIDRA_INSTALL_DIR` |
| [capa rules](https://github.com/mandiant/capa-rules) | capa finds nothing without them | `CAPA_RULES` |
| YARA rules, for example [YARA Forge](https://github.com/YARAHQ/yara-forge) | family and tool signatures | `CROWBAR_YARA_RULES` |

**[docs/INSTALL.md](docs/INSTALL.md) has every command**, the optional tools and a troubleshooting table.

## First analysis

The repo has a harmless demo program, [`examples/demo.c`](examples/demo.c). It contains beacon-like functions
that are never called, and its IP address is reserved for documentation.

```bash
mkdir -p runs
gcc -O1 -o runs/demo examples/demo.c
```

**1. Collect the evidence.** This step needs no LLM and no API key:

```bash
python main.py runs/demo --no-llm --no-db --out runs/demo.state.json
```

**2. Let the LLM explain it and compute the verdict.** With a local model:

```bash
ollama pull qwen2.5-coder:7b
export CROWBAR_LLM_PROVIDER=ollama CROWBAR_LLM_MODEL=qwen2.5-coder:7b
python host_analyze.py --state runs/demo.state.json --out runs/demo.llm.json
```

Or with an OpenAI-compatible API:

```bash
export CROWBAR_LLM_PROVIDER=openai
export CROWBAR_LLM_BASE_URL=https://your-provider.example   # without /v1, the client adds it
export CROWBAR_LLM_MODEL=your-model
export CROWBAR_LLM_API_KEY=...            # never commit it
python host_analyze.py --state runs/demo.state.json --out runs/demo.llm.json
```

The local model took about two minutes for the demo on a laptop GPU. Your verdict may differ from the screenshot,
because LLM answers vary.

**3. Write the report** (`html`, `md` or `json`):

```bash
python report.py runs/demo.llm.json --format html --out reports/
```

`python main.py <file> --out result.json` runs steps 1 and 2 together. Use it only for files you trust, because
the parsers then run on the same machine as your API key.

> With a cloud provider, decompiled code and strings from the file are sent to that provider.
> Use a local model if you must not share them.

## Reading the result

| Verdict | Meaning |
|---|---|
| `malicious` | Two independent signal classes, at least one strong (YARA, IP/C2 string, or an LLM signal the purpose vote did not explain). The LLM is one class at most, so a deterministic tool always corroborates. Domain-name URLs count as medium evidence (`url`), not as strong C2; a script's combo and its URLs come from one analyzer and count once. |
| `needs_review` | Medium-authority evidence (capa/import/IoC/domain URL), a single strong signal, an LLM-only result (even a high-confidence one), a C2-like string, or a conflict. The reasons say when the verdict is URL-dependent or when the purpose vote explained the behavior. |
| `unknown` | Coverage too low, packed sample, all functions unknown, tool/analysis failure. Undecodable encrypted payloads (script or container) are named in the reasons. |
| `no_evidence` | Fully covered surface analyzed; no malicious evidence found. |

Start with **Analyst summary** and **Review first**. The evidence table then shows which tool found what and at which
address. Function summaries and AI commentary are LLM output, so check them against the code. URLs
and IP addresses are defanged (`hxxp://`, `[.]`) so that nobody opens one by accident.

## Web UI

```bash
python main.py --serve
```

Open <http://127.0.0.1:8000/v2>. You can start an offline analysis in a VirtualBox VM, run the LLM stage on a state file,
compare earlier results and download reports. The server has no login, so it listens only on your own machine
unless you pass `--allow-remote`.

<p align="center"><img src="docs/assets/ui-v2.png" alt="The /v2 web UI with the offline VM tab open" width="760"></p>

## Real malware

Do not analyze real samples on your daily machine. CrowbarAF never executes a sample, but parsers can have
vulnerabilities. Split the work instead:

| Where | What runs | API key | Network |
|---|---|---|---|
| Offline VM | `./sandbox/run_offline_analysis.sh sample.bin state.json` | no | no |
| Host | `./sandbox/run_host_analysis.sh state.json state.llm.json` | yes | yes |

Only `state.json` leaves the VM. It holds decompiled code and may contain live C2 addresses, so keep it out of git.
The full procedure is in [docs/REAL-MALWARE.md](docs/REAL-MALWARE.md).

## How it works

> **Deterministic tools observe. The LLM explains. The evidence decides.**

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

- **Function selection:** Ghidra decompiles every function up to 300, or the 300 highest-priority ones in larger files.
- **Purpose vote:** legitimate tools also contain suspicious functions, so the LLM is asked up to 9 times
  whether the whole program's purpose explains them. This can weaken the LLM signal, but it never removes YARA or C2 evidence.
- **Prompt injection:** tool output enters the prompt as data, instruction-like text is quarantined, and names chosen by
  the sample's author are hidden (.NET names are not covered).
- **Fail-closed:** if the LLM calls a function benign but a critical finding points at it, the function becomes `unknown`.

More detail: [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md).

## Results

We froze the code (`freeze-2026-12-09`) and then ran it once on 300 new samples: 50 malicious and 50 benign files per group.
The malicious ones came from MalwareBazaar, and the LLM was DeepSeek V4.1 Flash. Only the verdict `malicious` counts as a detection here.

| Group | Malicious files detected | Benign files wrongly flagged |
|---|---|---|
| Windows EXE | 43/50 (86%) | 12/50 (24%) |
| Linux ELF | 39/50 (78%) | 3/50 (6%) |
| Scripts | 0/50 | 0/50 |

- **The LLM adds detections and false alarms.** With the tools alone, we got 17/50 EXE and 24/50 ELF detections, with
  4 and 3 false alarms.
- **False alarms are too common for automatic blocking.** Most came from administration tools and from version
  numbers that looked like IP addresses.
- **Script support collects evidence but does not separate malicious from benign.** Every script ended as `needs_review` or `unknown`.

These numbers belong to the frozen version. The full log, with every problem we found, is in
[results/real-malware-study.md](results/real-malware-study.md) (Turkish).

## Limits

- **Hidden payloads:** code that is encrypted in the file or downloaded at run time cannot be recovered statically.
- **Large files:** functions outside the top 300 are not reviewed. The report shows the coverage.
- **C2 candidates need a check:** an IP address in a sandbox blocklist or a version number can be listed as C2.
- **LLM answers vary:** a borderline file can move between `needs_review` and `malicious` from run to run.
- **MIPS and other non-x86 files:** Ghidra decompiles them, but capa supports only x86.

## Documentation

| Page | Content |
|---|---|
| [INSTALL](docs/INSTALL.md) | full installation and troubleshooting ([Turkish](docs/SETUP.md)) |
| [CONFIGURATION](docs/CONFIGURATION.md) | every setting and its default |
| [REAL-MALWARE](docs/REAL-MALWARE.md) | offline VM workflow and security model |
| [HOW-IT-WORKS](docs/HOW-IT-WORKS.md) | pipeline stages, LLM layer, synthetic experiments |

These pages are in Turkish: [LLM layer](docs/LLM-LAYER.md), [evidence channel](docs/EVIDENCE-CHANNEL.md),
[UI v2](docs/UI-V2.md), [data contract](docs/PIPELINE-HANDOFF.md), [adding a tool](docs/TOOL-ADDITIONS.md),
[CI](docs/CI.md), [publishing checklist](docs/PUBLISHING.md), [threat model](sandbox/README.md).

## Development

```bash
python -m pytest -q        # 1,600+ tests; no real samples or external tools needed
pip install ruff && ruff check .
```

Open a pull request against `master`. Please never attach real samples or their strings to an issue or a pull request.
To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Responsible use

CrowbarAF is for education, research and defensive security. Analyze only files you own or are allowed to
analyze. It comes **as is**, without warranty, and its verdicts must be reviewed by a person.
See [DISCLAIMER.md](DISCLAIMER.md) for the full text in English and Turkish.

## License and citation

[Apache License 2.0](LICENSE), see also [NOTICE](NOTICE). To cite the software, use [CITATION.cff](CITATION.cff)
or the archived version: [10.5281/zenodo.25247172](https://doi.org/10.5281/zenodo.25247172).
