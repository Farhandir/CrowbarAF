# Configuration

CrowbarAF reads its settings from environment variables. Set them in your shell or keep them in
`.env` (see [`INSTALL.md`](INSTALL.md)). The defaults below come from the code.

## Tool paths

| Variable | Default | Meaning |
|---|---|---|
| `GHIDRA_INSTALL_DIR` | not set | Ghidra folder |
| `CAPA_RULES` | not set | capa rule folder; capa needs it when installed with pip |
| `CROWBAR_YARA_RULES` | not set | folder with `.yar` / `.yara` files; YARA is skipped without it |

## LLM provider

| Variable | Default | Meaning |
|---|---|---|
| `CROWBAR_LLM_PROVIDER` | `ollama` | `ollama`, `openai` (any OpenAI-compatible API) or `vllm` |
| `CROWBAR_LLM_MODEL` | `llama3.1` | model name |
| `CROWBAR_LLM_BASE_URL` | `http://localhost:11434` | provider address without `/v1/chat/completions`; the client adds it |
| `CROWBAR_LLM_API_KEY` | not set | read only from the environment; there is no command-line option for it |
| `CROWBAR_LLM_NUM_CTX` | `32768` | context window |
| `CROWBAR_LLM_NUM_PREDICT` | `4000` | maximum output tokens, including reasoning tokens |
| `CROWBAR_LLM_TIMEOUT` | `300` | seconds per request |
| `CROWBAR_LLM_MAX_RETRIES` | `5` | retries for 429/502/503/504 |
| `CROWBAR_LLM_USER_AGENT` | `crowbaraf/0.1` | sent with every request |
| `CROWBAR_LLM_SESSION_ID` | not set | session header; OpenCode Go rejects requests without it |

OpenCode Go example (the setup we used in our tests):

```bash
export CROWBAR_LLM_PROVIDER=openai
export CROWBAR_LLM_BASE_URL=https://opencode.ai/inference/go/openai
export CROWBAR_LLM_MODEL=deepseek-v4.1-flash
export CROWBAR_LLM_SESSION_ID=crowbaraf-run-1
export CROWBAR_LLM_API_KEY=...        # never commit it
```

## LLM cost and speed

| Variable | Default | Meaning |
|---|---|---|
| `CROWBAR_LLM_BATCH_SIZE` | `1` | functions per call. We recommend `10` for API models: about half the calls of 4 with the same verdicts in our runs |
| `CROWBAR_LLM_MAX_WORKERS` | `1` | parallel calls |
| `CROWBAR_LLM_SINGLE_PASS` | `0` | `1` puts a small sample into one prompt when it fits |
| `CROWBAR_LLM_SINGLE_PASS_MAX` | `40` | largest function count for a single pass |
| `CROWBAR_LLM_MIN_PRIORITY` | `0` | skip functions below this priority; critical findings are still included |
| `CROWBAR_LLM_LOW_PRIORITY_BUDGET` | `0` | smaller token budget for low-priority functions; `0` turns it off |
| `CROWBAR_LLM_CACHE` | not set | JSON file that caches summaries |
| `CROWBAR_LLM_TRACE_DIR` | `runs` | where LLM traces are written |

Batching saves prompt tokens, but the model can skip a function or cut its JSON short. A skipped
function stays `unknown`, and a truncated batch is rejected.

## LLM behavior and verdict

| Variable | Default | Meaning |
|---|---|---|
| `CROWBAR_LLM_PURPOSE` | `1` | whole-program purpose vote; `0` turns it off |
| `CROWBAR_LLM_PURPOSE_VOTES` | `9` | maximum number of answers in the vote |
| `CROWBAR_LLM_ANONYMIZE` | `1` | hide names chosen by the sample's author from the LLM |
| `CROWBAR_LLM_C2_TRIAGE` | `0` | `1` adds one call that labels C2 candidates; it never changes the verdict |
| `CROWBAR_TWO_SIGNAL_MALICIOUS` | `1` | `malicious` needs two independent signals; `0` restores the old single-signal rule |
| `CROWBAR_LLM_MIN_SUSPICIOUS` | `3` | suspicious functions needed for the "high-confidence LLM" note |
| `CROWBAR_LLM_MIN_BEHAVIORS` | `3` | behavior classes needed for that note |
| `CROWBAR_LLM_MIN_COVERAGE` | `0.6` | coverage needed for that note |
| `CROWBAR_LLM_MIN_ANALYZED` | `20` | analyzed functions needed for that note |

## Decompilation

`main.py` uses `auto` mode unless you pass `--decompile-mode`. In `auto` mode it decompiles every
function up to 300, and the 300 highest-priority ones in larger files.

| Variable | Default | Meaning |
|---|---|---|
| `CROWBAR_AUTO_ALL_CAP` | `300` | decompile everything up to this many functions |
| `CROWBAR_AUTO_TOP_N` | `300` | how many to decompile above that |
| `CROWBAR_MAX_DECOMPILE` | `100` | limit for `--decompile-mode top` |
| `CROWBAR_GHIDRA_MAXMEM` | JVM default | Ghidra heap, for example `5g` |

## Tool limits

| Variable | Default | Meaning |
|---|---|---|
| `CROWBAR_GHIDRA_TIMEOUT` | `600` | seconds |
| `CROWBAR_CAPA_TIMEOUT` | `3600` | seconds |
| `CROWBAR_FLOSS_TIMEOUT` | `300` | seconds |
| `CROWBAR_READELF_TIMEOUT` | `30` | seconds |
| `CROWBAR_CAPA_MAX_MEMORY_MB` | `8192` | capa memory limit; `0` turns it off |
| `CROWBAR_TOOL_PROFILE` | `deep` | `core` or `deep` |

`--ghidra-timeout`, `--capa-timeout`, `--floss-timeout` and `--profile` set the same values from
the command line.

## Scripts and containers

| Variable | Default | Meaning |
|---|---|---|
| `CROWBAR_SCRIPT_DEOBF` | `1` | static script deobfuscation; nothing is executed |
| `CROWBAR_CONTAINER_MAX_ANALYZED` | `4` | PE/ELF members that get the full analysis (YARA scans all of them) |
| `CROWBAR_CONTAINER_MAX_BYTES` | `314572800` | skip extraction above this total size |
| `CROWBAR_CONTAINER_MAX_FILES` | `200` | skip extraction above this many entries |
| `CROWBAR_CONTAINER_TIMEOUT` | `300` | 7-Zip timeout in seconds |

## Storage and web UI

| Variable | Default | Meaning |
|---|---|---|
| `CROWBAR_DB_PATH` | `crowbaraf.db` | SQLite file |
| `CROWBAR_MAX_UPLOAD_MB` | `200` | upload limit |
| `CROWBAR_UI_DATA_DIR` | `runs/ui` | files created by the `/v2` UI |
| `CROWBAR_HOST_MAX_STATE_MB` | `500` | largest state file the host stage accepts |
| `CROWBAR_VM_NAME`, `CROWBAR_VM_USER`, `CROWBAR_VM_REPO` | see `web_v2.py` | defaults for the VirtualBox form in `/v2` |
