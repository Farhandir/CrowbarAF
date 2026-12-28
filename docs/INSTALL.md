# Installation

CrowbarAF is developed and tested on Linux (Ubuntu and Kali) with Python 3.12.
The Python part takes about a minute. The external tools take longer, and you can add them one at a
time: a missing tool does not stop the pipeline, but its evidence is missing from the result.

Turkish version: [`SETUP.md`](SETUP.md).

## 1. Python packages

```bash
git clone https://github.com/Farhandir/CrowbarAF.git
cd CrowbarAF
./scripts/setup.sh --with-tools     # .venv + core packages + capa, FLOSS, YARA, TLSH
source .venv/bin/activate
```

Without `--with-tools` you get only the core packages. TLSH compiles from source, so install
`build-essential` and `python3-dev` if it fails.

## 2. System packages

```bash
sudo apt update
sudo apt install -y binutils upx-ucl 7zip unzip
```

| Package | Needed for |
|---|---|
| `binutils` | `readelf`: ELF imports and section entropy |
| `upx-ucl` | unpacking UPX samples |
| `7zip` | opening installers and archives (`p7zip-full` on older releases) |

## 3. Ghidra (decompilation)

Without Ghidra there is no decompiled code for native files, so the LLM stage has nothing to
explain. You need **JDK 21 or newer** (a JRE is not enough) and **Ghidra 12.1.x**, the version we test with.

1. Install a JDK, for example `sudo apt install -y openjdk-21-jdk`.
2. Download `ghidra_12.1.4_PUBLIC_*.zip` from the
   [Ghidra releases](https://github.com/NationalSecurityAgency/ghidra/releases) and extract it:

   ```bash
   mkdir -p ~/tools
   unzip ghidra_12.1.4_PUBLIC_*.zip -d ~/tools
   export GHIDRA_INSTALL_DIR=~/tools/ghidra_12.1.4_PUBLIC
   ```

3. Install the Python bridge that ships with Ghidra, inside the `.venv`:

   ```bash
   pip install --no-index -f "$GHIDRA_INSTALL_DIR/Ghidra/Features/PyGhidra/pypkg/dist" pyghidra
   ```

## 4. Rule sets for capa and YARA

**capa finds nothing without rules**, because the pip package does not include them:

```bash
git clone --depth 1 https://github.com/mandiant/capa-rules ~/tools/capa-rules
export CAPA_RULES=~/tools/capa-rules
```

YARA needs a folder with `.yar` or `.yara` files. [YARA Forge](https://github.com/YARAHQ/yara-forge)
is a good starting point, and we use its core set:

```bash
mkdir -p ~/tools/yara-forge
curl -fL -o ~/tools/yara-forge/core.zip \
  https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip
unzip ~/tools/yara-forge/core.zip -d ~/tools/yara-forge
export CROWBAR_YARA_RULES=~/tools/yara-forge/packages/core
```

## 5. Optional tools

| Tool | Adds | How to install |
|---|---|---|
| Detect It Easy (`diec`) | file type, packer and protector names | package for your distribution from the [DIE-engine releases](https://github.com/horsicq/DIE-engine/releases) |
| `ilspycmd` | C# source for .NET samples | `dotnet tool install -g ilspycmd` (needs the .NET SDK) |
| `de4dot` | cleans some obfuscated .NET files first | build from source, then put `de4dot` on `PATH` |
| `pycdc` | Python source from PyInstaller samples | build [pycdc](https://github.com/zrax/pycdc) with `cmake . && make`, then put it on `PATH` |
| `pyinstxtractor` | unpacks PyInstaller samples | installed by `--with-tools` as `pyinstxtractor-ng`; link it to the name CrowbarAF calls: `ln -s pyinstxtractor-ng .venv/bin/pyinstxtractor` |

For .NET samples, `ilspycmd` matters most. Without it CrowbarAF falls back to Ghidra, whose
output for .NET files is unreliable.

## 6. Keep the settings

The `export` lines above last only for the current shell. To keep them, copy the example file and
add your paths to it:

```bash
cp .env.example .env
# edit .env, then load it in each new shell:
set -a; . ./.env; set +a
```

`.env` is git-ignored. Never commit it. All settings are listed in
[`CONFIGURATION.md`](CONFIGURATION.md).

## 7. Check the result

```bash
python scripts/check_tools.py
```

It lists every package and tool as `OK` or `missing`, but it does not check the rule sets. After the
first analysis, look for `tool_errors` in the state file:

```bash
python -c "import json, sys; print(json.load(open(sys.argv[1]))['tool_errors'])" runs/demo.state.json
```

An empty list means that no tool reported an error.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `analyzeHeadless not found` | `GHIDRA_INSTALL_DIR` is not set in this shell (step 3) |
| `capa exited with code 10 ... default embedded rules not found` | `CAPA_RULES` is not set (step 4) |
| `yara-python is not installed (rules configured in ...)` | run `./scripts/setup.sh --with-tools` |
| Many `HTTP 429` or `503` errors from the LLM | lower `CROWBAR_LLM_MAX_WORKERS` |
| Large files hit a timeout | raise the timeouts in [`CONFIGURATION.md`](CONFIGURATION.md) |

DIE and an unset YARA rule folder are the exceptions: if they are missing, the run does not record
an error. Check them with `check_tools.py` and `echo $CROWBAR_YARA_RULES` before a run that matters.
