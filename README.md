# difflux

**English** | [한국어](./README.ko.md)

> [!CAUTION]
> Only use this tool against targets you own or are otherwise authorized to test, such as with prior permission.
> You alone bear full responsibility for its use.

`difflux` is a black-box vulnerability scanning CLI. It merges `nmap`, `ffuf`, `katana`, `httpx`, and `nuclei` into a
single attack surface graph, compares every probe against a recorded HTTP baseline to filter out false positives, and
compiles confirmed findings into re-runnable [Nuclei](https://github.com/projectdiscovery/nuclei) v3 templates.

## How It Works

```mermaid
flowchart TD
	target(["Target<br/>URL · host:port · CIDR /24–/32"])

	subgraph recon ["1 · Recon"]
		direction LR
		nmap["nmap<br/>alive hosts(CIDR) · ports scan"] --> ffuf["ffuf<br/>Pathfinding"] --> katana["katana<br/>links · forms · JS"]
	end

	asg[("2 · Attack Surface Graph<br/>deduped endpoints · params · tech stack")]
	scan["3 · Scan<br/>nuclei: tech-tagged · network/ssl · DAST"]

	subgraph verify ["4 · Verify"]
		direction LR
		heur["Heuristic probes"] --> diff{"Baseline vs probe<br/>diff"}
		llm["LLM planner<br/>(optional)"] -.-> diff
	end

	compile["5 · Compile<br/>Confirmed → Nuclei YAML"]
	report["6 · Report<br/>report.md · report.json"]
	dropped["False positives<br/>filtered out"]
	recheck["0 · verify<br/>re-check after patching"]

	target --> recon --> asg --> scan --> verify
	diff -- Confirmed --> compile --> report
	diff -- Suspected --> report
	diff -.-> dropped
	compile -.-> recheck
```

- **Recon → Graph** — `nmap` → `ffuf` → `katana` (with optional `httpx` fingerprinting) merge into a deduplicated
  `graph.json` of endpoints, parameters, and tech stacks.
- **Scan → Verify** — tech-tagged `nuclei` combined with differential probes; promoted to `Confirmed` only on
  measurable signals, while soft-404s and inert reflections are filtered into `False Positives`.
- **Compile → Report** — confirmed findings become `nuclei -validate`'d v3 templates, with reproducible `curl` PoCs
  and baseline-vs-probe evidence in `report.md`.
- **Safeguards** — a strict scope lock, non-destructive payload filter, per-endpoint request caps, and bounded
  concurrency, all enforced in code.

Optional **hybrid mode** connects to an OpenAI-compatible endpoint (local Ollama or cloud) so the LLM proposes
app-logic/IDOR/auth-bypass hypotheses. Without one, difflux runs fully deterministic heuristics (`--no-ai`).

## Quick Start

First, download this repository.

### Docker

```bash
docker compose run --rm difflux --help
```

### with Bun

This requires installing the tools difflux uses (such as `nuclei`) yourself.

```bash
bun install
bun difflux doctor  # check scanner binaries + LLM connectivity
bun difflux --help
```

### Binary Build with Bun

You can build a standalone binary directly; output is written under the `dist` folder.

```bash
bun install
bun run build:amd64
bun run build:arm64
```

## Usage

> [!NOTE]
> For convenience, commands are written as `difflux`.
> Substitute the appropriate prefix for your setup.

```bash
# Deterministic scan (no LLM calls)
difflux scan --target example.com --no-ai

# Inspect a single port without nmap
difflux scan --target localhost:8080 --skip-nmap --no-ai

# Hybrid mode: point at any OpenAI-compatible endpoint
LLM_BASE_URL=http://localhost:11434 LLM_MODEL=qwen2.5:14b difflux scan --target example.com

# Subnet sweep (IPv4 /24–/32): discover alive hosts, merge into one report
difflux scan --target 192.168.56.0/24 --no-ai
difflux scan --target 192.168.56.0/24 --ping-only   # list alive hosts only, then exit

# Re-verify endpoints from a saved graph (skips Recon–Nuclei)
difflux verify --graph ./difflux-output/graph.json

# Reports & history (no scanning)
difflux report --list                # list archived runs under <output>/history/
difflux report --diff <prev-run-id>  # diff a past run against the latest

# Refresh the local Nuclei template DB (nuclei -ut)
difflux update --templates
```

## CLI Options

### Top-Level

| Flag            | Description       | Default |
| --------------- | ----------------- | ------- |
| `-v, --version` | Show CLI version  | -       |
| `-h, --help`    | Display help text | -       |

### `scan`

| Flag                      | Description                                                               | Default                |
| ------------------------- | ------------------------------------------------------------------------- | ---------------------- |
| `-t, --target <target>`   | Host, IP, `host:port`, URL, or CIDR (`/24`–`/32`); repeatable             | -                      |
| `--no-cache`              | Disable cache reads/writes                                                | `false`                |
| `--cache-ttl <ms>`        | Cache lifetime; expired files are deleted, `0` disables                   | `3600000` (1h)         |
| `--no-ai`                 | Run deterministic mode only (skip LLM calls)                              | `false`                |
| `--no-probe-policy`       | Disable safeguards & request caps                                         | `false`                |
| `--no-fuzz`               | Skip `ffuf`-based path discovery during recon                             | `false`                |
| `-w, --wordlist <path>`   | Custom wordlist file path for `ffuf`                                      | `wordlists/common.txt` |
| `-o, --output <dir>`      | Directory for reports / metrics / templates                               | `./difflux-output`     |
| `--top-ports [n]`         | Scan top `n` ports with `nmap`                                            | `1000`                 |
| `--full-ports`            | Scan all TCP ports via `nmap -p-`                                         | `false`                |
| `-p, --ports <spec>`      | Explicit `nmap -p` port spec (e.g., `80,443`, `1-1000`)                   | -                      |
| `--skip-nmap`             | Skip `nmap`; inspect only the port from `<target>`                        | `false`                |
| `--ping-only`             | Discover a CIDR's alive hosts only (via `nmap`)                           | `false`                |
| `--update <target>`       | Update resources before scanning                                          | -                      |
| `-b, --cookie <k=v>`      | Cookie header entry (repeatable)                                          | `[]`                   |
| `-H, --header <Key: Val>` | Custom HTTP header (repeatable)                                           | `{}`                   |
| `-c, --concurrency <n>`   | Max concurrent outbound HTTP probes                                       | `5`                    |
| `--http-timeout <ms>`     | HTTP request timeout in ms                                                | `10000`                |
| `--scanner-timeout <ms>`  | External scanner subprocess timeout in ms                                 | `none`                 |
| `--llm-timeout <ms>`      | LLM API request timeout in ms                                             | `120000`               |
| `-v, --verbose`           | `[1234-12-34 12:34:56][Stage]` logs (stderr) and final tree summary       | `false`                |
| `-q, --quiet`             | Suppress progress and result tree; emit only warnings/errors and `[DONE]` | `false`                |
| `--no-color`              | Disable ANSI color output (`NO_COLOR`/non-TTY auto-detected)              | `false`                |
| `-a, --show-all`          | Show even services/endpoints with no findings in the terminal tree        | `false`                |

> [!CAUTION]
> `--no-probe-policy` disables the safeguards. The destructive-payload filter, state-mutating method/endpoint blocks,
> the credential-submission block, and per-endpoint request caps are all turned off.
> There is no automatic target check, so use it only on systems you are authorized to test (e.g. a local VM or private
> lab). Probes outside the `<target>` scope are still blocked.

### `verify`

| Flag                      | Description                                                               | Default               |
| ------------------------- | ------------------------------------------------------------------------- | --------------------- |
| `-t, --target <target>`   | Optional with `--graph`                                                   | -                     |
| `-g, --graph [path]`      | Verify endpoints from saved data                                          | `<output>/graph.json` |
| `--no-ai`                 | Run deterministic mode only (skip LLM calls)                              | `false`               |
| `--no-probe-policy`       | Disable safeguards & request caps                                         | `false`               |
| `-o, --output <dir>`      | Directory for reports / metrics / templates (`--graph` mode)              | `./difflux-output`    |
| `-b, --cookie <k=v>`      | Cookie header entry (repeatable)                                          | `[]`                  |
| `-H, --header <Key: Val>` | Custom HTTP header (repeatable)                                           | `{}`                  |
| `-c, --concurrency <n>`   | Max concurrent outbound HTTP probes                                       | `5`                   |
| `--http-timeout <ms>`     | HTTP request timeout in ms                                                | `10000`               |
| `--scanner-timeout <ms>`  | External scanner subprocess timeout in ms                                 | `none`                |
| `--llm-timeout <ms>`      | LLM API request timeout in ms                                             | `120000`              |
| `-v, --verbose`           | `[1234-12-34 12:34:56][Stage]` logs (stderr) and final tree summary       | `false`               |
| `-q, --quiet`             | Suppress progress and result tree; emit only warnings/errors and `[DONE]` | `false`               |
| `--no-color`              | Disable ANSI color output (`NO_COLOR`/non-TTY auto-detected)              | `false`               |
| `-a, --show-all`          | Show even services/endpoints with no findings in the terminal tree        | `false`               |

### `report`

| Flag                   | Description                                                        | Default            |
| ---------------------- | ------------------------------------------------------------------ | ------------------ |
| `[run]`                | Archived run ID (`history/<id>`) or directory path (positional)    | `latest`           |
| `-o, --output <dir>`   | Directory containing `graph.json`, `report.json`, `history/`       | `./difflux-output` |
| `-l, --list`           | List archived runs under `<output>/history/`                       | `false`            |
| `-d, --diff <runs...>` | Compare two runs (`<prev> [curr]`; `curr` defaults to `latest`)    | -                  |
| `--no-color`           | Disable ANSI color output (`NO_COLOR`/non-TTY auto-detected)       | `false`            |
| `-a, --show-all`       | Show even services/endpoints with no findings in the terminal tree | `false`            |

### `doctor` / `models`

| Flag                  | Description                   | Default |
| --------------------- | ----------------------------- | ------- |
| `--http-timeout <ms>` | Check / request timeout in ms | `10000` |

### `update`

| Flag                     | Description                                                  | Default |
| ------------------------ | ------------------------------------------------------------ | ------- |
| `--templates`            | Update the local Nuclei template database (`nuclei -ut`)     | -       |
| `--scanner-timeout <ms>` | External scanner subprocess timeout in ms                    | `none`  |
| `-v, --verbose`          | `[debug][Update]` logs (stderr)                              | `false` |
| `-q, --quiet`            | Suppress progress; emit only warnings/errors and `[DONE]`    | `false` |
| `--no-color`             | Disable ANSI color output (`NO_COLOR`/non-TTY auto-detected) | `false` |

## Environment Variables

Hybrid AI mode is enabled automatically only when `LLM_BASE_URL` is set.

| Variable                  | Purpose                                                         | Default       |
| ------------------------- | --------------------------------------------------------------- | ------------- |
| `LLM_BASE_URL`            | OpenAI-compatible base URL                                      | - (`--no-ai`) |
| `LLM_MODEL`               | Model name used for hybrid planning                             | `gpt-4o-mini` |
| `LLM_API_KEY`             | API key for the LLM endpoint                                    | -             |
| `DIFFLUX_NO_UPDATE_CHECK` | Any value set skips the latest-release check                    | -             |
| `NO_COLOR`                | Any value set disables ANSI color output (same as `--no-color`) | -             |

The latest-release check result is cached, so re-runs within an hour skip it. When a newer version is available, a
notice is printed.

## Output Layout

```text
difflux-output/
├── graph.json               # Saved AttackSurfaceGraph (reusable via verify --graph)
├── cache/<target-hash>/     # recon/ (per run), nuclei/ verify/ llm/ (per item), TTL-bound
├── report.md                # Severity-sorted findings, diff evidence, curl PoCs, remediations
├── report.json              # Structured JSON report
├── metrics.json             # Stage timings, probe/hypothesis counts, token usage, FP stats
├── history/                 # Timestamped per-run archives (<target>_<YYYYMMDD-HHmmss>/)
├── templates/               # Validated Nuclei v3 templates (difflux-*.yaml) for Confirmed findings
└── .update-check.json       # Cached latest-release check (refreshed hourly)
```

## Development & Contributing

```bash
bun run dev <cmd>    # Run the CLI from source
bun run check        # Typecheck + tests + lint
bun run build        # Bundle into dist/index.js
```
