# difflux

**English** | [한국어](./README.ko.md)

Differential black-box web pentest CLI that verifies findings against a live HTTP baseline and compiles confirmed
issues into reusable [Nuclei](https://github.com/projectdiscovery/nuclei) v3 YAML templates.

`difflux` chains `nmap`, `ffuf`, `katana`, `httpx`, and `nuclei` into a deduplicated attack surface graph, checks every
probe against a recorded baseline response, and turns confirmed findings into deterministic YAML templates you can
re-run in milliseconds.

> [!CAUTION]
> Only run `difflux` against targets you own or have explicit written authorization to test.

## Quick Start

```bash
bun install
bun run dev doctor
bun run dev scan --target example.com --no-ai
```

Or build the standalone bundle:

```bash
bun run build
bun dist/index.js scan --target example.com --no-ai
```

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

1. **Recon & Graph**: Runs `nmap` (with allowlisted non-destructive NSE scripts and `/24`–`/32` CIDR host discovery),
   chains `ffuf` hidden path discovery into `katana`, drops static assets, enriches the graph with `httpx -tech-detect`
   fingerprinting (gracefully skipped if `httpx` is absent) and HTML page context (`<title>`, `generator`, forms), and
   saves `graph.json` for optional reuse.
2. **Hybrid Scanning & Differential Verification**: Combines stack-mapped `nuclei (-tags)`, non-HTTP `network/`·`ssl/`
   checks, and parameterized `nuclei -dast` fuzzing with a baseline-compared HTTP verifier. Findings are promoted to
   `Confirmed` conservatively (unencoded HTML-context reflection, prefixed SSTI evaluation, explicit error indicators,
   or latency jump), while escaped/alphanumeric reflections and generic `500` transitions stay `Suspected`.
3. **Closed-Loop Compilation**: Serializes `Confirmed` findings (including multi-step token/cookie chains) into
   Nuclei v3 templates under `templates/difflux-*.yaml` and checks syntax with `nuclei -validate -duc`.
4. **Hardcoded Guardrails**: Every outbound request and redirect passes `assertInScope` (host, subdomain, `/24`–`/32`
   CIDR, port, IP-obfuscation checks), `assertNonDestructivePayload`, HTTP-only LLM boundaries, and a bounded
   concurrency limiter.

## Usage

### Deterministic mode (`--no-ai`)

No external LLM calls. Uses `nmap`, `ffuf`, `katana`, `httpx`, stack-mapped `nuclei`, and deterministic probes:

```bash
bun run dev scan --target example.com --no-ai
```

To inspect a single local service port without running `nmap`, pass `--skip-nmap`:

```bash
bun run dev scan --target localhost:8080 --skip-nmap --no-ai
```

### Subnet scan (IPv4 CIDR `/24`–`/32`)

Pass an authorized `/24`–`/32` IPv4 CIDR to enumerate alive hosts first (`nmap -sn`), automatically exclude local
interfaces and portless hosts, and merge all active hosts into a single report and terminal tree:

```bash
bun run dev scan --target 192.168.56.0/24 --no-ai
```

By default, the terminal tree shows only items with `Confirmed` or `Suspected` findings; pass `--show-all` to list
every discovered host, service, and endpoint.

To only enumerate the alive hosts without scanning them, pass `--ping-only`: `difflux` prints one host per line and
exits, so you can pick a host and re-run `scan` against it.

```bash
bun run dev scan --target 192.168.56.0/24 --ping-only
```

### Hybrid mode (Ollama / OpenAI-compatible API)

Point `difflux` at any `/v1/chat/completions` endpoint to propose and verify multi-step HTTP chains:

```bash
export LLM_BASE_URL="http://localhost:11434"
export LLM_MODEL="qwen2.5:14b"
export LLM_API_KEY="sk-..." # optional for local Ollama

bun run dev scan --target example.com
```

> [!NOTE]
> If `LLM_BASE_URL` is unset, unreachable, or returns invalid JSON, `difflux` falls back to `--no-ai` heuristics and
> finishes the scan.

### Re-verify a finding (`verify`) & reuse recon (`graph.json`)

Re-run a compiled template after patching, or skip `nmap`/`ffuf`/`katana`/`httpx` by reusing a saved `graph.json`
(which already includes fingerprinted technologies and page context):

```bash
# Update the local Nuclei template database (nuclei -ut) on demand
bun run dev update --templates

# Re-scan: cached Recon/nuclei/probe/LLM results are reused (<output>/cache, 1h TTL); --no-cache rescans everything
bun run dev scan --target localhost:8080
bun run dev scan --target 10.0.0.5 --target 192.168.56.0/24 --cache-ttl 600000

# Skip Recon and Nuclei; re-run Verify (heuristics + LLM) -> Compile -> Report only
bun run dev verify --graph ./difflux-output/graph.json

# Re-render the terminal tree from saved graph.json + report.json without scanning
bun run dev report --show-all
bun run dev report --list
bun run dev report --diff <prev-run-id>
```

- **Cache**: one hash-named directory per target host. Recon is cached per run and option set; nuclei targets/services,
  verify probes, and LLM plans are cached per item, so only new or changed items are rescanned. Each file expires on
  its own TTL, and partial (timed-out/failed) results are never cached.
- **`--graph` without `--target`**: restores `TargetScope` from `graph.json`; a mismatching `--target` fails.
- **`update --templates`**: refreshes the local Nuclei template database (`nuclei -ut`); `scan --update template` runs
  the same refresh before the scan.

### CLI Options

#### Top-Level

| Flag            | Description       | Default |
| --------------- | ----------------- | ------- |
| `-v, --version` | Show CLI version  | -       |
| `-h, --help`    | Display help text | -       |

#### `scan`

| Flag                      | Description                                                        | Default                |
| ------------------------- | ------------------------------------------------------------------ | ---------------------- |
| `-t, --target <target>`   | Host, IP, `host:port`, URL, or CIDR (`/24`–`/32`); repeatable      | -                      |
| `--no-cache`              | Disable all caches: Recon, nuclei, verify, LLM (no reads/writes)   | `false`                |
| `--cache-ttl <ms>`        | Per-file cache lifetime; expired files are deleted, `0` disables   | `3600000` (1h)         |
| `--no-ai`                 | Run deterministic mode only (skip LLM calls)                       | `false`                |
| `--no-probe-policy`       | Disable the safety gate & request caps; authorized targets only    | `false`                |
| `--no-fuzz`               | Skip `ffuf` hidden path discovery during recon                     | `false`                |
| `-w, --wordlist <path>`   | Custom wordlist file path for `ffuf`                               | `wordlists/common.txt` |
| `-o, --output <dir>`      | Directory for reports, metrics, and templates                      | `./difflux-output`     |
| `--top-ports [n]`         | Scan top `n` ports with `nmap`                                     | `1000`                 |
| `--full-ports`            | Scan all 65,535 TCP ports via `nmap -p-`                           | `false`                |
| `-p, --ports <spec>`      | Explicit `nmap -p` port spec (e.g., `80,443`, `1-1000`)            | -                      |
| `--skip-nmap`             | Skip `nmap` and inspect only the target port                       | `false`                |
| `--ping-only`             | Discover a CIDR's alive hosts only                                 | `false`                |
| `--update <target>`       | Update resources before scanning (supported: `template`)           | -                      |
| `-b, --cookie <k=v>`      | Cookie header entry (repeatable)                                   | `[]`                   |
| `-H, --header <Key: Val>` | Custom HTTP header (repeatable)                                    | `{}`                   |
| `-c, --concurrency <n>`   | Max concurrent outbound HTTP probes                                | `5`                    |
| `--http-timeout <ms>`     | HTTP request timeout in ms                                         | `10000`                |
| `--scanner-timeout <ms>`  | External scanner subprocess timeout in ms                          | `none`                 |
| `--llm-timeout <ms>`      | LLM API request timeout in ms                                      | `120000`               |
| `-v, --verbose`           | Print `[debug][Stage]` logs to stderr and final tree summary       | `false`                |
| `-q, --quiet`             | Suppress progress and tree; emit only warnings/errors and `[DONE]` | `false`                |
| `--no-color`              | Disable ANSI color output (also respects `NO_COLOR` / non-TTY)     | `false`                |
| `-a, --show-all`          | Show all discovered services and endpoints in terminal tree        | `false`                |

> [!CAUTION]
> `--no-probe-policy` turns off the hard-coded safety gate: the destructive-payload filter, the state-mutating
> method/endpoint blocks, the credential-submission block, and the per-endpoint request caps are all disabled.
> **There is no automatic target check** — you alone are responsible for running it only against systems you are
> authorized to test (e.g. a local VM or private lab). The `TargetScope` lock still applies, so probes cannot
> leave the target host, but never point this flag at production or third-party systems.

#### `verify`

| Flag                      | Description                                                        | Default               |
| ------------------------- | ------------------------------------------------------------------ | --------------------- |
| `-t, --target <target>`   | Target host, IP, `host:port`, or URL (optional with `--graph`)     | -                     |
| `-g, --graph [path]`      | Verify endpoints from a saved `graph.json` (skips Recon & Nuclei)  | `<output>/graph.json` |
| `--no-ai`                 | Run deterministic mode only (skip LLM calls)                       | `false`               |
| `--no-probe-policy`       | Disable the safety gate & request caps; authorized targets only    | `false`               |
| `-o, --output <dir>`      | Directory for reports, metrics, and templates (`--graph` mode)     | `./difflux-output`    |
| `-b, --cookie <k=v>`      | Cookie header entry (repeatable)                                   | `[]`                  |
| `-H, --header <Key: Val>` | Custom HTTP header (repeatable)                                    | `{}`                  |
| `-c, --concurrency <n>`   | Max concurrent outbound HTTP probes                                | `5`                   |
| `--http-timeout <ms>`     | HTTP request timeout in ms                                         | `10000`               |
| `--scanner-timeout <ms>`  | External scanner subprocess timeout in ms                          | `none`                |
| `--llm-timeout <ms>`      | LLM API request timeout in ms                                      | `120000`              |
| `-v, --verbose`           | Print `[debug][Stage]` logs to stderr and final tree summary       | `false`               |
| `-q, --quiet`             | Suppress progress and tree; emit only warnings/errors and `[DONE]` | `false`               |
| `--no-color`              | Disable ANSI color output (also respects `NO_COLOR` / non-TTY)     | `false`               |
| `-a, --show-all`          | Show all discovered services and endpoints in terminal tree        | `false`               |

#### `report`

| Flag                   | Description                                                        | Default            |
| ---------------------- | ------------------------------------------------------------------ | ------------------ |
| `[run]`                | Archived run ID (`history/<id>`) or directory path (positional)    | `latest`           |
| `-o, --output <dir>`   | Directory containing saved `graph.json`, `report.json`, `history/` | `./difflux-output` |
| `-l, --list`           | List archived scan runs under `<output>/history/`                  | `false`            |
| `-d, --diff <runs...>` | Compare two runs (`<prev> [curr]`; defaults `curr` to latest)      | -                  |
| `-a, --show-all`       | Show all discovered services and endpoints in terminal tree        | `false`            |
| `--no-color`           | Disable ANSI color output (also respects `NO_COLOR` / non-TTY)     | `false`            |

#### `doctor`

| Flag                  | Description         | Default |
| --------------------- | ------------------- | ------- |
| `--http-timeout <ms>` | Check timeout in ms | `10000` |

#### `models`

| Flag                  | Description           | Default |
| --------------------- | --------------------- | ------- |
| `--http-timeout <ms>` | Request timeout in ms | `10000` |

#### `update`

| Flag                     | Description                                                    | Default |
| ------------------------ | -------------------------------------------------------------- | ------- |
| `--templates`            | Update the local Nuclei template database (`nuclei -ut`)       | -       |
| `--scanner-timeout <ms>` | External scanner subprocess timeout in ms                      | `none`  |
| `-v, --verbose`          | Print `[debug][Update]` logs to stderr                         | `false` |
| `-q, --quiet`            | Suppress progress; emit only warnings/errors and `[DONE]`      | `false` |
| `--no-color`             | Disable ANSI color output (also respects `NO_COLOR` / non-TTY) | `false` |

## Docker

Run `difflux` using the pre-built `kimzuni/difflux:latest` image with `nmap`, `ffuf`, `katana`, `httpx`, and `nuclei`
already installed.

### Docker Compose

```bash
docker compose run --rm difflux doctor
docker compose run --rm difflux scan --target example.com --no-ai
docker compose run --rm difflux scan --target localhost:8080 --skip-nmap --no-ai
```

`docker-compose.yml` uses `kimzuni/difflux:latest`, loads `.env` if present, mounts `./difflux-output` to
`/app/difflux-output` and `./wordlists` to `/app/wordlists` (auto-populating `common.txt` if missing), and persists
Nuclei templates in the `nuclei-templates` volume.

### Docker CLI

```bash
docker run --rm --network host \
  -v "$(pwd)/difflux-output:/app/difflux-output" \
  kimzuni/difflux:latest scan --target example.com --no-ai
```

Add `--env-file .env` to enable hybrid AI mode.

To bake Nuclei templates into a custom image for offline environments (disabled by default to keep the image small),
pass `--build-arg PRELOAD_NUCLEI_TEMPLATES=true` when running `docker build`.

> [!NOTE]
> `docker-compose.yml` enables `host.docker.internal` by default. To reach host `localhost` services or local VMs
> directly on Linux, uncomment `network_mode: host` (and remove `extra_hosts`) or pass `--network host` to `docker run`.

## Output Layout

```text
difflux-output/
├── graph.json               # Saved AttackSurfaceGraph (reusable via verify --graph)
├── cache/<target-hash>/     # meta.json + recon/ (per run), nuclei/ verify/ llm/ (per item), TTL-bound
├── report.md                # Severity-sorted findings, diff evidence, curl PoCs, remediations
├── report.json              # Structured JSON report
├── metrics.json             # Stage timings, probe/hypothesis counts, token usage, FP stats
├── history/                 # Timestamped per-run archives (<target>_<YYYYMMDD-HHmmss>/)
├── templates/
│   └── difflux-*.yaml       # Validated Nuclei v3 templates for Confirmed findings
└── .update-check.json       # Cached latest-release check (refreshed hourly)
```

> [!NOTE]
> On each run (except `--help`/`--version`), `difflux` checks the latest GitHub release and prints a one-line notice
> when a newer version exists. The result is cached in `<output>/.update-check.json` for an hour to avoid repeated
> requests, and any failure is ignored silently. Set `DIFFLUX_NO_UPDATE_CHECK` to any non-empty value, or pass
> `-q`/`--quiet`, to skip the check entirely.

## Requirements

- [Bun](https://bun.sh) `>= 1.4.5`
- External binaries in `PATH`:
  + `nmap`
  + `ffuf` (optional; skipped with `--no-fuzz`)
  + `katana`
  + `httpx` (optional; technology fingerprinting for Nuclei tag routing)
  + `nuclei`

Run `bun run dev doctor` to check installed binaries and `LLM_BASE_URL` connectivity, or `bun run dev models` to
list models served by the configured LLM endpoint.

## Development

```bash
bun run test         # Run unit and integration tests
bun run typecheck    # Type-check with Bun
bun run lint:eslint  # Lint TypeScript sources
bun run build        # Bundle into dist/index.js
```
