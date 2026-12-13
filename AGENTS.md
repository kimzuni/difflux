# AGENTS.md

## 1. Project Overview

- **Project Name**: `difflux`
- **Goal**: Build an open-source, lightweight, black-box autonomous penetration testing CLI.
- **Core Value Proposition (USP)**: Unlike existing AI pentest wrappers that dump raw scanner logs into an LLM and report unverified guesses, this tool combines:
  1. **Attack Surface State Graph**: Compresses and normalizes outputs from `nmap`, `ffuf`, `katana`, and `nuclei` into a deduplicated graph of endpoints, parameters, auth contexts, and tech stacks.
  2. **Multi-Step Exploit Chaining & Differential HTTP Verifier**: Uses AI reasoning (via OpenAI-compatible endpoints such as local Ollama or cloud APIs) to generate non-destructive test payloads, executes them via Bun's native `fetch`, and verifies true positives by comparing differential responses (status, length, latency, body structure) against a baseline request.
  3. **Closed-Loop PoC-to-Nuclei Compiler**: Compiles verified HTTP exploit flows into reusable multi-step `nuclei` YAML templates (`*.yaml`) so subsequent scans or patch verifications run deterministically in milliseconds without AI calls.
  4. **Hardcoded Guardrails**: Enforces strict target scope locks (blocking out-of-scope domains/IPs), rate limits, and destructive command filters at the code level.

## 2. Tech Stack & Runtime Environment

- **Language & Runtime**: TypeScript executed on **Bun** (`>= 1.4.5`).
- **Bundling**: Bundle source and dependencies into `dist/index.js` via `bun run build`.
- **Integrated External Binaries** (invoked via `Bun.spawn`):
  - `nmap` (XML output `-oX -` for port/service discovery)
  - `ffuf` (JSON output `-of json` with `-ac` and bounded `-maxtime` for hidden web path discovery; optional via `--no-fuzz`)
  - `katana` (JSONL output `-jsonl` for JS-aware web crawling)
  - `nuclei` (JSONL output `-jsonl` for template scanning and custom YAML verification)
- **LLM Integration**:
	- Vendor-agnostic OpenAI-compatible `/v1/chat/completions` client configured via `LLM_BASE_URL`, `LLM_API_KEY`, and `LLM_MODEL`.
	- Must gracefully fall back to deterministic heuristic payloads when `--no-ai` is passed or no LLM endpoint is configured.

### Dependencies

- Always check license compatibility (MIT, Apache-2.0, ISC, BSD) before adding any new dependency.
- **Allowed without approval:** Well-established, widely adopted ecosystem packages (e.g., `zod`, `commander`, `citty`, `chalk`, `execa`, `yaml`) may be installed directly via `bun add <pkg>` even if the required logic is relatively short, provided they are actively maintained and license-compatible.
- **Requires user approval:** Before installing obscure, low-adoption, experimental, or unmaintained packages—or any package with a copyleft/restrictive license—stop and ask the user for confirmation with the package name, purpose, and license.
- **Avoid trivial micro-packages:** Do not install single-function micro-utilities (e.g., `is-odd`, `left-pad`) when native TypeScript or built-in Bun/Node.js APIs suffice.

## 3. Project Structure

Keep this directory map synchronized whenever new submodules are added or split:

```plaintext
├── src/
│   ├── index.ts              # Thin CLI entrypoint (calls cli/index.ts only)
│   ├── cli/                  # CLI submodules + `index.ts` barrel
│   │   ├── index.ts          # Public barrel re-exporting CLI submodules
│   │   ├── args.ts           # Subcommand/flag parsing & usage text
│   │   ├── config.ts         # TargetScope & ScanConfig builders
│   │   ├── doctor.ts         # External scanner & LLM connectivity diagnostics
│   │   ├── models.ts         # LLM `/v1/models` fetcher & model list formatter
│   │   ├── options.ts        # Shared CLI constants, flag types, parsers & normalizers
│   │   ├── progress.ts       # Live stage progress reporter & result tree printer
│   │   ├── runner.ts         # Subcommand routing (`runCli`)
│   │   ├── scan.ts           # `scan` command runner for single or repeatable `--target` values
│   │   └── version-check.ts  # Cached (1h, `<output>/.update-check.json`) GitHub latest-release update notice
│   ├── types/                # Domain interfaces split by concern + `index.ts` barrel
│   │   ├── index.ts          # Public barrel re-exporting domain types
│   │   ├── config.ts         # TargetScope, LLMConfig, ScanConfig, ValidationResult
│   │   ├── graph.ts          # HttpMethod, ServiceNode, EndpointNode, AuthContext, AttackSurfaceGraph
│   │   ├── finding.ts        # Severity, FindingStatus, VerificationEvidence, VulnerabilityFinding
│   │   └── ai.ts             # ExploitExtractRule, ExploitStep, ExploitHypothesis, LLMPlanResponse
│   ├── utils/                # Zod schemas, runtime guards & JSON sanitizers + `index.ts` barrel
│   │   ├── index.ts          # Public barrel re-exporting utils
│   │   ├── schemas.ts        # Zod runtime schemas for domain & LLM models
│   │   ├── finding-schemas.ts # Captured request, evidence & finding schemas
│   │   ├── guards.ts         # Type guard wrappers & ScanConfig validator
│   │   ├── helpers.ts        # Shared error, string/slug, shell-quoting, snippet, header & CLI-flag helpers
│   │   ├── item-cache.ts     # Hash-named per-target cache dirs (`meta.json`, namespaces), item-level TTL store & pruner
│   │   ├── json.ts           # Markdown fence stripper, JSONL & LLM JSON parsers
│   │   └── spawn.ts          # Optional-timeout Bun.spawn runner, verbose command logger & warning evaluator
│   ├── orchestrator/         # FSM pipeline & scan metrics collector + `index.ts` barrel
│   │   ├── index.ts          # Public barrel re-exporting orchestrator modules
│   │   ├── cache.ts          # Run-level Recon cache (`<target hash>/recon/<options hash>.json`, prune, replay)
│   │   ├── compile.ts        # Confirmed finding -> validated Nuclei template compile loop
│   │   ├── fsm.ts            # Recon->Graph->Scan->Verify->Compile->Report FSM runner
│   │   ├── recon-seeds.ts    # HTTP base URL, katana seed & ffuf subdirectory target builders
│   │   ├── recon.ts          # Chained nmap -> ffuf -> katana recon stage with cache replay
│   │   ├── scan-stage.ts     # Nuclei HTTP/network/DAST Scan stage with per-target/service/URL item cache
│   │   ├── verify.ts         # Targeted `difflux verify` pipeline & seed helpers
│   │   └── metrics.ts        # Stage timing, token usage & A/B metrics.json collector
│   ├── scanners/             # Subprocess wrappers & parsers + `index.ts` barrel
│   │   ├── index.ts          # Public barrel re-exporting scanners
│   │   ├── ffuf.ts           # Ffuf JSON output parser & bounded hidden-path scanner
│   │   ├── httpx.ts          # Httpx JSONL tech-fingerprinting wrapper & graph merger
│   │   ├── wordlist.ts       # Local wordlist resolver & remote default wordlist cache
│   │   ├── nmap-discovery.ts # CIDR alive-host discovery (`nmap -sn -oX -`) & local IP filter
│   │   ├── nmap-findings.ts  # NSE metadata to findings with script output & read-only re-check commands
│   │   ├── nmap-scripts.ts   # Allowlisted safe NSE scripts & `<script>` XML metadata parser
│   │   ├── nmap.ts           # Nmap XML parser & async scan wrapper
│   │   ├── katana.ts         # Katana JSONL parser, static asset filter & crawler wrapper
│   │   ├── nuclei-tags.ts    # Tech-stack to Nuclei `-tags` dynamic mapper
│   │   ├── nuclei-parser.ts  # Nuclei JSONL parser & raw request/response/curl tool evidence builder
│   │   └── nuclei.ts         # Nuclei template bootstrap/update (`update --templates`) & targeted HTTP/network/DAST scan wrappers
│   ├── graph/                # Attack Surface State Graph + `index.ts` barrel
│   │   ├── index.ts          # Public barrel re-exporting graph modules
│   │   ├── builder.ts        # Service/endpoint deduplication & graph builder
│   │   ├── context.ts        # HTML page context (<title>, generator, forms) & tech enricher
│   │   ├── io.ts             # graph.json writer and Zod-validated loader
│   │   ├── scorer.ts         # Attack Surface Score heuristics
│   │   └── serializer.ts     # Token-efficient AI context serializer
│   ├── ai/                   # OpenAI-compatible LLM client & planner + `index.ts` barrel
│   │   ├── index.ts          # Public barrel re-exporting AI modules
│   │   ├── client.ts         # OpenAI-compatible /v1/chat/completions client & fallback validator
│   │   ├── plan-cache.ts     # Item-level LLM plan (`llm/`) & hypothesis chain (`verify/`) cache wrappers
│   │   ├── prompts.ts        # Compact AttackSurfaceGraph prompt builder
│   │   ├── chainer.ts        # Multi-step HTTP chain executor & token/cookie extractor
│   │   └── planner.ts        # AI hypothesis planner & AuthContext graph updater
│   ├── verifier/             # Guardrails & differential verifier + `index.ts` barrel
│   │   ├── index.ts          # Public barrel re-exporting verifier modules
│   │   ├── scope.ts          # Strict TargetScope & CIDR/redirect enforcement
│   │   ├── safety.ts         # Destructive payload filter & concurrency limiter
│   │   ├── policy.ts         # Request content, method & scope policy (relaxable via `--no-probe-policy`); `(endpoint + parameter)` cap keys
│   │   ├── runner.ts         # Shared request caps, execution evidence & catch-all finding gates
│   │   ├── evidence.ts       # Captured evidence summaries & request metadata
│   │   ├── baseline.ts       # Cached missing-path controls & conservative catch-all comparison
│   │   ├── http.ts           # Scoped HTTP client, structure hasher & curl builder
│   │   ├── diff.ts           # Baseline recorder & differential HTTP verifier
│   │   ├── heuristics.ts     # Deterministic canary probe generator & custom template hook
│   │   └── heuristic-runner.ts # Bounded-concurrency heuristic verification runner
│   ├── compiler/             # Closed-loop PoC-to-Nuclei YAML compiler + `index.ts` barrel
│   │   ├── index.ts          # Public barrel re-exporting compiler modules
│   │   ├── nuclei-yaml.ts    # Single/multi-step Confirmed finding to Nuclei v3 YAML compiler
│   │   └── validator.ts      # Template disk writer & `nuclei -validate` runner
│   └── reporter/             # Markdown, JSON & terminal tree renderers + `index.ts` barrel
│       ├── index.ts          # Public barrel re-exporting reporter modules
│       ├── endpoint-group.ts # Identical-result endpoint path grouping & diff formatter
│       ├── evidence.ts       # Differential evidence comparison table & manual curl reproduction renderer
│       ├── finding-map.ts    # Endpoint, service (`host:port`), and host finding mapper
│       ├── history.ts        # Archived run listing, resolution, and report diff renderer
│       ├── markdown.ts       # Severity-sorted report.md renderer
│       ├── terminal.ts       # Pure Unicode tree & stage progress renderer
│       └── writer.ts         # report.md & report.json disk writer, saved-run loader & report.md re-renderer
├── tests/                    # Unit & integration tests mirroring src/ 1:1 (<module>/<file>.test.ts)
│   └── preload.ts            # Test preload (bunfig.toml): disables the real probe interval for mocked fetches
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
├── bunfig.toml
├── package.json
├── tsconfig.json
├── eslint.config.mjs
├── AGENTS.md
└── TASKS.md
```

### Recon & Discovery Strategy

- **Web Discovery Pipeline (`ffuf` -> `katana`)**:
  - For each HTTP/HTTPS service identified by `nmap`, run `ffuf` with a lightweight bundled wordlist (`-ac` auto-calibration, bounded `-maxtime`, JSON output) to uncover unlinked/hidden paths (e.g., behind minimal landing pages).
  - Pass base URLs together with `ffuf`-discovered paths as seeds into `katana` so hidden applications are crawled for forms, links, and JS endpoints.
  - Deduplicate and merge endpoints from `ffuf` and `katana` into `AttackSurfaceGraph` with source attribution.
  - Gracefully skip `ffuf` (warning log only) when `--no-fuzz` is set or the `ffuf` binary/wordlist is unavailable.
- **Excluded Scanners**: Do not integrate `nikto` (overlaps with `nuclei`, high noise, Perl runtime dependency) or `feroxbuster` (default recursive crawling conflicts with `katana` and complicates timeout control).

### Directory & Module Additions

- `src/scanners/ffuf.ts` (exported via `src/scanners/index.ts`): `ffuf` subprocess wrapper, JSON output parser, and endpoint normalizer.
- `wordlists/common.txt`: Curated lightweight default wordlist (~500–2,000 high-signal paths) bundled in Docker images and accessible by compiled binaries.
- `src/verifier/diff.ts`: Heuristic differential verifier with explicit false-positive suppression rules.

### Differential Verifier Rules (`src/verifier/diff.ts`)

- Treat `2xx -> 404` transitions as `FalsePositive` when `matchedIndicators` is empty AND no payload reflection is present.
- Never suppress `404` responses that contain matched error/debug indicators (stack traces, internal paths, framework debug routes) or reflected payloads.
- Never suppress `403` or `5xx` responses under the `404` filter.
- Any heuristic change in `src/verifier/diff.ts` must include unit tests for both false-positive suppression and exception preservation, maintaining 100% function and line coverage across `src/`.

### Terminal Visualization & Output Modes

- **Renderer Module (`src/reporter/terminal.ts`):** Pure formatting module responsible for rendering the `AttackSurfaceGraph`, verification findings (`Confirmed` / `Suspected`), and stage summaries as a Unicode/ASCII tree with optional ANSI colors. Keep it side-effect free (returns strings; printing stays in `src/cli/`).
- **Output Modes (`scan` & `verify`):**
  - Default mode renders concise stage progress lines followed by the Attack Surface & Findings tree.
  - `--verbose` (`-v`) emits detailed `[debug][Stage]` logs during execution and appends the tree summary at completion.
  - `--quiet` (`-q`) suppresses intermediate progress and tree rendering, emitting only warnings/errors and the final `[DONE]` line.
  - Respect `--no-color`, `NO_COLOR` env var, and non-TTY streams automatically.

### Non-HTTP Service Inspection Boundaries

- **No Brute-Force:** Never invoke credential brute-force tools or NSE brute-force scripts (`brute` category). Only allow non-destructive configuration and banner/version checks.
- **Nmap Safe Script Whitelist (`src/scanners/nmap.ts`):** When inspecting non-HTTP ports (e.g., SSH, FTP, SMB), restrict `--script` execution to fast, non-intrusive discovery/configuration scripts (`banner,ssh2-enum-algos,ssh-auth-methods,ftp-anon`).
- **Nuclei Network Templates (`src/scanners/nuclei.ts`):** Run `nuclei` network/ssl templates (`host:port` targets) against non-HTTP services discovered in `Recon` and merge findings into the final report, while keeping the LLM planner (`src/ai/planner.ts`) and differential HTTP chainer (`src/ai/chainer.ts`) strictly scoped to HTTP(S) endpoints.

### CIDR Subnet Discovery & Host Filtering

- **CIDR Prefix Guard (`src/cli/args.ts`, `src/cli/options.ts`, `src/verifier/scope.ts`):** Accept IPv4 CIDR notation strictly within `/24` to `/32` (max 256 addresses). Reject broader prefixes (`/23` or lower) immediately with a usage error to prevent accidental wide-network scans.
- **Host Discovery First (`src/scanners/nmap-discovery.ts`):** When `--target` is a CIDR range, run `nmap -sn -oX - <cidr>` first to enumerate alive hosts before executing port scans, excluding local host interfaces.
- **Skip Portless Hosts (`src/orchestrator/fsm.ts`):** If an alive host yields zero open ports during `Recon` (such as VirtualBox's built-in DHCP server at `.100`), skip `Graph`, `Scan`, `Verify`, and `Compile` stages for that IP so pipeline execution focuses only on active targets.
- **Ping-Only Enumeration (`--ping-only`, `src/cli/scan.ts` -> `discoverScanTargetHosts` in `src/orchestrator/recon.ts`):** Print alive hosts (one per line) for a CIDR target and exit without running any later stage, so operators can select hosts and re-run `scan`. A non-CIDR target prints itself unchanged (no error).

### Hybrid Verification Boundaries (Nuclei + Built-in Heuristics + LLM)

- **Role Split:**
  - **Nuclei (`src/scanners/nuclei.ts`):** Handles known CVEs, service misconfigurations, and standard DAST parameter fuzzing against parameterized URLs collected in `AttackSurfaceGraph`.
  - **Built-in Heuristics (`src/verifier/heuristics.ts` & `getDefaultCustomProbeTemplates`):** Acts as a fast, offline-capable differential smoke-test layer (`--no-ai` safe) to detect anomalous parameter reactions rather than replacing full DAST template suites.
  - **LLM Planner (`src/ai/planner.ts`):** Focuses strictly on custom application logic, IDOR, auth bypass, and multi-step state transitions (`extract` -> probe) that generic templates miss.
- **Conservative Promotion to `Confirmed` (`src/verifier/diff.ts`):**
  - Promote reflection probes to `Confirmed` only when unencoded HTML-context characters (`<`, `>`, `"`, `'`) survive in the response body; downgrade plain alphanumeric-only reflections to `Suspected`.
  - Promote SSTI probes only on prefixed expression evaluation (e.g., `dfx{{7*7}}` -> `dfx49`) to avoid accidental numeric collisions.
  - Treat generic `200 -> 500` transitions without explicit database/template error signatures as `Suspected` rather than `Confirmed`.

### Technology Fingerprinting & Tag Routing (`httpx` -> `nuclei`)

- **Role (`src/scanners/httpx.ts`):**
  - Run `httpx` (with `-tech-detect`, `-status-code`, `-title`, `-json`, `-silent`) strictly against live HTTP(S) base URLs and key discovered paths in `AttackSurfaceGraph` to enrich endpoint metadata (technologies, server headers, status codes).
  - Enforce `TargetScope` validation on all URLs passed to `httpx` and disable external redirect following outside the authorized scope (`-no-fallback`, scope-checked redirects only).
- **Graceful Degradation:**
  - Treat `httpx` as an optional enrichment scanner; if the `httpx` binary is unavailable in the environment, log a warning and fall back cleanly to default `nuclei` execution without aborting the pipeline.
- **Tag-Aware Nuclei Routing (`src/scanners/nuclei.ts`):**
  - Map detected technology identifiers (e.g., `wordpress`, `php`, `nginx`, `spring`) to prioritized `nuclei` template tags alongside baseline misconfiguration/exposure checks.
  - Never restrict `nuclei` exclusively to detected tech tags when fingerprinting returns empty or ambiguous results; retain baseline CVE/misconfiguration coverage as a fallback.

### Reproducible Non-Destructive Verification & Anti-Hallucination Rules (`Verify` & `Report`)

- **Non-Weaponized Reproducibility:**
  - Never generate weaponized exploit scripts, data-exfiltration queries, or destructive payloads in probes or reports.
  - Instead, every `Confirmed` or `Suspected` finding in `report.md` must provide an exact, copy-pasteable non-destructive HTTP reproduction command (`curl` with exact method, path, headers, and benign boundary/canary parameters) alongside deterministic pass/fail verification criteria so reviewers can independently rule out false positives or LLM hallucinations without extra research.
- **Mandatory Differential & Captured Evidence (`src/reporter/`):**
  - Every finding in `report.md` must render:
    1. **Exact Reproduction Request:** Complete non-destructive `curl` command (including custom headers, query/body parameters, and benign test inputs) actually dispatched during verification.
    2. **Captured Response Snapshot:** Observed HTTP status code, key headers (`Content-Type`, `Content-Length`), and a truncated body/banner snippet (max 250 chars) or extracted tool match (`Extracted`).
    3. **Baseline vs. Probe Differential & Verification Criteria:** Side-by-side comparison against the baseline response (status/length/structure delta) and explicit reviewer pass/fail criteria (e.g., what response pattern confirms the finding vs. indicates a soft-404 or hallucination).
- **Soft 404 / Catch-All & Hallucination Gate (`src/verifier/`):**
  - Compare path-based exposure findings against a baseline probe to a guaranteed non-existent path on the same host/prefix; filter matching responses into `False Positives Filtered`.
  - Reject any LLM-proposed finding that lacks captured HTTP/service evidence from an actual executed probe or tool output.
- **Protocol-Aware Non-HTTP Verification:**
  - For non-HTTP services (`21/FTP`, `22/SSH`, `3306/MySQL`), render the captured banner/algorithm output and provide read-only protocol verification commands (e.g., `nmap -p 21 --script ftp-anon`, `ssh -vv -o BatchMode=yes`) instead of generic inspection placeholders.
- **Granular Request Cap (`src/verifier/policy.ts`):**
  - Scope request caps by `(normalized endpoint path + parameter key)` rather than host-wide, while strictly blocking brute-force loops and destructive payloads.

## 4. Coding Conventions & Quality Rules

### Formatting & File Layout

- Use **tab indentation** (`\t`) across all TypeScript, JSON, and YAML files.
- Keep functions small, modular, and strictly typed; avoid `any` (use `unknown` with runtime schema validation).

#### Import Ordering & Formatting

- Use the `@/` alias for importing `src/` modules across both `src/` and `tests/` (avoid deep relative paths like `../../src/...`).
- **Named imports:** Always place named specifiers (`{ ... }`) on separate lines, even when importing only a single item. Keep default imports (`import foo from '...'`) on a single line.

Group imports in the following exact order, separated by **1 blank line** between each group:

1. External packages (and built-in runtime modules such as `node:*` or `bun`)
2. Path aliases (`@/...`)
3. Parent directory relative imports (`../...`)
4. Current directory subdirectory imports (`./path/to/...`)
5. Current directory sibling file imports (`./file`)

#### Section Spacing & Structure

- Leave **3 blank lines** after the last `import` statement before starting the file body.
- Organize file contents into distinct logical sections in this order:
	1. Constants / Module-level variables
	2. Types / Interfaces
	3. Functions / Implementation
- Separate each of these sections with **3 blank lines**.

#### Example Layout

```ts
import defaultPkg from 'default-pkg';
import {
	z,
} from 'zod';

import {
	config,
} from '@/config';

import {
	parentHelper,
} from '../utils';

import {
	subHelper,
} from './helpers/sub';

import {
	localHelper,
} from './local';



const DEFAULT_TIMEOUT = 5000;



export interface ScanOptions {
	target: string;
	timeout?: number;
}



export function runScan(options: ScanOptions): void {
	// ...
}
```

### Modularity & File Size Limits (Strict)

- Keep every TypeScript file focused on a **single responsibility** and **under ~200 lines** (excluding test fixtures). If a file exceeds 250 lines or mixes distinct concerns (e.g., CLI flag parsing + binary health checks, or interfaces + runtime type guards), split it into cohesive submodules before marking the task done.
- Keep `src/index.ts` and `src/types/index.ts` thin: `src/index.ts` should only invoke the CLI runner (`< 40 lines`), and `src/types/index.ts` should re-export split domain type modules (`scope.ts`, `graph.ts`, `finding.ts`, `ai.ts`).
- Place generic runtime type guards and JSON sanitizers in `src/utils/guards.ts` rather than inside `src/types/`.

### Barrel Export & Import Boundary

- Every multi-file directory under `src/` (`cli/`, `types/`, `utils/`, `scanners/`, `graph/`, `ai/`, `verifier/`, `compiler/`, `reporter/`) MUST expose its public API through a thin `index.ts` barrel file (`export * from "./..."`).
- Cross-module imports MUST target the directory's `index.ts` barrel (e.g., `import { type ScanConfig } from "../types/index.ts"`), rather than reaching into internal submodule paths (`../types/config.ts`). Direct submodule imports are only allowed between sibling files inside the same directory.

### Concise Open-Source Style TSDoc

- Add clean, single-purpose TSDoc comments (`/** ... */`) to all **exported** functions, interfaces, type aliases, classes, and non-trivial constants.
- Write in crisp, direct English (1–2 sentences max) describing *what* it does, key invariants, or side effects—like Hono or Zod.
- **Forbidden AI fluff**: Never write boilerplate filler such as `"This function is responsible for..."`, `"Helper function that..."`, or redundant `@param`/`@returns` tags that merely restate the TypeScript signature. Only use `@param`, `@returns`, or `@throws` when documenting non-obvious constraints, units (e.g., milliseconds), or error conditions.
- Example:

  ```ts
  /** Default timeout in milliseconds for outbound HTTP probes and scanner subprocesses. */
  export const DEFAULT_TIMEOUT_MS = 10_000;

  /**
    * Verifies that `targetUrl` stays within `allowedScope` before making an outbound request.
    * @throws {ScopeViolationError} If the host, port, or resolved IP falls outside the scope.
    */
  export function assertInScope(targetUrl: string, allowedScope: TargetScope): URL
  ```

### Subprocess & Network Safety

- Always pass arguments as string arrays to `Bun.spawn([...])`—never interpolate user input into shell strings (`sh -c`) to prevent command injection.
- Every outbound HTTP request in `verifier/` MUST pass through `assertInScope(targetUrl, allowedScope)` before calling `fetch`.
- Enforce max concurrency limits on all `fetch` and `Bun.spawn` calls. Outbound external requests (`fetch` for LLM and HTTP probes) always carry a timeout; external tool subprocesses (`Bun.spawn` for `nmap`, `ffuf`, `katana`, `nuclei`, `httpx`) apply a timeout only when one is explicitly passed (`--scanner-timeout`) and otherwise run to completion.

### Error Handling

- Never crash the entire scan pipeline if one scanner or endpoint fails; log structured warnings, record partial state, and continue to report generation.

### Git & Release Hygiene

- Follow **Conventional Commits** (`feat:`, `fix:`, `refactor:`, `docs:`, `chore:`) for `semantic-release` compatibility.

### Verification & Reporting Guardrails (Default Pipeline)

- **Unified Non-Destructive Proof-of-Vulnerability:**
  - By default (without requiring extra opt-in flags), the LLM planner (`src/ai/`) and verifier (`src/verifier/`) construct and execute harmless proof-of-vulnerability probes (e.g., benign canary reflection, timing/delay indicators, read-only exposure checks) to elevate `Suspected` findings to `Confirmed` with captured HTTP evidence.
  - The reporting stage (`src/reporter/`) must include concrete manual reproduction steps, sample non-destructive verification requests (`curl` commands), and baseline-vs-probe differential evidence in `report.md` so findings can be reproduced directly without extra research.
- **Hard-Coded Policy Gate (Unconditional Prohibitions):**
  - Before dispatching any HTTP probe, `src/verifier/` must enforce a deterministic policy gate on all LLM-generated plans:
    1. **No Brute-Force / Credential Stuffing:** Strictly prohibit wordlist loops, credential guessing, and high-frequency login attempts. Enforce a strict per-endpoint/parameter request cap (e.g., max 3-5 requests) and rate limiting.
    2. **No Destructive or State-Mutating Payloads:** Block payloads containing destructive SQL statements (`DROP`, `DELETE`, `TRUNCATE`, `UPDATE`), destructive OS commands (`rm`, `mkfs`, `shutdown`, `reboot`), reverse shells, or file write/overwrite operations.
    3. **No Exploitation / Exfiltration:** Probes must stop at proving vulnerability existence via benign indicators; do not attempt data dumping, privilege escalation, or persistent modification.
    4. **Scope Enforcement:** Every probe URL and redirect target must pass `TargetScope` validation before execution.
  - **Lab Override (`--no-probe-policy`):** Sets `TargetScope.relaxPolicy` to skip the content/method/payload checks and the per-endpoint request caps. By design there is **no automatic private-target check** — this is a responsibility boundary left to the operator, who must only run it against authorized systems (e.g. local VMs or a private lab); the README documents the warning. Scope enforcement (`assertInScope`, including host/port and redirect checks) is never bypassed, so probes can never cross to a different server even within the same subnet.

## 5. Build, Test & Verification Commands

Always prefer the scripts defined in `package.json`:

- **Run CLI with custom args**: `bun run dev <subcommand> [options]`
- **Check environment**: `bun run dev doctor`
- **Typecheck**: `bun run typecheck` (executes `bun check`)
- **Run tests**: `bun run test`
- **Run all checks**: `bun run check` (runs `typecheck` and `test`)
- **Bundle for production**: `bun run build`

## 6. Agent Implementation Priorities

When implementing or modifying features, prioritize in this order:

1. **Deterministic Pipeline & Guardrails first**: Ensure `nmap` -> `ffuf` -> `katana` -> `AttackSurfaceGraph` -> `nuclei` works reliably with `--no-ai` before adding LLM calls.
2. **Differential Verification accuracy**: Minimize false positives by requiring measurable response differences (status code delta, body structure/length diff, reflection token, or time delta) before marking any finding as `Confirmed`.
3. **Valid Nuclei YAML generation**: Ensure `compiler/` outputs syntactically valid `nuclei` v3 HTTP templates that pass `nuclei -validate -t <file.yaml>`.

## 7. Autonomous Loop & Human-in-the-Loop Protocol

Follow this exact execution loop without waiting for step-by-step instructions:

1. **Pick Next Task**: Read `TASKS.md` and select the highest-priority `[ ]` item. Mark it `[~]`.
2. **Implement & Self-Verify**: Write modular code adhering to Section 3 & 4 (splitting any file approaching >250 lines into focused submodules), then run `bun run typecheck`, `bun run lint:eslint`, and `bun run test`. Fix any errors autonomously until all checks pass.
3. **Sync Docs & Checkpoint**:
	- If you created, split, moved, or deleted files/submodules, update **Section 3 (Repository Structure)** in `AGENTS.md` to reflect the actual directory layout.
	- Update the task status in `TASKS.md` to `[?]` with a brief summary of changed/split files and check results.
	- When a milestone checkpoint (`[CHECKPOINT M0]` through `[CHECKPOINT M5]`) is reached, **STOP further code edits** and present a concise review summary to the user.
4. **Checkpoint & Request Review**:
    - Update the task status in `TASKS.md` to `[?]` with a brief 2-3 line summary of changes and test results.
    - When a milestone checkpoint (`[CHECKPOINT M0]` through `[CHECKPOINT M5]`) is reached, **STOP further code edits** and present a concise review summary (changed files, verification output, next planned task) to the user.
5. **Resume on Approval**: Once the user confirms approval, mark `[?]` as `[x]` in `TASKS.md` and immediately proceed to step 1 for the next milestone.
