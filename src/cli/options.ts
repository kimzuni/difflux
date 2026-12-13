import {
	join,
} from "node:path";

import {
	InvalidArgumentError,
} from "commander";

import {
	version,
} from "@/pkg";
import {
	type NmapPortConfig,
	type OutputMode,
} from "@/types/index.ts";
import {
	createChalk,
	getErrorMessage,
} from "@/utils/index.ts";
import {
	assertValidScanCidr,
	isCidrTargetInput,
} from "@/verifier/index.ts";



/** Current semantic version of the `difflux` CLI. */
export const DIFFLUX_VERSION = version;

/** Default directory path for generated reports and Nuclei YAML templates. */
export const DEFAULT_OUTPUT_DIR = "./difflux-output";

/** Default maximum number of concurrent outbound HTTP probes. */
export const DEFAULT_CONCURRENCY = 5;

/** Default timeout in milliseconds for outbound HTTP probes. */
export const DEFAULT_TIMEOUT_MS = 10_000;

/** Default timeout in milliseconds for LLM `/v1/chat/completions` requests. */
export const DEFAULT_LLM_TIMEOUT_MS = 120_000;

/** Default number of top TCP ports scanned by `nmap --top-ports` when no port flag is given. */
export const DEFAULT_TOP_PORTS = 1_000;

/** Grace period in milliseconds after the `--no-probe-policy` warning so the run can be interrupted before probing. */
export const PROBE_POLICY_BYPASS_DELAY_MS = 1_000;

let probePolicyBypassDelayMs = PROBE_POLICY_BYPASS_DELAY_MS;



/** Top-level subcommands accepted by the CLI. */
export type CliCommand = "scan" | "verify" | "report" | "doctor" | "models" | "update" | "help" | "version";

/** Parsed command and normalized flag values from `process.argv`. */
export interface ParsedCliOptions {
	command: CliCommand;
	/** Deduplicated `--target` values; `scan` accepts several, `verify` at most one, other commands none. */
	targets: string[];
	noAi: boolean;
	/** Disable the probe content/method/payload policy and request caps (`--no-probe-policy`). */
	noProbePolicy?: boolean;
	noFuzz?: boolean;
	wordlistPath?: string;
	outputDir: string;
	cookies: string[];
	headers: Record<string, string>;
	concurrency: number;
	/** Timeout in milliseconds for outbound HTTP probes. */
	timeoutMs: number;
	/** Timeout in milliseconds for external scanner subprocesses; `undefined` runs them without a timeout. */
	scannerTimeoutMs?: number;
	/** Timeout in milliseconds for LLM `/v1/chat/completions` requests. */
	llmTimeoutMs: number;
	outputMode: OutputMode;
	noColor: boolean;
	showAll: boolean;
	nmap: NmapPortConfig;
	/** List scan targets only (`--ping-only`): discovered alive hosts for a CIDR, or the single target otherwise. */
	pingOnly?: boolean;
	/** Update the local Nuclei template database before running (`update --templates` or `scan --update template`). */
	updateTemplates?: boolean;
	noCache?: boolean;
	/** `Recon` cache lifetime in milliseconds (`--cache-ttl`); `0` or `noCache` disables caching. */
	cacheTtlMs?: number;
	graphPath?: string;
	reportRun?: string;
	reportList?: boolean;
	reportDiff?: string[];
	helpText?: string;
}

/** Raw flag bag populated by Commander before normalization into `ParsedCliOptions`. */
export interface SharedFlagValues {
	target?: string | string[];
	ai?: boolean;
	probePolicy?: boolean;
	fuzz?: boolean;
	wordlist?: string;
	output?: string;
	cookie?: string[];
	header?: Record<string, string>;
	concurrency?: number;
	httpTimeout?: number;
	scannerTimeout?: number;
	llmTimeout?: number;
	verbose?: boolean;
	quiet?: boolean;
	color?: boolean;
	showAll?: boolean;
	topPorts?: boolean | number;
	fullPorts?: boolean;
	ports?: string;
	skipNmap?: boolean;
	pingOnly?: boolean;
	update?: string;
	templates?: boolean;
	cache?: boolean;
	cacheTtl?: number;
	graph?: boolean | string;
	list?: boolean;
	diff?: string[];
}



/** Overrides the `--no-probe-policy` grace period for test runs only; the CLI keeps `PROBE_POLICY_BYPASS_DELAY_MS`. */
export function setProbePolicyBypassDelayForTesting(delayMs: number): void {
	probePolicyBypassDelayMs = Math.max(0, delayMs);
}

/** Prints the `--no-probe-policy` warning, then waits out the grace period so the operator can abort before any probe. */
export async function emitProbePolicyBypassWarning(useColor: boolean): Promise<void> {
	console.log(createChalk(useColor).yellow("[difflux] ⚠ --no-probe-policy: probe safety policy & request caps are DISABLED — use only on authorized targets."));
	if (probePolicyBypassDelayMs > 0) await Bun.sleep(probePolicyBypassDelayMs);
}

/** Creates a default `ParsedCliOptions` record for `command`. */
export function createDefaultOptions(command: CliCommand): ParsedCliOptions {
	return {
		command,
		targets: [],
		noAi: false,
		outputDir: DEFAULT_OUTPUT_DIR,
		cookies: [],
		headers: {},
		concurrency: DEFAULT_CONCURRENCY,
		timeoutMs: DEFAULT_TIMEOUT_MS,
		llmTimeoutMs: DEFAULT_LLM_TIMEOUT_MS,
		outputMode: "default",
		noColor: false,
		showAll: false,
		nmap: { mode: "top-ports", topPorts: DEFAULT_TOP_PORTS },
	};
}

/** Parses a strictly positive safe integer CLI flag value. */
export function parsePositiveInt(raw: string): number {
	const parsed = /^\d+$/.test(raw) ? Number.parseInt(raw, 10) : Number.NaN;
	if (!Number.isSafeInteger(parsed) || parsed < 1) {
		throw new InvalidArgumentError(`Expected positive integer, received "${raw}"`);
	}
	return parsed;
}

/** Parses a valid TCP port count (`1..65535`) for `--top-ports`. */
export function parseTopPorts(raw: string): number {
	const parsed = parsePositiveInt(raw);
	if (parsed > 65_535) throw new InvalidArgumentError(`Expected port count between 1 and 65535, received "${raw}"`);
	return parsed;
}

/** Validates an explicit `--ports` specification and rejects flag-like prefixes. */
export function parsePortSpec(raw: string): string {
	const trimmed = raw.trim();
	if (trimmed.length === 0 || trimmed.startsWith("-")) throw new InvalidArgumentError(`Invalid --ports specification "${raw}"`);
	return trimmed;
}

/** Validates a non-empty file path for `--wordlist`. */
export function parseWordlistPath(raw: string): string {
	const trimmed = raw.trim();
	if (trimmed.length === 0) throw new InvalidArgumentError("Expected non-empty path for --wordlist");
	return trimmed;
}

/** Normalizes the `scan --update <what>` value; only `template`/`templates` is accepted. */
export function parseUpdateTarget(raw: string): "templates" {
	const normalized = raw.trim().toLowerCase();
	if (normalized === "template" || normalized === "templates") return "templates";
	throw new InvalidArgumentError(`Unknown --update target "${raw}" (supported: template)`);
}

/** Validates a non-empty `graph.json` file path for `--graph`. */
export function parseGraphPath(raw: string): string {
	const trimmed = raw.trim();
	if (trimmed.length === 0) throw new InvalidArgumentError("Expected non-empty path for graph file");
	return trimmed;
}

/** Resolves an optional `--graph` flag into a concrete `graph.json` path. */
export function resolveGraphPath(raw: boolean | string | undefined, outputDir: string): string | undefined {
	if (raw === undefined || raw === false) return undefined;
	return raw === true ? join(outputDir, "graph.json") : raw;
}

/** Validates `--target` for `scan`, accepting single hosts/URLs and IPv4 `/24`..`/32` CIDRs. */
export function parseScanTarget(raw: string): string {
	const trimmed = raw.trim();
	if (trimmed.length === 0) {
		throw new InvalidArgumentError("Expected non-empty value for --target");
	}
	if (isCidrTargetInput(trimmed)) {
		try {
			return assertValidScanCidr(trimmed).cidr;
		} catch (error) {
			throw new InvalidArgumentError(getErrorMessage(error));
		}
	}
	return trimmed;
}

/** Validates `--target` for `verify`, rejecting subnet CIDRs in favor of a single host or URL. */
export function parseVerifyTarget(raw: string): string {
	const trimmed = raw.trim();
	if (trimmed.length === 0) {
		throw new InvalidArgumentError("Expected non-empty value for --target");
	}
	if (isCidrTargetInput(trimmed)) {
		throw new InvalidArgumentError("CIDR targets are only supported by the 'scan' subcommand");
	}
	return trimmed;
}

/** Resolves mutually exclusive `--verbose` and `--quiet` flags into a single `OutputMode`. */
export function resolveOutputMode(opts: SharedFlagValues): OutputMode {
	if (opts.verbose && opts.quiet) {
		throw new InvalidArgumentError("Options --verbose and --quiet are mutually exclusive");
	}
	if (opts.verbose) return "verbose";
	if (opts.quiet) return "quiet";
	return "default";
}

/** Resolves mutually exclusive nmap port-scanning flags into a single `NmapPortConfig`. */
export function resolveNmapConfig(opts: SharedFlagValues): NmapPortConfig {
	const activeCount = [
		opts.topPorts !== undefined,
		opts.fullPorts === true,
		opts.ports !== undefined,
		opts.skipNmap === true,
	].filter(Boolean).length;

	if (activeCount > 1) {
		throw new InvalidArgumentError("Options --top-ports, --full-ports, --ports, and --skip-nmap are mutually exclusive");
	}
	if (opts.skipNmap) return { mode: "skip" };
	if (opts.fullPorts) return { mode: "full" };
	if (opts.ports !== undefined) return { mode: "custom", ports: opts.ports };
	return { mode: "top-ports", topPorts: typeof opts.topPorts === "number" ? opts.topPorts : DEFAULT_TOP_PORTS };
}

/** Accumulates repeatable `--cookie` flag values. */
export function collectCookies(value: string, previous: string[]): string[] {
	return [...previous, value];
}

/** Parses and accumulates repeatable `--header "Key: Value"` flag entries. */
export function collectHeaders(raw: string, previous: Record<string, string>): Record<string, string> {
	const separatorIndex = raw.indexOf(":");
	if (separatorIndex <= 0) {
		throw new InvalidArgumentError(`Invalid --header format "${raw}" (expected "Key: Value")`);
	}
	const key = raw.slice(0, separatorIndex).trim();
	const value = raw.slice(separatorIndex + 1).trim();
	if (key.length === 0) {
		throw new InvalidArgumentError(`Invalid --header key in "${raw}"`);
	}
	return { ...previous, [key]: value };
}
