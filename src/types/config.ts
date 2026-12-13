/** Discriminated union returned by runtime schema validators and parsers. */
export type ValidationResult<T> =
	| { ok: true; value: T }
	| { ok: false; error: string };

/** Strict scope boundaries enforced before every outbound HTTP probe. */
export interface TargetScope {
	/** Original target URL or host provided by the user. */
	rawTarget: string;
	/** Exact hostnames (lowercased) allowed for outbound requests. */
	allowedHosts: string[];
	/** Allowed IPv4/IPv6 addresses or CIDR blocks. */
	allowedCidrs: string[];
	/** Allowed ports; empty array permits any standard or discovered port on allowed hosts. */
	allowedPorts: number[];
	/** Whether subdomains of `allowedHosts` are permitted. */
	allowSubdomains: boolean;
	/**
	 * Bypasses the probe content/method/payload policy and per-endpoint request caps (`--no-probe-policy`);
	 * the operator is responsible for the target being authorized. Scope enforcement (`assertInScope`) always still applies.
	 */
	relaxPolicy?: boolean;
}

/** OpenAI-compatible LLM endpoint settings for AI-assisted exploit planning. */
export interface LLMConfig {
	baseUrl: string;
	apiKey?: string;
	model: string;
}

/** Port-scanning strategy passed to `nmap` during the `Recon` stage. */
export type NmapScanMode = "top-ports" | "full" | "custom" | "skip";

/** Terminal verbosity mode for `scan` and `verify` CLI output. */
export type OutputMode = "default" | "verbose" | "quiet";

/** Nmap port-scanning configuration derived from CLI flags. */
export interface NmapPortConfig {
	mode: NmapScanMode;
	/** Number of top ports to scan when `mode` is `"top-ports"` (default: `1000`). */
	topPorts?: number;
	/** Explicit nmap `-p` port specification when `mode` is `"custom"`. */
	ports?: string;
}

/** Per-target cache settings (run-level `Recon`, item-level nuclei/verify/LLM); omitted when disabled (`--no-cache` or `--cache-ttl 0`). */
export interface ReconCacheConfig {
	/** Root holding one hash-named `<target hash>/` directory per host with `meta.json`, `recon/`, `nuclei/`, `verify/`, and `llm/`. */
	dir: string;
	/** Maximum age in milliseconds of each cached file; older files are deleted instead of reused. */
	ttlMs: number;
	/** `difflux` version recorded in each entry; a mismatch invalidates the entry. */
	toolVersion: string;
}

/** Normalized runtime configuration for a `difflux` scan or verification run. */
export interface ScanConfig {
	target: string;
	/** Canonical IPv4 CIDR subnet when `--target` specifies a `/24`..`/32` range. */
	targetCidr?: string;
	scope: TargetScope;
	noAi: boolean;
	outputDir: string;
	cookies: string[];
	headers: Record<string, string>;
	concurrency: number;
	/** Timeout in milliseconds for outbound HTTP probes. */
	timeoutMs: number;
	/** Timeout in milliseconds for external scanner subprocesses (`nmap`, `katana`, `nuclei`). */
	scannerTimeoutMs?: number;
	/** Timeout in milliseconds for LLM `/v1/chat/completions` requests. */
	llmTimeoutMs?: number;
	/** Terminal verbosity mode (`default`, `verbose`, or `quiet`). */
	outputMode?: OutputMode;
	/** Explicitly disable ANSI terminal colors. */
	noColor?: boolean;
	/** Skip `ffuf` hidden path discovery during the `Recon` stage. */
	noFuzz?: boolean;
	/** Optional custom wordlist path passed to `ffuf -w`. */
	wordlistPath?: string;
	nmap?: NmapPortConfig;
	llm?: LLMConfig;
	/** Per-target cache; `undefined` disables cache reads and writes. */
	cache?: ReconCacheConfig;
}
