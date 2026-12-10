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
}

/** OpenAI-compatible LLM endpoint settings for AI-assisted exploit planning. */
export interface LLMConfig {
	baseUrl: string;
	apiKey?: string;
	model: string;
}

/** Normalized runtime configuration for a `difflux` scan or verification run. */
export interface ScanConfig {
	target: string;
	scope: TargetScope;
	noAi: boolean;
	outputDir: string;
	cookies: string[];
	headers: Record<string, string>;
	concurrency: number;
	/** Timeout in milliseconds for outbound HTTP probes and scanner subprocesses. */
	timeoutMs: number;
	llm?: LLMConfig;
}
