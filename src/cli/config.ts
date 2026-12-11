import {
	type LLMConfig,
	type ScanConfig,
	type TargetScope,
} from "@/types/index.ts";

import {
	type ParsedCliOptions,
} from "./options.ts";



/** Ensures `rawTarget` has an explicit scheme, defaulting bare hosts, IPs, or `host:port` values to `http://`. */
export function normalizeTargetUrl(rawTarget: string): string {
	const trimmed = rawTarget.trim();
	return /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
}

/**
 * Derives a strict `TargetScope` locked to the hostname and optional explicit port of `rawTarget`.
 * @throws {TypeError} If `rawTarget` cannot be parsed as a valid URL.
 */
export function buildTargetScopeFromInput(rawTarget: string): TargetScope {
	const parsed = new URL(normalizeTargetUrl(rawTarget));
	const hostname = parsed.hostname.toLowerCase();
	const explicitPort = parsed.port ? Number.parseInt(parsed.port, 10) : undefined;

	return {
		rawTarget,
		allowedHosts: [hostname],
		allowedCidrs: [],
		allowedPorts: explicitPort !== undefined && Number.isInteger(explicitPort) ? [explicitPort] : [],
		allowSubdomains: false,
	};
}

/**
 * Builds a normalized `ScanConfig` from CLI options and environment variables, falling back to `--no-ai` when `LLM_BASE_URL` is unset.
 * @throws {Error} If `options.target` is missing.
 */
export function buildScanConfig(
	options: ParsedCliOptions,
	env: Record<string, string | undefined> = process.env,
): ScanConfig {
	if (!options.target) {
		throw new Error("Target is required to build ScanConfig");
	}

	const baseUrl = env.LLM_BASE_URL?.trim();
	const apiKey = env.LLM_API_KEY?.trim();
	const model = env.LLM_MODEL?.trim() ?? "gpt-4o-mini";

	const llm: LLMConfig | undefined = !options.noAi && baseUrl
		? { baseUrl, apiKey, model }
		: undefined;

	return {
		target: normalizeTargetUrl(options.target),
		scope: buildTargetScopeFromInput(options.target),
		noAi: options.noAi || llm === undefined,
		noFuzz: options.noFuzz === true,
		wordlistPath: options.wordlistPath,
		outputDir: options.outputDir,
		cookies: options.cookies,
		headers: options.headers,
		concurrency: options.concurrency,
		timeoutMs: options.timeoutMs,
		scannerTimeoutMs: options.scannerTimeoutMs,
		llmTimeoutMs: options.llmTimeoutMs,
		outputMode: options.outputMode,
		noColor: options.noColor,
		nmap: options.nmap,
		llm,
	};
}
