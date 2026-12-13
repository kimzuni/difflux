import {
	join,
} from "node:path";

import {
	type AttackSurfaceGraph,
	type LLMConfig,
	type ScanConfig,
	type TargetScope,
} from "@/types/index.ts";
import {
	ensureUrlScheme,
	toTargetBaseUrl,
} from "@/utils/index.ts";
import {
	assertValidScanCidr,
	isCidrTargetInput,
	type ParsedIpv4Cidr,
} from "@/verifier/index.ts";

import {
	DIFFLUX_VERSION,
	type ParsedCliOptions,
} from "./options.ts";



/** Default ports used to encode an explicit scheme into a protocol-less target. */
const DEFAULT_SCHEME_PORTS: Record<string, string> = { "http:": "80", "https:": "443" };



/** Normalized target descriptor distinguishing a single host/URL from an IPv4 CIDR subnet. */
export type NormalizedTarget =
	| { kind: "url"; target: string; rawTarget: string }
	| { kind: "cidr"; target: string; rawTarget: string; cidr: ParsedIpv4Cidr };



/** Ensures `rawTarget` has an explicit scheme, defaulting bare hosts, IPs, or `host:port` values to `http://`. */
export function normalizeTargetUrl(rawTarget: string): string {
	return ensureUrlScheme(rawTarget);
}

/**
 * Derives the protocol-less canonical target (`host[:port][/path][?query]`) from `rawTarget`. An explicit
 * scheme is dropped but encoded as a port: an explicit port is kept, otherwise the scheme's default port
 * (`http`→`80`, `https`→`443`) is filled in. Scheme-less inputs keep only an explicit port.
 */
function toCanonicalTarget(rawTarget: string): string {
	const trimmed = rawTarget.trim();
	const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
	const parsed = new URL(ensureUrlScheme(trimmed));
	const rawHost = parsed.hostname.replace(/^\[|\]$/g, "");
	const host = rawHost.includes(":") ? `[${rawHost}]` : rawHost;
	const port = parsed.port || (hasScheme ? (DEFAULT_SCHEME_PORTS[parsed.protocol] ?? "") : "");
	const path = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
	return `${host}${port ? `:${port}` : ""}${path}${parsed.search}`;
}

/**
 * Classifies and normalizes `rawTarget` as either a validated IPv4 CIDR (`/24`..`/32`) or a protocol-less
 * single-host target (`host[:port][/path]`).
 * @throws {Error} If a CIDR input is malformed or broader than `/24`.
 */
export function normalizeTargetInput(rawTarget: string): NormalizedTarget {
	const trimmed = rawTarget.trim();
	if (isCidrTargetInput(trimmed)) {
		const cidr = assertValidScanCidr(trimmed);
		return { kind: "cidr", target: cidr.cidr, rawTarget: trimmed, cidr };
	}
	return { kind: "url", target: toCanonicalTarget(trimmed), rawTarget: trimmed };
}

function canonicalTargetKey(rawTarget: string): string {
	const normalized = normalizeTargetInput(rawTarget);
	if (normalized.kind === "cidr") return normalized.cidr.cidr;
	const parsed = new URL(toTargetBaseUrl(normalized.target));
	const path = parsed.pathname.length > 1 ? parsed.pathname.replace(/\/+$/, "") : "";
	return `${parsed.host}${path}`.toLowerCase();
}

/**
 * Resolves the effective target when reusing a saved `AttackSurfaceGraph`:
 * restores `graph.target` when `rawTarget` is omitted, and throws if an explicit `rawTarget` disagrees.
 * @throws {Error} If `rawTarget` is specified and does not match `graph.target`.
 */
export function resolveTargetWithGraph(rawTarget: string | undefined, graph: AttackSurfaceGraph): string {
	if (!rawTarget) return graph.target;
	if (canonicalTargetKey(rawTarget) !== canonicalTargetKey(graph.target)) {
		throw new Error(`Target mismatch: --target "${rawTarget}" does not match graph target "${graph.target}"`);
	}
	return rawTarget;
}

/**
 * Derives a strict `TargetScope` locked to the CIDR subnet or hostname and optional explicit port of `rawTarget`.
 * @param relaxPolicy Sets `relaxPolicy` on the scope (`--no-probe-policy`); the caller is responsible for the target being authorized.
 * @throws {TypeError | Error} If `rawTarget` is an invalid URL or disallowed CIDR prefix.
 */
export function buildTargetScopeFromInput(rawTarget: string, relaxPolicy = false): TargetScope {
	const normalized = normalizeTargetInput(rawTarget);
	if (normalized.kind === "cidr") {
		return {
			rawTarget,
			allowedHosts: [],
			allowedCidrs: [normalized.cidr.cidr],
			allowedPorts: [],
			allowSubdomains: false,
			...(relaxPolicy ? { relaxPolicy: true } : {}),
		};
	}

	const parsed = new URL(ensureUrlScheme(normalized.target));
	const hostname = parsed.hostname.toLowerCase();
	const explicitPort = parsed.port ? Number.parseInt(parsed.port, 10) : undefined;

	return {
		rawTarget,
		allowedHosts: [hostname],
		allowedCidrs: [],
		allowedPorts: explicitPort !== undefined && Number.isInteger(explicitPort) ? [explicitPort] : [],
		allowSubdomains: false,
		...(relaxPolicy ? { relaxPolicy: true } : {}),
	};
}

/**
 * Builds a normalized `ScanConfig` for the single entry in `options.targets`, falling back to `--no-ai` when `LLM_BASE_URL` is unset.
 * @throws {Error} If `options.targets` does not hold exactly one target.
 */
export function buildScanConfig(
	options: ParsedCliOptions,
	env: Record<string, string | undefined> = process.env,
): ScanConfig {
	const [target, ...extra] = options.targets;
	if (!target || extra.length > 0) {
		throw new Error(`Exactly one target is required to build ScanConfig (got ${options.targets.length})`);
	}

	const normalized = normalizeTargetInput(target);
	const baseUrl = env.LLM_BASE_URL?.trim();
	const apiKey = env.LLM_API_KEY?.trim();
	const model = env.LLM_MODEL?.trim() ?? "gpt-4o-mini";

	const llm: LLMConfig | undefined = !options.noAi && baseUrl
		? { baseUrl, apiKey, model }
		: undefined;

	return {
		target: normalized.target,
		...(normalized.kind === "cidr" ? { targetCidr: normalized.cidr.cidr } : {}),
		scope: buildTargetScopeFromInput(target, options.noProbePolicy === true),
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
		...(!options.noCache && options.cacheTtlMs
			? { cache: { dir: join(options.outputDir, "cache"), ttlMs: options.cacheTtlMs, toolVersion: DIFFLUX_VERSION } }
			: {}),
	};
}
