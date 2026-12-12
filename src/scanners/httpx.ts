import {
	z,
} from "zod";

import {
	type AttackSurfaceGraph,
	type TargetScope,
} from "@/types/index.ts";
import {
	appendHeaderFlags,
	evaluateSubprocessResult,
	getErrorMessage,
	isHttpUrl,
	nonEmpty,
	parseJsonlWithSchema,
	runSubprocess,
	type SubprocessRunner,
} from "@/utils/index.ts";
import {
	assertInScope,
} from "@/verifier/index.ts";



const DEFAULT_HTTPX_TIMEOUT_MS = 60_000;

const HttpxLineSchema = z.object({
	url: z.string().optional(),
	input: z.string().optional(),
	status_code: z.number().int().min(100).max(599).optional(),
	title: z.string().optional(),
	webserver: z.string().optional(),
	content_type: z.string().optional(),
	tech: z.array(z.string()).optional(),
});



/** Parsed per-URL technology and HTTP metadata entry emitted by `httpx -json`. */
export interface HttpxProbeResult {
	url: string;
	statusCode?: number;
	title?: string;
	webserver?: string;
	contentType?: string;
	technologies: string[];
}

/** Options controlling `runHttpxScan` scope enforcement, timeouts, and test mocking. */
export interface HttpxScanOptions {
	/** Optional `TargetScope` enforced on every target URL before invoking `httpx`. */
	scope?: TargetScope;
	/** Subprocess timeout in milliseconds (default: `60000`). */
	timeoutMs?: number;
	headers?: Record<string, string>;
	cookies?: string[];
	/** Optional binary lookup override for unit testing. */
	whichFn?: (binary: string) => string | null;
	/** Optional subprocess runner override for unit testing. */
	runCmd?: SubprocessRunner;
}

/** Structured result returned by `runHttpxScan` without throwing on missing binary or partial errors. */
export interface HttpxScanResult {
	results: HttpxProbeResult[];
	technologies: string[];
	warnings: string[];
	skipped: boolean;
}



/** Normalizes an `httpx -tech-detect` identifier (e.g., `"WordPress:4.7.1"` -> `"wordpress"`). */
export function normalizeHttpxTechName(raw: string): string {
	return (raw.split(":")[0] ?? "").trim().toLowerCase();
}

/** Parses `httpx -json` JSONL output into structured `HttpxProbeResult` entries, skipping malformed lines. */
export function parseHttpxJsonl(jsonl: string): HttpxProbeResult[] {
	const results: HttpxProbeResult[] = [];
	const items = parseJsonlWithSchema(jsonl, HttpxLineSchema);

	for (const item of items) {
		const url = nonEmpty(item.url) ?? nonEmpty(item.input);
		if (!url) continue;

		const techs = new Set<string>();
		for (const rawTech of item.tech ?? []) {
			const normalized = normalizeHttpxTechName(rawTech);
			if (normalized) techs.add(normalized);
		}

		results.push({
			url,
			statusCode: item.status_code,
			title: nonEmpty(item.title),
			webserver: nonEmpty(item.webserver),
			contentType: nonEmpty(item.content_type),
			technologies: [...techs].sort(),
		});
	}

	return results;
}

/** Builds a safe argument vector for `httpx -tech-detect -status-code -title -json -silent -no-fallback`. */
export function buildHttpxArgs(
	urls: string[],
	options: Pick<HttpxScanOptions, "headers" | "cookies"> = {},
): string[] {
	const args = ["httpx", "-tech-detect", "-status-code", "-title", "-json", "-silent", "-no-fallback"];
	for (const url of urls) args.push("-u", url);
	appendHeaderFlags(args, options.headers, options.cookies);
	return args;
}

function filterScopedHttpUrls(targetUrls: string[], scope?: TargetScope): string[] {
	const seen = new Set<string>();
	const filtered: string[] = [];
	for (const raw of targetUrls) {
		const trimmed = raw.trim();
		if (!isHttpUrl(trimmed)) continue;
		let normalized = trimmed;
		if (scope) {
			try {
				normalized = assertInScope(trimmed, scope).toString();
			} catch {
				continue;
			}
		}
		const key = normalized.toLowerCase();
		if (seen.has(key)) continue;
		seen.add(key);
		filtered.push(normalized);
	}
	return filtered;
}

/**
 * Runs `httpx -tech-detect` against in-scope HTTP(S) URLs to fingerprint technologies and response metadata.
 * Degrades gracefully with a warning when the `httpx` binary is unavailable.
 */
export async function runHttpxScan(
	targetUrls: string[],
	options: HttpxScanOptions = {},
): Promise<HttpxScanResult> {
	const scopedUrls = filterScopedHttpUrls(targetUrls, options.scope);
	if (scopedUrls.length === 0) return { results: [], technologies: [], warnings: [], skipped: false };

	const whichFn = options.whichFn ?? Bun.which;
	if (!whichFn("httpx")) {
		return {
			results: [],
			technologies: [],
			warnings: ["httpx binary not found in PATH; skipping technology fingerprinting"],
			skipped: true,
		};
	}

	const timeoutMs = options.timeoutMs ?? DEFAULT_HTTPX_TIMEOUT_MS;
	const runCmd = options.runCmd ?? runSubprocess;
	const args = buildHttpxArgs(scopedUrls, options);

	try {
		const res = await runCmd(args, timeoutMs);
		const { warnings, hasUsableOutput } = evaluateSubprocessResult("httpx", scopedUrls.join(", "), res, timeoutMs);
		if (!hasUsableOutput) return { results: [], technologies: [], warnings, skipped: false };
		const results = parseHttpxJsonl(res.stdout);
		const technologies = [...new Set(results.flatMap((r) => r.technologies))].sort();
		return { results, technologies, warnings, skipped: false };
	} catch (error) {
		return {
			results: [],
			technologies: [],
			warnings: [`httpx execution failed: ${getErrorMessage(error)}`],
			skipped: false,
		};
	}
}

function canonicalEndpointKey(rawUrl: string): string {
	try {
		const parsed = new URL(rawUrl);
		const path = parsed.pathname.length > 1 ? parsed.pathname.replace(/\/+$/, "") : parsed.pathname;
		return `${parsed.origin}${path}`.toLowerCase();
	} catch {
		return rawUrl.trim().toLowerCase();
	}
}

function urlHostPort(rawUrl: string): { host: string; port: number } | null {
	try {
		const parsed = new URL(rawUrl);
		const port = parsed.port ? Number.parseInt(parsed.port, 10) : (parsed.protocol === "https:" ? 443 : 80);
		return { host: parsed.hostname.toLowerCase(), port };
	} catch {
		return null;
	}
}

/** Merges fingerprinted `httpx` technologies and HTTP response metadata into `AttackSurfaceGraph` services and endpoints. */
export function mergeHttpxIntoGraph(
	graph: AttackSurfaceGraph,
	results: HttpxProbeResult[],
): AttackSurfaceGraph {
	if (results.length === 0) return graph;
	const graphTechs = new Set(graph.technologies);

	for (const item of results) {
		for (const tech of item.technologies) graphTechs.add(tech);

		const hp = urlHostPort(item.url);
		if (hp) {
			for (const svc of graph.services) {
				if (!svc.isHttp || svc.host.toLowerCase() !== hp.host || svc.port !== hp.port) continue;
				svc.technologies = [...new Set([...svc.technologies, ...item.technologies])].sort();
				if (!svc.banner && item.webserver) svc.banner = item.webserver;
			}
		}

		const itemKey = canonicalEndpointKey(item.url);
		for (const ep of graph.endpoints) {
			if (canonicalEndpointKey(ep.url) !== itemKey) continue;
			if (item.statusCode !== undefined) ep.statusCode = item.statusCode;
			if (item.title) ep.pageTitle = item.title;
			if (item.contentType) ep.contentType = item.contentType;
			if (item.webserver) ep.server = item.webserver;
			if (item.technologies.length > 0) {
				ep.technologies = [...new Set([...(ep.technologies ?? []), ...item.technologies])].sort();
			}
		}
	}

	graph.technologies = [...graphTechs].sort();
	return graph;
}
