import { z } from "zod";

import {
	type EndpointNode,
	type HttpMethod,
} from "@/types/index.ts";

import {
	runSubprocess,
	type SubprocessRunner,
} from "./spawn.ts";



/** Options controlling `runKatanaScan` execution and test mocking. */
export interface KatanaScanOptions {
	/** Subprocess timeout in milliseconds (default: `60000`). */
	timeoutMs?: number;
	/** Optional crawl depth passed to katana `-d`. */
	depth?: number;
	/** Custom HTTP headers forwarded via `-H`. */
	headers?: Record<string, string>;
	/** Cookies forwarded via `-H "Cookie: ..."`. */
	cookies?: string[];
	/** Optional subprocess runner override for unit testing. */
	runCmd?: SubprocessRunner;
}

/** Structured result returned by `runKatanaScan` without throwing on partial scanner failures. */
export interface KatanaScanResult {
	endpoints: EndpointNode[];
	warnings: string[];
}

const STATIC_ASSET_EXTENSIONS = new Set([
	".css",
	".png",
	".jpg",
	".jpeg",
	".gif",
	".svg",
	".ico",
	".webp",
	".woff",
	".woff2",
	".ttf",
	".eot",
	".otf",
	".mp4",
	".mp3",
	".webm",
	".pdf",
	".map",
]);

const HTTP_METHOD_MAP = new Set<HttpMethod>(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

const KatanaLineSchema = z.object({
	request: z.object({
		method: z.string().optional(),
		endpoint: z.string(),
		body: z.string().optional(),
		headers: z.record(z.string(), z.string()).optional(),
	}),
	response: z.object({
		status_code: z.number().optional(),
		headers: z.record(z.string(), z.string()).optional(),
		body: z.string().optional(),
		technologies: z.array(z.string()).optional(),
	}).optional(),
});

/** Checks whether `rawUrl` points to a static asset file that should be excluded from attack-surface crawling. */
export function isStaticAssetUrl(rawUrl: string): boolean {
	try {
		const { pathname } = new URL(rawUrl);
		const lower = pathname.toLowerCase();
		const lastDot = lower.lastIndexOf(".");
		if (lastDot < 0) return false;
		const ext = lower.slice(lastDot);
		return STATIC_ASSET_EXTENSIONS.has(ext);
	} catch {
		return false;
	}
}

function normalizeMethod(raw?: string): HttpMethod {
	const upper = (raw ?? "GET").toUpperCase() as HttpMethod;
	return HTTP_METHOD_MAP.has(upper) ? upper : "GET";
}

function extractFormFields(reqBody?: string, resBody?: string): string[] {
	const fields = new Set<string>();

	if (reqBody?.trim()) {
		const trimmed = reqBody.trim();
		if (trimmed.startsWith("{")) {
			try {
				const parsed: unknown = JSON.parse(trimmed);
				if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
					for (const key of Object.keys(parsed)) {
						fields.add(key);
					}
				}
			} catch {
				// Ignore non-JSON body
			}
		} else if (trimmed.includes("=")) {
			const params = new URLSearchParams(trimmed);
			for (const key of params.keys()) {
				if (key.trim()) fields.add(key.trim());
			}
		}
	}

	if (resBody) {
		const inputRegex = /<(?:input|select|textarea)\b[^>]*\bname=["']([^"']+)["']/gi;
		let match: RegExpExecArray | null;
		while ((match = inputRegex.exec(resBody)) !== null) {
			if (match[1]?.trim()) {
				fields.add(match[1].trim());
			}
		}
	}

	return [...fields];
}

function getHeaderCaseInsensitive(headers: Record<string, string> | undefined, name: string): string | undefined {
	if (!headers) return undefined;
	const target = name.toLowerCase();
	for (const [k, v] of Object.entries(headers)) {
		if (k.toLowerCase() === target) {
			return v;
		}
	}
	return undefined;
}

/** Parses `katana -jsonl` stdout into filtered `EndpointNode` entries, skipping static assets and malformed lines. */
export function parseKatanaJsonl(jsonl: string): EndpointNode[] {
	const endpoints: EndpointNode[] = [];
	const lines = jsonl.split(/\r?\n/);

	for (const line of lines) {
		const trimmed = line.trim();
		if (!trimmed) continue;

		let raw: unknown;
		try {
			raw = JSON.parse(trimmed);
		} catch {
			continue;
		}

		const parsed = KatanaLineSchema.safeParse(raw);
		if (!parsed.success) continue;

		const { request, response } = parsed.data;
		if (isStaticAssetUrl(request.endpoint)) {
			continue;
		}

		let urlObj: URL;
		try {
			urlObj = new URL(request.endpoint);
		} catch {
			continue;
		}

		const method = normalizeMethod(request.method);
		const queryParams = [...new Set(urlObj.searchParams.keys())];
		const formFields = extractFormFields(request.body, response?.body);
		const statusCode = response?.status_code;
		const contentType = getHeaderCaseInsensitive(response?.headers, "content-type");
		const tags = (response?.technologies ?? []).map((t) => t.trim().toLowerCase()).filter(Boolean);

		endpoints.push({
			id: `${method}:${urlObj.origin}${urlObj.pathname}`,
			url: urlObj.toString(),
			method,
			path: urlObj.pathname,
			queryParams,
			formFields,
			headers: request.headers ?? {},
			statusCode,
			contentType,
			authRequired: statusCode === 401 || statusCode === 403,
			attackSurfaceScore: 0,
			tags,
			source: "katana",
		});
	}

	return endpoints;
}

/** Runs `katana -jsonl -silent -u <targetUrl>` and returns crawled non-static endpoints. */
export async function runKatanaScan(
	targetUrl: string,
	options: KatanaScanOptions = {},
): Promise<KatanaScanResult> {
	const timeoutMs = options.timeoutMs ?? 60_000;
	const runCmd = options.runCmd ?? runSubprocess;
	const args = ["katana", "-jsonl", "-silent", "-u", targetUrl];

	if (options.depth !== undefined && Number.isInteger(options.depth) && options.depth > 0) {
		args.push("-d", String(options.depth));
	}
	for (const [k, v] of Object.entries(options.headers ?? {})) {
		args.push("-H", `${k}: ${v}`);
	}
	if (options.cookies && options.cookies.length > 0) {
		args.push("-H", `Cookie: ${options.cookies.join("; ")}`);
	}

	try {
		const res = await runCmd(args, timeoutMs);
		const warnings: string[] = [];
		if (res.timedOut) {
			warnings.push(`katana timed out after ${timeoutMs}ms for ${targetUrl}`);
		}
		if (res.exitCode !== 0 && !res.stdout.trim()) {
			warnings.push(`katana exited with code ${res.exitCode}: ${res.stderr.trim() || "no output"}`);
			return { endpoints: [], warnings };
		}
		return { endpoints: parseKatanaJsonl(res.stdout), warnings };
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		return { endpoints: [], warnings: [`katana execution failed: ${message}`] };
	}
}
