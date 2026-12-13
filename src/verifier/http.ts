import {
	type HttpRequestSpec,
	type HttpResponseSnapshot,
	type TargetScope,
} from "@/types/index.ts";
import {
	shellQuote,
} from "@/utils/index.ts";

import {
	waitForProbePermit,
} from "./runner.ts";
import {
	assertInScope,
	assertRedirectInScope,
} from "./scope.ts";



const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_REDIRECTS = 3;
const BODY_SNIPPET_LIMIT = 512;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);



/** Function signature compatible with Bun's native `fetch` for test injection. */
export type FetchLike = (url: string, init?: BunFetchRequestInit) => Promise<Response>;

/** Options controlling scoped HTTP probe execution. */
export interface ScopedHttpOptions {
	scope: TargetScope;
	/** Request timeout in milliseconds (default: `10000`). */
	timeoutMs?: number;
	/** Maximum number of in-scope redirects to follow (default: `3`). */
	maxRedirects?: number;
	/** Optional `fetch` override for deterministic unit tests. */
	fetchFn?: FetchLike;
	/** Parameter under test, used as the request-cap key when the request actually sends it. */
	parameter?: string;
}

/** Captured response snapshot paired with full response body text for differential analysis. */
export interface CapturedHttpResponse {
	snapshot: HttpResponseSnapshot;
	body: string;
	/** Final request supplied to fetch for this response; absent in legacy captures. */
	request?: HttpRequestSpec;
}



function normalizeJsonShape(value: unknown): unknown {
	if (Array.isArray(value)) {
		return value.length > 0 ? [normalizeJsonShape(value[0])] : [];
	}
	if (typeof value === "object" && value !== null) {
		const shape: Record<string, unknown> = {};
		for (const key of Object.keys(value).sort()) {
			shape[key] = normalizeJsonShape((value as Record<string, unknown>)[key]);
		}
		return shape;
	}
	return typeof value;
}

/** Computes a stable structural fingerprint of an HTTP response body, ignoring dynamic literal values. */
export function computeStructureHash(body: string, contentType?: string): string {
	const trimmed = body.trim();
	const lowerType = (contentType ?? "").toLowerCase();

	let normalized: string;
	if (lowerType.includes("json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
		try {
			const parsed: unknown = JSON.parse(trimmed);
			normalized = JSON.stringify(normalizeJsonShape(parsed));
		} catch {
			normalized = trimmed.replace(/\d+/g, "#").replace(/\s+/g, " ");
		}
	} else if (lowerType.includes("html") || trimmed.startsWith("<")) {
		const tags = trimmed.match(/<\/?[a-z][a-z0-9-]*/gi);
		normalized = tags ? tags.map((t) => t.toLowerCase()).join("|") : trimmed.replace(/\s+/g, " ");
	} else {
		normalized = trimmed.replace(/\d+/g, "#").replace(/\s+/g, " ");
	}

	return Bun.hash(normalized).toString(16);
}

/** Generates a reproducible, shell-escaped `curl` command for an `HttpRequestSpec`. */
export function buildCurlCommand(request: HttpRequestSpec): string {
	const parts: string[] = ["curl", "-sS", "-i"];
	if (request.method !== "GET") {
		parts.push("-X", request.method);
	}
	for (const [key, value] of Object.entries(request.headers)) {
		parts.push("-H", shellQuote(`${key}: ${value}`));
	}
	if (request.body !== undefined && request.body.length > 0) {
		parts.push("--data-raw", shellQuote(request.body));
	}
	parts.push(shellQuote(request.url));
	return parts.join(" ");
}

/**
 * Enforces the shared probe policy and scope on every request, including redirects.
 * @throws {ScopeViolationError} If the initial URL or any redirect target escapes `options.scope`.
 * @throws {DestructivePayloadError} If the URL, body, or headers contain a blocked payload.
 * @throws {ProbePolicyError} If request content or the shared request budget violates policy.
 */
export async function sendScopedRequest(
	request: HttpRequestSpec,
	options: ScopedHttpOptions,
): Promise<CapturedHttpResponse> {
	const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
	const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
	const fetchFn = options.fetchFn ?? fetch;

	let currentUrl = assertInScope(request.url, options.scope).toString();
	let currentMethod = request.method;
	let currentBody = request.body;

	const startedAt = performance.now();
	let policyWaitMs = 0;
	let response: Response | undefined;
	let dispatchedRequest: HttpRequestSpec | undefined;

	for (let hop = 0; hop <= maxRedirects; hop++) {
		const policyStartedAt = performance.now();
		await waitForProbePermit({ ...request, url: currentUrl, method: currentMethod, body: currentBody }, options.scope, options.parameter);
		policyWaitMs += performance.now() - policyStartedAt;
		dispatchedRequest = {
			method: currentMethod,
			url: currentUrl,
			headers: { ...request.headers },
			body: currentMethod === "GET" || currentMethod === "HEAD" ? undefined : currentBody,
		};
		response = await fetchFn(currentUrl, {
			method: dispatchedRequest.method,
			headers: dispatchedRequest.headers,
			body: dispatchedRequest.body,
			redirect: "manual",
			signal: AbortSignal.timeout(timeoutMs),
		});

		const location = response.headers.get("location");
		if (REDIRECT_STATUSES.has(response.status) && location && hop < maxRedirects) {
			currentUrl = assertRedirectInScope(currentUrl, location, options.scope).toString();
			if (response.status === 303) {
				currentMethod = "GET";
				currentBody = undefined;
			}
			continue;
		}
		break;
	}

	const finalResponse = response!;
	const body = await finalResponse.text();
	const latencyMs = Math.round((performance.now() - startedAt - policyWaitMs) * 100) / 100;

	const headers: Record<string, string> = {};
	finalResponse.headers.forEach((value, key) => {
		headers[key.toLowerCase()] = value;
	});
	const setCookies = finalResponse.headers.getSetCookie();
	if (setCookies.length > 0) {
		headers["set-cookie"] = setCookies.join("\n");
	}

	return {
		body,
		request: dispatchedRequest,
		snapshot: {
			status: finalResponse.status,
			bodyLength: body.length,
			latencyMs,
			structureHash: computeStructureHash(body, headers["content-type"]),
			bodyHash: new Bun.CryptoHasher("sha256").update(body).digest("hex"),
			headers,
			bodySnippet: body.length > 0 ? body.slice(0, BODY_SNIPPET_LIMIT) : undefined,
		},
	};
}
