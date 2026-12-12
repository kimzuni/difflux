import {
	type HttpRequestSpec,
	type HttpResponseSnapshot,
	type TargetScope,
} from "@/types/index.ts";

import {
	sendScopedRequest,
	type ScopedHttpOptions,
} from "./http.ts";
import {
	assertInScope,
} from "./scope.ts";



const MAX_BASELINES_PER_SCOPE = 20;
const caches = new WeakMap<TargetScope, Map<string, Promise<MissingPathBaseline>>>();



/** Captured negative-control request and response for one path prefix and authentication context. */
export interface MissingPathBaseline {
	request: HttpRequestSpec;
	response: HttpResponseSnapshot;
}



/** Caches one randomized missing-path GET per origin, directory, extension, and header context. */
export async function recordMissingPathBaseline(request: HttpRequestSpec, options: ScopedHttpOptions): Promise<MissingPathBaseline> {
	const url = assertInScope(request.url, options.scope);
	const prefix = new URL(".", url);
	const extension = /\.[a-z\d]+$/i.exec(url.pathname)?.[0] ?? "";
	const headers = Object.entries(request.headers).sort(([a], [b]) => a.localeCompare(b));
	const key = JSON.stringify([prefix.href, extension, headers]);
	let cache = caches.get(options.scope);
	if (!cache) {
		cache = new Map();
		caches.set(options.scope, cache);
	}
	let pending = cache.get(key);
	if (!pending) {
		if (cache.size >= MAX_BASELINES_PER_SCOPE) throw new Error("Missing-path baseline limit reached");
		const control: HttpRequestSpec = {
			method: "GET",
			url: new URL(`.difflux-missing-${crypto.randomUUID()}${extension}`, prefix).href,
			headers: { ...request.headers },
		};
		pending = sendScopedRequest(control, options).then(({ snapshot }) => ({ request: control, response: snapshot }));
		cache.set(key, pending);
	}
	return structuredClone(await pending);
}

function normalizeEchoedPath(body: string, url: string): string {
	return body.replaceAll(url, "<path>").replaceAll(new URL(url).pathname, "<path>").trim();
}

/** Matches successful catch-all pages using full-body hashes or complete snippets with only path echoes removed. */
export function matchesMissingPathBaseline(request: HttpRequestSpec, response: HttpResponseSnapshot, baseline: MissingPathBaseline): boolean {
	const control = baseline.response;
	if (response.status < 200 || response.status >= 300 || response.status !== control.status || response.bodyLength === 0) return false;
	if (response.headers["content-type"] !== control.headers["content-type"]) return false;
	if (response.bodyHash && control.bodyHash && response.bodyHash === control.bodyHash && response.bodyLength === control.bodyLength) return true;
	const body = response.bodySnippet;
	const controlBody = control.bodySnippet;
	if (body?.length !== response.bodyLength || controlBody?.length !== control.bodyLength) return false;
	return normalizeEchoedPath(body, request.url) === normalizeEchoedPath(controlBody, baseline.request.url);
}
