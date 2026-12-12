import {
	type EndpointNode,
	type ServiceNode,
	type TargetScope,
} from "@/types/index.ts";
import {
	assertInScope,
	assertRedirectInScope,
} from "@/verifier/index.ts";



const DEFAULT_MAX_KATANA_SEEDS = 50;
const DEFAULT_MAX_SUBDIR_FUZZ = 3;



/** Derives deduplicated in-scope HTTP/HTTPS base URLs from `nmap`-discovered services and an optional seed URL. */
export function discoverHttpBaseUrls(
	targetUrl: URL | undefined,
	services: ServiceNode[],
	scope: TargetScope,
): string[] {
	const urls = new Set<string>(targetUrl ? [targetUrl.toString()] : []);

	for (const svc of services) {
		if (!svc.isHttp) continue;
		const scheme = svc.scheme ?? "http";
		const isDefaultPort = (scheme === "http" && svc.port === 80) || (scheme === "https" && svc.port === 443);
		const candidate = isDefaultPort ? `${scheme}://${svc.host}/` : `${scheme}://${svc.host}:${svc.port}/`;
		try {
			urls.add(assertInScope(candidate, scope).toString());
		} catch {
			// Skip services whose resolved host or port falls outside the authorized TargetScope.
		}
	}

	return [...urls];
}

/** Combines base HTTP URLs with `ffuf`-discovered paths and in-scope redirects into bounded `katana` seeds. */
export function buildKatanaSeeds(
	httpBaseUrls: string[],
	ffufEndpoints: EndpointNode[],
	scope: TargetScope,
	maxSeeds = DEFAULT_MAX_KATANA_SEEDS,
): string[] {
	const seeds: string[] = [];
	const seen = new Set<string>();

	const tryAdd = (rawUrl: string): void => {
		if (seeds.length >= maxSeeds) return;
		try {
			const normalized = assertInScope(rawUrl, scope).toString();
			if (!seen.has(normalized)) {
				seen.add(normalized);
				seeds.push(normalized);
			}
		} catch {
			// Ignore out-of-scope URLs.
		}
	};

	for (const base of httpBaseUrls) {
		tryAdd(base);
	}

	for (const ep of ffufEndpoints) {
		tryAdd(ep.url);
		const location = ep.headers.location;
		if (location) {
			try {
				tryAdd(assertRedirectInScope(ep.url, location, scope).toString());
			} catch {
				// Ignore out-of-scope redirects.
			}
		}
	}

	return seeds;
}

/** Extracts up to `maxTargets` in-scope subdirectory URLs discovered by the initial `ffuf` pass for 2nd-level fuzzing. */
export function extractSubdirFuzzTargets(
	httpBaseUrls: string[],
	ffufEndpoints: EndpointNode[],
	scope: TargetScope,
	maxTargets = DEFAULT_MAX_SUBDIR_FUZZ,
): string[] {
	const seen = new Set(httpBaseUrls.map((u) => u.replace(/\/+$/, "").toLowerCase()));
	const targets: string[] = [];

	const tryAdd = (rawUrl: string): void => {
		if (targets.length >= maxTargets) return;
		try {
			const parsed = assertInScope(rawUrl, scope);
			if (parsed.pathname === "/" || /\.[a-z0-9]{1,6}$/i.test(parsed.pathname)) return;
			const normalized = `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}/`;
			const key = normalized.replace(/\/+$/, "").toLowerCase();
			if (!seen.has(key)) {
				seen.add(key);
				targets.push(normalized);
			}
		} catch {
			// Ignore out-of-scope subdirectory targets.
		}
	};

	for (const ep of ffufEndpoints) {
		const location = ep.headers.location;
		if (location) {
			try {
				const resolved = assertRedirectInScope(ep.url, location, scope);
				if (resolved.pathname.endsWith("/")) tryAdd(resolved.toString());
			} catch {
				// Ignore out-of-scope redirects.
			}
		}
		if (ep.statusCode === 200 || ep.statusCode === 403) tryAdd(ep.url);
	}
	return targets;
}
