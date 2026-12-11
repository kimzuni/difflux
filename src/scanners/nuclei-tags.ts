import {
	type EndpointNode,
	type ServiceNode,
	type VulnerabilityCategory,
} from "@/types/index.ts";
import {
	isHttpUrl,
} from "@/utils/index.ts";



/** Default cap on parameterized URLs passed to `nuclei -dast` per scan. */
export const DEFAULT_MAX_DAST_URLS = 20;



const TECH_TAG_MAP: Record<string, string[]> = {
	"nginx": ["nginx", "misconfig"],
	"apache": ["apache", "misconfig"],
	"apache httpd": ["apache", "misconfig"],
	"iis": ["iis", "microsoft"],
	"express": ["nodejs", "express"],
	"node": ["nodejs"],
	"nodejs": ["nodejs"],
	"nextjs": ["nextjs", "nodejs"],
	"php": ["php"],
	"laravel": ["laravel", "php"],
	"wordpress": ["wordpress", "wp-plugin"],
	"drupal": ["drupal"],
	"joomla": ["joomla"],
	"spring": ["springboot", "java"],
	"springboot": ["springboot", "java"],
	"tomcat": ["tomcat", "java"],
	"jenkins": ["jenkins"],
	"django": ["django", "python"],
	"flask": ["flask", "python"],
	"rails": ["rails", "ruby"],
	"graphql": ["graphql"],
	"swagger": ["swagger", "exposure"],
	"openapi": ["swagger", "exposure"],
	"redis": ["redis"],
	"mongodb": ["mongodb"],
	"mysql": ["mysql"],
	"postgresql": ["postgres"],
	"postgres": ["postgres"],
	"openssh": ["ssh"],
	"ssh": ["ssh"],
};

const CATEGORY_BY_TAG: Record<string, VulnerabilityCategory> = {
	"sqli": "sqli",
	"xss": "xss",
	"lfi": "path-traversal",
	"traversal": "path-traversal",
	"path-traversal": "path-traversal",
	"idor": "idor",
	"ssrf": "ssrf",
	"ssti": "ssti",
	"auth": "auth",
	"default-login": "auth",
	"misconfig": "misconfig",
	"exposure": "misconfig",
};



/** Maps discovered graph technologies and services into deduplicated Nuclei `-tags` values. */
export function resolveNucleiTags(
	technologies: string[],
	services: ServiceNode[] = [],
	extraTags: string[] = [],
): string[] {
	const resolved = new Set<string>();
	const candidates = new Set<string>();

	for (const tech of technologies) {
		const trimmed = tech.trim().toLowerCase();
		if (trimmed) candidates.add(trimmed);
	}
	for (const svc of services) {
		if (svc.service.trim()) candidates.add(svc.service.trim().toLowerCase());
		if (svc.product?.trim()) candidates.add(svc.product.trim().toLowerCase());
		for (const tech of svc.technologies) {
			if (tech.trim()) candidates.add(tech.trim().toLowerCase());
		}
	}

	for (const candidate of candidates) {
		const direct = TECH_TAG_MAP[candidate];
		if (direct) {
			for (const tag of direct) resolved.add(tag);
			continue;
		}
		for (const [key, mapped] of Object.entries(TECH_TAG_MAP)) {
			if (candidate.includes(key)) {
				for (const tag of mapped) resolved.add(tag);
			}
		}
	}

	for (const tag of extraTags) {
		const trimmed = tag.trim().toLowerCase();
		if (trimmed) resolved.add(trimmed);
	}

	return [...resolved].sort();
}

/** Infers a normalized `VulnerabilityCategory` from Nuclei template tags. */
export function inferNucleiCategory(tags: string[]): VulnerabilityCategory {
	for (const tag of tags) {
		const mapped = CATEGORY_BY_TAG[tag];
		if (mapped) return mapped;
	}
	return "nuclei";
}

/** Extracts deduplicated `host:port` targets from non-HTTP `ServiceNode` entries. */
export function buildNonHttpTargets(services: ServiceNode[]): string[] {
	const targets = new Set<string>();
	for (const svc of services) {
		if (svc.isHttp) continue;
		const host = svc.host.includes(":") && !svc.host.startsWith("[") ? `[${svc.host}]` : svc.host;
		targets.add(`${host}:${svc.port}`);
	}
	return [...targets];
}

/**
 * Extracts bounded, deduplicated HTTP(S) URLs with query or form parameters for `nuclei -dast` fuzzing.
 * Synthesizes placeholder query parameters when only `formFields` or bare `queryParams` names are recorded.
 */
export function buildParameterizedDastUrls(
	endpoints: EndpointNode[],
	maxUrls = DEFAULT_MAX_DAST_URLS,
): string[] {
	const urls: string[] = [];
	const seen = new Set<string>();

	for (const ep of endpoints) {
		if (urls.length >= maxUrls) break;
		const paramNames = [...new Set([...ep.queryParams, ...ep.formFields])];
		if (paramNames.length === 0 || !isHttpUrl(ep.url)) continue;

		const parsed = new URL(ep.url);
		for (const name of paramNames) {
			if (!parsed.searchParams.has(name)) {
				parsed.searchParams.set(name, "sample");
			}
		}

		const dedupeKey = `${parsed.origin}${parsed.pathname}?${[...parsed.searchParams.keys()].sort().join("&")}`.toLowerCase();
		if (seen.has(dedupeKey)) continue;
		seen.add(dedupeKey);
		urls.push(parsed.toString());
	}

	return urls;
}
