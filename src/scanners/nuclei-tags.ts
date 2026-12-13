import {
	type EndpointNode,
	type ServiceNode,
	type TargetScope,
	type VulnerabilityCategory,
} from "@/types/index.ts";
import {
	isHttpUrl,
} from "@/utils/index.ts";
import {
	assertInScope,
} from "@/verifier/index.ts";



/** Default cap on parameterized URLs passed to `nuclei -dast` per scan. */
export const DEFAULT_MAX_DAST_URLS = 20;

/** Default cap on HTTP(S) app-root target URLs (root + 1st-level sub-app roots) passed to `runNucleiScan`. */
export const DEFAULT_MAX_NUCLEI_HTTP_URLS = 5;

/**
 * Nuclei tags for non-destructive default/weak credential templates, routed only under `--no-probe-policy`
 * (lab use). Both spellings are passed since templates match on `default-login`; unmatched tags are harmless.
 */
export const DEFAULT_LOGIN_NUCLEI_TAGS = ["default-login", "default-logins"];

const NON_APP_ROOT_SEGMENTS = new Set(["docs", "doc", "examples", "example", "assets", "static", "images", "img", "css", "js", "fonts", "media"]);



const TECH_TAG_MAP: Record<string, string[]> = {
	"nginx": ["nginx", "misconfig"],
	"apache": ["apache", "misconfig"],
	"apache httpd": ["apache", "misconfig"],
	"apache http server": ["apache", "misconfig"],
	"iis": ["iis", "microsoft"],
	"express": ["nodejs", "express"],
	"node": ["nodejs"],
	"nodejs": ["nodejs"],
	"nextjs": ["nextjs", "nodejs"],
	"next.js": ["nextjs", "nodejs"],
	"php": ["php"],
	"phpmyadmin": ["phpmyadmin", "php"],
	"laravel": ["laravel", "php"],
	"wordpress": ["wordpress"],
	"drupal": ["drupal"],
	"joomla": ["joomla"],
	"spring": ["springboot", "java"],
	"spring boot": ["springboot", "java"],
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
		const trimmed = (tech.split(":")[0] ?? "").trim().toLowerCase();
		if (trimmed) candidates.add(trimmed);
	}
	for (const svc of services) {
		if (svc.service.trim()) candidates.add(svc.service.trim().toLowerCase());
		if (svc.product?.trim()) candidates.add(svc.product.trim().toLowerCase());
		for (const tech of svc.technologies) {
			const normalized = (tech.split(":")[0] ?? "").trim().toLowerCase();
			if (normalized) candidates.add(normalized);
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

	if (resolved.size > 0) {
		resolved.add("misconfig");
		resolved.add("exposure");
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

/** Targeted Nuclei network/SSL scan plan derived from a discovered non-HTTP `ServiceNode`. */
export interface NonHttpTargetPlan {
	target: string;
	templatePaths: string[];
	tags: string[];
}



const NON_HTTP_SERVICE_PROFILES: readonly [RegExp, string[], string[]][] = [
	[/\b(?:ssh|openssh)\b/i, ["network/"], ["ssh"]],
	[/\b(?:ftp|ftps|proftpd|vsftpd)\b/i, ["network/", "ssl/"], ["ftp", "ssl"]],
	[/\b(?:smb|microsoft-ds|netbios-ssn|samba)\b/i, ["network/"], ["smb"]],
	[/\b(?:ajp13|ajp)\b/i, ["network/"], ["ajp", "tomcat"]],
	[/\b(?:mysql|mariadb)\b/i, ["network/"], ["mysql"]],
	[/\b(?:postgres|postgresql)\b/i, ["network/"], ["postgres"]],
	[/\bredis\b/i, ["network/"], ["redis"]],
	[/\b(?:mongodb|mongod)\b/i, ["network/"], ["mongodb"]],
	[/\b(?:smtp|smtps)\b/i, ["network/", "ssl/"], ["smtp", "ssl"]],
	[/\b(?:rdp|ms-wbt-server)\b/i, ["network/", "ssl/"], ["rdp", "ssl"]],
	[/\b(?:vnc|telnet|ldap)\b/i, ["network/"], ["vnc", "telnet", "ldap"]],
];

/** Extracts deduplicated `host:port` targets from non-HTTP `ServiceNode` entries. */
export function buildNonHttpTargets(services: ServiceNode[]): string[] {
	return buildNonHttpTargetPlans(services).map((p) => p.target);
}

/** Builds per-service Nuclei `network/`/`ssl/` template and tag plans for non-HTTP `host:port` services. */
export function buildNonHttpTargetPlans(services: ServiceNode[]): NonHttpTargetPlan[] {
	const plans = new Map<string, NonHttpTargetPlan>();
	for (const svc of services) {
		if (svc.isHttp) continue;
		const host = svc.host.includes(":") && !svc.host.startsWith("[") ? `[${svc.host}]` : svc.host;
		const target = `${host}:${svc.port}`;
		if (plans.has(target)) continue;
		const descriptor = [svc.service, svc.product ?? "", ...svc.technologies].join(" ");
		const matched = NON_HTTP_SERVICE_PROFILES.find(([pattern]) => pattern.test(descriptor));
		plans.set(target, {
			target,
			templatePaths: matched ? [...matched[1]] : ["network/", "ssl/"],
			tags: matched ? [...matched[2]] : [],
		});
	}
	return [...plans.values()];
}

/**
 * Combines base HTTP(S) URLs with in-scope 1st-level sub-application root paths (e.g., `/secret`) extracted from
 * discovered endpoints, stripping query parameters, out-of-scope hosts, and non-app doc/asset directories.
 */
export function buildNucleiHttpTargets(
	baseUrls: string[],
	endpoints: EndpointNode[],
	maxUrls = DEFAULT_MAX_NUCLEI_HTTP_URLS,
	scope?: TargetScope,
): string[] {
	const urls: string[] = [];
	const seen = new Set<string>();

	const isAllowed = (rawUrl: string): boolean => {
		if (!isHttpUrl(rawUrl)) return false;
		if (!scope) return true;
		try {
			assertInScope(rawUrl, scope);
			return true;
		} catch {
			return false;
		}
	};

	const tryAdd = (cleanUrl: string): void => {
		if (urls.length >= maxUrls || !isAllowed(cleanUrl)) return;
		const key = cleanUrl.replace(/\/+$/, "").toLowerCase();
		if (seen.has(key)) return;
		seen.add(key);
		urls.push(cleanUrl);
	};

	for (const base of baseUrls) {
		if (!isAllowed(base)) continue;
		const parsed = new URL(base);
		tryAdd(`${parsed.origin}${parsed.pathname}`);
	}
	for (const ep of endpoints) {
		if (!isAllowed(ep.url)) continue;
		const parsed = new URL(ep.url);
		const firstSegment = parsed.pathname.split("/").find(Boolean);
		if (!firstSegment || /\.[a-z0-9]{1,6}$/i.test(firstSegment) || NON_APP_ROOT_SEGMENTS.has(firstSegment.toLowerCase())) {
			tryAdd(`${parsed.origin}/`);
			continue;
		}
		tryAdd(`${parsed.origin}/${firstSegment}`);
	}
	return urls;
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
