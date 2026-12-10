import {
	type ServiceNode,
} from "@/types/index.ts";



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
