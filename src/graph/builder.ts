import {
	type AttackSurfaceGraph,
	type AuthContext,
	type EndpointNode,
	type ServiceNode,
} from "@/types/index.ts";

import {
	scoreEndpoint,
} from "./scorer.ts";



/** Inputs merged into a deduplicated `AttackSurfaceGraph`. */
export interface BuildGraphInput {
	target: string;
	services?: ServiceNode[];
	endpoints?: EndpointNode[];
	authContexts?: AuthContext[];
	generatedAt?: string;
}



function deduplicateServices(services: ServiceNode[]): ServiceNode[] {
	const byKey = new Map<string, ServiceNode>();

	for (const svc of services) {
		const key = `${svc.host.toLowerCase()}:${svc.port}/${svc.protocol}`;
		const existing = byKey.get(key);
		if (!existing) {
			byKey.set(key, {
				...svc,
				technologies: [...new Set(svc.technologies.map((t) => t.toLowerCase()))],
			});
			continue;
		}
		const mergedTech = new Set([
			...existing.technologies,
			...svc.technologies.map((t) => t.toLowerCase()),
		]);
		byKey.set(key, {
			...existing,
			product: existing.product ?? svc.product,
			version: existing.version ?? svc.version,
			banner: existing.banner ?? svc.banner,
			isHttp: existing.isHttp || svc.isHttp,
			scheme: existing.scheme ?? svc.scheme,
			technologies: [...mergedTech],
			metadata: existing.metadata ?? svc.metadata,
		});
	}

	return [...byKey.values()];
}

function endpointKey(ep: EndpointNode): string {
	try {
		const parsed = new URL(ep.url);
		return `${ep.method}:${parsed.origin}${parsed.pathname}`;
	} catch {
		return `${ep.method}:${ep.url}`;
	}
}

function synthesizeServiceEndpoints(services: ServiceNode[]): EndpointNode[] {
	const result: EndpointNode[] = [];
	for (const svc of services) {
		if (!svc.isHttp) continue;
		const scheme = svc.scheme ?? "http";
		const isDefaultPort = (scheme === "http" && svc.port === 80) || (scheme === "https" && svc.port === 443);
		const url = isDefaultPort ? `${scheme}://${svc.host}/` : `${scheme}://${svc.host}:${svc.port}/`;
		result.push({
			id: `GET:${url}`,
			url,
			method: "GET",
			path: "/",
			queryParams: [],
			formFields: [],
			headers: {},
			authRequired: false,
			attackSurfaceScore: 0,
			tags: [...svc.technologies],
			source: "nmap",
		});
	}
	return result;
}

function mergeEndpoints(endpoints: EndpointNode[]): EndpointNode[] {
	const byKey = new Map<string, EndpointNode>();

	for (const ep of endpoints) {
		const key = endpointKey(ep);
		const existing = byKey.get(key);
		if (!existing) {
			byKey.set(key, {
				...ep,
				id: key,
				queryParams: [...new Set(ep.queryParams)],
				formFields: [...new Set(ep.formFields)],
				tags: [...new Set(ep.tags.map((t) => t.toLowerCase()))],
			});
			continue;
		}

		byKey.set(key, {
			...existing,
			queryParams: [...new Set([...existing.queryParams, ...ep.queryParams])],
			formFields: [...new Set([...existing.formFields, ...ep.formFields])],
			headers: { ...existing.headers, ...ep.headers },
			statusCode: ep.statusCode ?? existing.statusCode,
			contentType: ep.contentType ?? existing.contentType,
			authRequired: existing.authRequired || ep.authRequired,
			tags: [...new Set([...existing.tags, ...ep.tags.map((t) => t.toLowerCase())])],
			source: existing.source === "katana" ? "katana" : ep.source,
		});
	}

	return [...byKey.values()]
		.map((ep) => ({ ...ep, attackSurfaceScore: scoreEndpoint(ep) }))
		.sort((a, b) => b.attackSurfaceScore - a.attackSurfaceScore || a.id.localeCompare(b.id));
}

/** Merges `nmap` services and `katana` endpoints into a scored, deduplicated `AttackSurfaceGraph`. */
export function buildAttackSurfaceGraph(input: BuildGraphInput): AttackSurfaceGraph {
	const services = deduplicateServices(input.services ?? []);
	const combinedEndpoints = [
		...synthesizeServiceEndpoints(services),
		...(input.endpoints ?? []),
	];
	const endpoints = mergeEndpoints(combinedEndpoints);

	const technologies = new Set<string>();
	for (const svc of services) {
		for (const tech of svc.technologies) technologies.add(tech);
	}
	for (const ep of endpoints) {
		for (const tag of ep.tags) technologies.add(tag);
	}

	return {
		target: input.target,
		generatedAt: input.generatedAt ?? new Date().toISOString(),
		services,
		endpoints,
		technologies: [...technologies].sort(),
		authContexts: input.authContexts ?? [],
	};
}
