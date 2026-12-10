import {
	type AttackSurfaceGraph,
} from "@/types/index.ts";



/** Options controlling payload size when serializing an `AttackSurfaceGraph` for LLM prompts. */
export interface SerializeGraphOptions {
	/** Maximum number of top-ranked endpoints to include (default: `30`). */
	maxEndpoints?: number;
}



/** Serializes `graph` into a compact, token-efficient JSON string ordered by attack-surface priority. */
export function serializeGraphForAI(
	graph: AttackSurfaceGraph,
	options: SerializeGraphOptions = {},
): string {
	const maxEndpoints = options.maxEndpoints ?? 30;
	const topEndpoints = graph.endpoints.slice(0, maxEndpoints);

	const compact = {
		target: graph.target,
		technologies: graph.technologies,
		services: graph.services.map((s) => ({
			host: s.host,
			port: s.port,
			service: s.service,
			banner: s.banner,
			scheme: s.scheme,
		})),
		authContexts: graph.authContexts.map((ctx) => ({
			name: ctx.name,
			headerKeys: Object.keys(ctx.headers),
			cookieKeys: Object.keys(ctx.cookies),
			sourceEndpoint: ctx.sourceEndpoint,
		})),
		endpoints: topEndpoints.map((ep) => ({
			method: ep.method,
			url: ep.url,
			queryParams: ep.queryParams,
			formFields: ep.formFields,
			status: ep.statusCode,
			authRequired: ep.authRequired,
			score: ep.attackSurfaceScore,
			tags: ep.tags,
		})),
		omittedEndpoints: Math.max(0, graph.endpoints.length - topEndpoints.length),
	};

	return JSON.stringify(compact);
}
