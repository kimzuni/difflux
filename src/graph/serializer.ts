import {
	type AttackSurfaceGraph,
} from "@/types/index.ts";
import {
	isHttpUrl,
} from "@/utils/index.ts";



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
	const httpEndpoints = graph.endpoints.filter((ep) => isHttpUrl(ep.url));
	const topEndpoints = httpEndpoints.slice(0, maxEndpoints);

	const compact = {
		target: graph.target,
		technologies: graph.technologies,
		services: graph.services
			.filter((s) => s.isHttp)
			.map((s) => ({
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
			...(ep.pageTitle ? { pageTitle: ep.pageTitle } : {}),
			...(ep.generator ? { generator: ep.generator } : {}),
			...(ep.bodySnippet ? { bodySnippet: ep.bodySnippet } : {}),
			authRequired: ep.authRequired,
			score: ep.attackSurfaceScore,
			tags: ep.tags,
		})),
		omittedEndpoints: Math.max(0, httpEndpoints.length - topEndpoints.length),
	};

	return JSON.stringify(compact);
}
