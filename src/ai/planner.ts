import {
	type AttackSurfaceGraph,
	type AuthContext,
	type LLMConfig,
	type TargetScope,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	getErrorMessage,
	isHttpUrl,
	type ItemCache,
	toCacheTarget,
} from "@/utils/index.ts";
import {
	type FetchLike,
} from "@/verifier/index.ts";

import {
	type LLMTokenUsage,
} from "./client.ts";
import {
	executeCachedHypothesis,
	type PlannerCacheContext,
	requestCachedPlan,
} from "./plan-cache.ts";
import {
	buildPlannerMessages,
} from "./prompts.ts";



const DEFAULT_MAX_HYPOTHESES = 5;



/** Options controlling AI hypothesis generation and multi-step differential verification. */
export interface AiPlannerOptions {
	scope: TargetScope;
	llm?: LLMConfig;
	/** Maximum endpoints serialized into the LLM prompt (default: `25`). */
	maxEndpoints?: number;
	/** Maximum hypotheses executed per scan (default: `5`). */
	maxHypotheses?: number;
	/** Per-request timeout in milliseconds for outbound HTTP verification requests. */
	timeoutMs?: number;
	/** Timeout in milliseconds for the LLM `/v1/chat/completions` request. */
	llmTimeoutMs?: number;
	/** Custom HTTP headers applied to verification requests. */
	headers?: Record<string, string>;
	/** Optional `fetch` override for target HTTP verification requests. */
	fetchFn?: FetchLike;
	/** Optional `fetch` override for LLM API requests. */
	llmFetchFn?: FetchLike;
	/** Optional per-request LLM progress logger forwarded to the chat completion client. */
	log?: (message: string, durationMs?: number) => void;
	/** Item-level cache: LLM plans go under `llm/` and hypothesis chain results under `verify/` of the graph target. */
	cache?: ItemCache;
}

/** Aggregated output from `runAiPlanner`, including updated graph auth contexts and token usage. */
export interface AiPlannerResult {
	findings: VulnerabilityFinding[];
	updatedGraph: AttackSurfaceGraph;
	hypothesesProposed: number;
	probesExecuted: number;
	/** Hypothesis chains replayed from the item cache without sending requests. */
	probesCached: number;
	fallbackUsed: boolean;
	usage: LLMTokenUsage;
	warnings: string[];
}



function mergeAuthContexts(existing: AuthContext[], discovered: AuthContext[]): AuthContext[] {
	const byName = new Map<string, AuthContext>();
	for (const ctx of existing) {
		byName.set(ctx.name, ctx);
	}
	for (const ctx of discovered) {
		const prev = byName.get(ctx.name);
		if (!prev) {
			byName.set(ctx.name, ctx);
		} else {
			byName.set(ctx.name, {
				...prev,
				headers: { ...prev.headers, ...ctx.headers },
				cookies: { ...prev.cookies, ...ctx.cookies },
				sourceEndpoint: ctx.sourceEndpoint ?? prev.sourceEndpoint,
			});
		}
	}
	return [...byName.values()];
}

/** Returns a shallow HTTP(S)-only view of `graph`, excluding non-HTTP services and non-HTTP endpoint URLs. */
export function filterHttpOnlyGraph(graph: AttackSurfaceGraph): AttackSurfaceGraph {
	return {
		...graph,
		services: graph.services.filter((svc) => svc.isHttp),
		endpoints: graph.endpoints.filter((ep) => isHttpUrl(ep.url)),
	};
}

function collectNonHttpPorts(graph: AttackSurfaceGraph): Set<number> {
	const httpPorts = new Set(graph.services.filter((s) => s.isHttp).map((s) => s.port));
	const nonHttpPorts = new Set<number>();
	for (const svc of graph.services) {
		if (!svc.isHttp && !httpPorts.has(svc.port)) {
			nonHttpPorts.add(svc.port);
		}
	}
	return nonHttpPorts;
}

/**
 * Generates multi-step verification hypotheses from `graph` via an OpenAI-compatible LLM,
 * executes each hypothesis through `verifier/diff.ts`, and merges discovered auth contexts back into `updatedGraph`.
 */
export async function runAiPlanner(
	graph: AttackSurfaceGraph,
	options: AiPlannerOptions,
): Promise<AiPlannerResult> {
	const httpGraph = filterHttpOnlyGraph(graph);
	if (httpGraph.endpoints.length === 0) {
		return {
			findings: [],
			updatedGraph: graph,
			hypothesesProposed: 0,
			probesExecuted: 0,
			probesCached: 0,
			fallbackUsed: false,
			usage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
			warnings: [],
		};
	}

	const maxHypotheses = options.maxHypotheses ?? DEFAULT_MAX_HYPOTHESES;
	const nonHttpPorts = collectNonHttpPorts(graph);
	const messages = buildPlannerMessages(httpGraph, {
		maxEndpoints: options.maxEndpoints,
		maxHypotheses,
	});

	const cacheCtx: PlannerCacheContext = { cache: options.cache, target: toCacheTarget(graph.target), log: options.log };
	const planResult = await requestCachedPlan(options.llm, messages, {
		timeoutMs: options.llmTimeoutMs ?? options.timeoutMs,
		fetchFn: options.llmFetchFn,
		log: options.log,
	}, cacheCtx);

	const warnings: string[] = [];
	if (planResult.reason) {
		warnings.push(planResult.reason);
	}

	if (!planResult.ok || planResult.plan.hypotheses.length === 0) {
		return {
			findings: [],
			updatedGraph: graph,
			hypothesesProposed: 0,
			probesExecuted: 0,
			probesCached: 0,
			fallbackUsed: planResult.fallbackUsed,
			usage: planResult.usage,
			warnings,
		};
	}

	const hypotheses = planResult.plan.hypotheses.slice(0, maxHypotheses);
	const findings: VulnerabilityFinding[] = [];
	const discoveredAuth: AuthContext[] = [];
	let probesExecuted = 0;
	let probesCached = 0;

	for (const hypothesis of hypotheses) {
		try {
			const res = await executeCachedHypothesis(hypothesis, {
				scope: options.scope,
				timeoutMs: options.timeoutMs,
				headers: options.headers,
				nonHttpPorts,
				fetchFn: options.fetchFn,
			}, cacheCtx);
			probesExecuted++;
			if (res.cached) probesCached++;
			warnings.push(...res.warnings);
			if (res.authContext) {
				discoveredAuth.push(res.authContext);
			}
			if (res.finding) {
				findings.push(res.finding);
			}
		} catch (error) {
			warnings.push(`Hypothesis "${hypothesis.title}" skipped: ${getErrorMessage(error)}`);
		}
	}

	const updatedGraph: AttackSurfaceGraph = {
		...graph,
		authContexts: mergeAuthContexts(graph.authContexts, discoveredAuth),
	};

	return {
		findings,
		updatedGraph,
		hypothesesProposed: hypotheses.length,
		probesExecuted,
		probesCached,
		fallbackUsed: false,
		usage: planResult.usage,
		warnings,
	};
}
