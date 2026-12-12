import {
	z,
} from "zod";

import {
	type ExploitHypothesis,
	type LLMConfig,
} from "@/types/index.ts";
import {
	AuthContextSchema,
	FindingStatusSchema,
	type ItemCache,
	LLMPlanResponseSchema,
	VulnerabilityFindingSchema,
} from "@/utils/index.ts";

import {
	type ChainExecutionOptions,
	type ChainExecutionResult,
	executeHypothesisChain,
} from "./chainer.ts";
import {
	type ChatMessage,
	type LLMClientOptions,
	type LLMPlanResult,
	requestValidatedPlan,
} from "./client.ts";



const ZERO_USAGE = { promptTokens: 0, completionTokens: 0, totalTokens: 0 };

const CachedPlanSchema = z.object({
	plan: LLMPlanResponseSchema,
	totalTokens: z.number(),
});

const CachedChainSchema: z.ZodType<ChainExecutionResult, unknown> = z.object({
	status: FindingStatusSchema,
	finding: VulnerabilityFindingSchema.optional(),
	extractedVars: z.record(z.string(), z.string()),
	authContext: AuthContextSchema.optional(),
	warnings: z.array(z.string()),
});



/** Item cache location for AI planner entries: the cache plus the target identity directory. */
export interface PlannerCacheContext {
	cache?: ItemCache;
	target: string;
	log?: (message: string) => void;
}



/**
 * Requests a validated plan, replaying a fresh `llm/` item for the same endpoint, model, and messages instead of
 * calling the LLM. Only successful, non-fallback plans are cached; replays report zero token usage.
 */
export async function requestCachedPlan(llm: LLMConfig | undefined, messages: ChatMessage[], options: LLMClientOptions, ctx: PlannerCacheContext): Promise<LLMPlanResult> {
	const key = { kind: "llm-plan", baseUrl: llm?.baseUrl ?? null, model: llm?.model ?? null, messages };
	const cached = llm ? await ctx.cache?.get("llm", ctx.target, key, CachedPlanSchema) : undefined;
	if (cached) {
		ctx.log?.(`LLM plan cache hit: hypotheses=${cached.plan.hypotheses.length}, savedTokens=${cached.totalTokens}`);
		return { ok: true, fallbackUsed: false, plan: cached.plan, usage: ZERO_USAGE };
	}
	const res = await requestValidatedPlan(llm, messages, options);
	if (res.ok && !res.fallbackUsed) await ctx.cache?.set("llm", ctx.target, key, { plan: res.plan, totalTokens: res.usage.totalTokens });
	return res;
}

/** Executes `hypothesis`, replaying a fresh `verify/` item for the same hypothesis, headers, and port exclusions. */
export async function executeCachedHypothesis(hypothesis: ExploitHypothesis, options: ChainExecutionOptions, ctx: PlannerCacheContext): Promise<ChainExecutionResult & { cached: boolean }> {
	const key = {
		kind: "ai-chain",
		hypothesis,
		headers: options.headers ?? {},
		nonHttpPorts: [...options.nonHttpPorts ?? []].sort((a, b) => a - b),
		timeoutMs: options.timeoutMs ?? null,
	};
	const cached = await ctx.cache?.get("verify", ctx.target, key, CachedChainSchema);
	if (cached) {
		ctx.log?.(`AI chain cache hit for "${hypothesis.title}": status=${cached.status}`);
		return { ...cached, cached: true };
	}
	const res = await executeHypothesisChain(hypothesis, options);
	await ctx.cache?.set("verify", ctx.target, key, res);
	return { ...res, cached: false };
}
