import {
	type HttpRequestSpec,
	type TargetScope,
} from "@/types/index.ts";

import {
	assertProbePolicy,
	ProbePolicyError,
} from "./policy.ts";
import {
	ConcurrencyLimiter,
	normalizeSafetyInput,
} from "./safety.ts";



/** Hard endpoint cap including baselines, chain steps, and redirect hops across all parameters. */
export const MAX_ENDPOINT_REQUESTS = 5;
/** Minimum interval in milliseconds between outbound request starts within one scope. */
export const MIN_PROBE_INTERVAL_MS = 200;

const budgets = new WeakMap<TargetScope, ProbeBudget>();



interface ProbeBudget {
	counts: Map<string, number>;
	limiter: ConcurrencyLimiter;
	nextStart: number;
}



/**
 * Reserves a non-refundable request permit and serializes admission to enforce the rate cap.
 * All callers sharing a scope object share its budget; query values, methods, and parameters cannot reset it.
 */
export async function waitForProbePermit(request: HttpRequestSpec, scope: TargetScope): Promise<void> {
	const url = assertProbePolicy(request, scope);
	let budget = budgets.get(scope);
	if (!budget) {
		budget = { counts: new Map(), limiter: new ConcurrencyLimiter(1), nextStart: 0 };
		budgets.set(scope, budget);
	}
	const path = normalizeSafetyInput(url.pathname).replace(/\/+$/, "") || "/";
	const key = `${url.origin}${path}`;
	const count = budget.counts.get(key) ?? 0;
	if (count >= MAX_ENDPOINT_REQUESTS) {
		throw new ProbePolicyError(`endpoint request cap (${MAX_ENDPOINT_REQUESTS})`);
	}
	budget.counts.set(key, count + 1);
	const state = budget;
	await state.limiter.run(async () => {
		const delay = state.nextStart - performance.now();
		if (delay > 0) await Bun.sleep(delay);
		state.nextStart = performance.now() + MIN_PROBE_INTERVAL_MS;
	});
}
