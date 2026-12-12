import {
	z,
} from "zod";

import {
	type AttackSurfaceGraph,
	type HttpRequestSpec,
	type TargetScope,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	FindingStatusSchema,
	getErrorMessage,
	type ItemCache,
	toCacheTarget,
	VerificationEvidenceSchema,
} from "@/utils/index.ts";

import {
	type DifferentialVerificationResult,
	recordBaseline,
	verifyDifferentialProbe,
} from "./diff.ts";
import {
	captureFindingReproduction,
} from "./evidence.ts";
import {
	type DiagnosticProbeCase,
	generateHeuristicProbes,
	type HeuristicProbeOptions,
} from "./heuristics.ts";
import {
	type CapturedHttpResponse,
	type FetchLike,
} from "./http.ts";
import {
	ConcurrencyLimiter,
} from "./safety.ts";



const DEFAULT_CONCURRENCY = 5;

const DifferentialResultSchema: z.ZodType<DifferentialVerificationResult, unknown> = z.object({
	status: FindingStatusSchema,
	reason: z.string(),
	evidence: VerificationEvidenceSchema,
});



/** Options for executing deterministic heuristic verification against a target scope. */
export interface HeuristicRunOptions extends HeuristicProbeOptions {
	scope: TargetScope;
	concurrency?: number;
	timeoutMs?: number;
	fetchFn?: FetchLike;
	/** Item-level cache: each probe's differential result is stored under `verify/` and replayed without requests. */
	cache?: ItemCache;
}

/** Aggregated output from `runHeuristicVerification`. */
export interface HeuristicRunResult {
	findings: VulnerabilityFinding[];
	/** Probes generated for this run, including those replayed from the cache. */
	probesExecuted: number;
	/** Probes whose result was replayed from the item cache without sending requests. */
	probesCached: number;
	warnings: string[];
}



function probeCacheKey(probeCase: DiagnosticProbeCase, timeoutMs: number | undefined): unknown {
	return {
		kind: "heuristic-probe",
		baseline: probeCase.baselineRequest,
		probe: probeCase.probeRequest,
		parameter: probeCase.parameter,
		reflectionToken: probeCase.reflectionToken ?? null,
		expectedIndicators: probeCase.expectedIndicators ?? [],
		timeoutMs: timeoutMs ?? null,
	};
}

/** Runs deterministic heuristic probes with bounded concurrency and returns verified `Confirmed`/`Suspected` findings. */
export async function runHeuristicVerification(
	graph: AttackSurfaceGraph,
	options: HeuristicRunOptions,
): Promise<HeuristicRunResult> {
	const cases = generateHeuristicProbes(graph, options);
	const limiter = new ConcurrencyLimiter(options.concurrency ?? DEFAULT_CONCURRENCY);
	const baselineCache = new Map<string, Promise<CapturedHttpResponse>>();
	const findings: VulnerabilityFinding[] = [];
	const warnings: string[] = [];
	let probesCached = 0;

	const getBaseline = (req: HttpRequestSpec, parameter: string): Promise<CapturedHttpResponse> => {
		const key = `${req.method}:${req.url}:${req.body ?? ""}`;
		let cached = baselineCache.get(key);
		if (!cached) {
			cached = recordBaseline(req, {
				scope: options.scope,
				timeoutMs: options.timeoutMs,
				fetchFn: options.fetchFn,
				parameter,
			});
			baselineCache.set(key, cached);
		}
		return cached;
	};

	const tasks = cases.map((probeCase) => limiter.run(async () => {
		try {
			const cacheTarget = toCacheTarget(probeCase.probeRequest.url);
			const cacheKey = probeCacheKey(probeCase, options.timeoutMs);
			const cached = await options.cache?.get("verify", cacheTarget, cacheKey, DifferentialResultSchema);
			if (cached) probesCached++;
			const result: DifferentialVerificationResult = cached ?? await verifyDifferentialProbe({
				scope: options.scope,
				baselineRequest: probeCase.baselineRequest,
				probeRequest: probeCase.probeRequest,
				baseline: await getBaseline(probeCase.baselineRequest, probeCase.parameter),
				reflectionToken: probeCase.reflectionToken,
				expectedIndicators: probeCase.expectedIndicators,
				timeoutMs: options.timeoutMs,
				fetchFn: options.fetchFn,
				parameter: probeCase.parameter,
			});
			if (!cached) await options.cache?.set("verify", cacheTarget, cacheKey, result);

			if (result.status !== "FalsePositive") {
				findings.push({
					id: probeCase.id,
					title: probeCase.title,
					severity: probeCase.severity,
					status: result.status,
					category: probeCase.category,
					endpointUrl: probeCase.endpointUrl,
					parameter: probeCase.parameter,
					description: result.reason,
					source: "heuristic",
					reproduction: captureFindingReproduction(result.evidence),
					evidence: result.evidence,
					detectedAt: new Date().toISOString(),
				});
			}
		} catch (error) {
			warnings.push(`Probe ${probeCase.id} skipped: ${getErrorMessage(error)}`);
		}
	}));

	await Promise.all(tasks);

	return {
		findings,
		probesExecuted: cases.length,
		probesCached,
		warnings,
	};
}
