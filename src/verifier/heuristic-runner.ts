import {
	type AttackSurfaceGraph,
	type HttpRequestSpec,
	type TargetScope,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	getErrorMessage,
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



/** Options for executing deterministic heuristic verification against a target scope. */
export interface HeuristicRunOptions extends HeuristicProbeOptions {
	scope: TargetScope;
	concurrency?: number;
	timeoutMs?: number;
	fetchFn?: FetchLike;
}

/** Aggregated output from `runHeuristicVerification`. */
export interface HeuristicRunResult {
	findings: VulnerabilityFinding[];
	probesExecuted: number;
	warnings: string[];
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
			const baseline = await getBaseline(probeCase.baselineRequest, probeCase.parameter);
			const result: DifferentialVerificationResult = await verifyDifferentialProbe({
				scope: options.scope,
				baselineRequest: probeCase.baselineRequest,
				probeRequest: probeCase.probeRequest,
				baseline,
				reflectionToken: probeCase.reflectionToken,
				expectedIndicators: probeCase.expectedIndicators,
				timeoutMs: options.timeoutMs,
				fetchFn: options.fetchFn,
				parameter: probeCase.parameter,
			});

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
		warnings,
	};
}
