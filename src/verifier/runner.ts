import {
	type HttpRequestSpec,
	type TargetScope,
	type VerificationEvidence,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	getErrorMessage,
} from "@/utils/index.ts";

import {
	matchesMissingPathBaseline,
	recordMissingPathBaseline,
} from "./baseline.ts";
import {
	type ScopedHttpOptions,
} from "./http.ts";
import {
	assertProbePolicy,
	MAX_ENDPOINT_REQUESTS,
	MAX_PARAMETER_REQUESTS,
	ProbePolicyError,
	resolveRequestCapKey,
} from "./policy.ts";
import {
	ConcurrencyLimiter,
} from "./safety.ts";



/** Minimum interval in milliseconds between outbound request starts within one scope. */
export const MIN_PROBE_INTERVAL_MS = 200;

let probeIntervalMs = MIN_PROBE_INTERVAL_MS;

const budgets = new WeakMap<TargetScope, ProbeBudget>();
const blockListeners = new WeakMap<TargetScope, (message: string) => void>();
const executedEvidence = new WeakMap<VerificationEvidence, { scope: TargetScope; snapshot: string }>();
const EXPOSURE_TITLE = /\b(?:expos(?:ed|ure)|disclosure|directory listing|debug|backup|admin panel|dashboard|config(?:uration)? file)\b/i;



interface ProbeBudget {
	counts: Map<string, number>;
	limiter: ConcurrencyLimiter;
	nextStart: number;
}

/** Findings retained after evidence gates, with warnings for rejected or inconclusive checks. */
export interface FindingFilterResult {
	findings: VulnerabilityFinding[];
	warnings: string[];
}



/** Overrides the probe start interval for test runs only; the CLI never calls this, so scans keep `MIN_PROBE_INTERVAL_MS`. */
export function setProbeIntervalForTesting(intervalMs: number): void {
	probeIntervalMs = Math.max(0, intervalMs);
}

/** Registers a listener notified immediately whenever the policy gate blocks a request within `scope`. */
export function onProbeBlocked(scope: TargetScope, listener: (message: string) => void): void {
	blockListeners.set(scope, listener);
}

function reservePermit(request: HttpRequestSpec, scope: TargetScope, parameter?: string): ProbeBudget {
	const url = assertProbePolicy(request, scope);
	let budget = budgets.get(scope);
	if (!budget) {
		budget = { counts: new Map(), limiter: new ConcurrencyLimiter(1), nextStart: 0 };
		budgets.set(scope, budget);
	}
	if (scope.relaxPolicy) {
		return budget;
	}
	const capKey = resolveRequestCapKey(url, request.body, parameter);
	const parameterKey = `${capKey.endpoint}\u0000${capKey.parameter}`;
	const endpointCount = budget.counts.get(capKey.endpoint) ?? 0;
	const parameterCount = budget.counts.get(parameterKey) ?? 0;
	if (endpointCount >= MAX_ENDPOINT_REQUESTS) {
		throw new ProbePolicyError(`endpoint request cap (${MAX_ENDPOINT_REQUESTS})`);
	}
	if (parameterCount >= MAX_PARAMETER_REQUESTS) {
		throw new ProbePolicyError(`parameter request cap (${MAX_PARAMETER_REQUESTS}) for "${capKey.parameter}"`);
	}
	budget.counts.set(capKey.endpoint, endpointCount + 1);
	budget.counts.set(parameterKey, parameterCount + 1);
	return budget;
}

/**
 * Reserves a non-refundable request permit and serializes admission to enforce the scope-wide rate limit.
 * Caps apply per `(normalized endpoint + parameter)` and per endpoint; query values and methods cannot reset them.
 */
export async function waitForProbePermit(request: HttpRequestSpec, scope: TargetScope, parameter?: string): Promise<void> {
	let state: ProbeBudget;
	try {
		state = reservePermit(request, scope, parameter);
	} catch (error) {
		blockListeners.get(scope)?.(`Policy gate blocked ${request.method} ${request.url}: ${getErrorMessage(error)}`);
		throw error;
	}
	await state.limiter.run(async () => {
		const delay = state.nextStart - performance.now();
		if (delay > 0) await Bun.sleep(delay);
		state.nextStart = performance.now() + probeIntervalMs;
	});
}

/** Marks an evidence bundle captured by the verifier; serialized or modified copies are not execution proof. */
export function recordExecutedEvidence(evidence: VerificationEvidence, scope: TargetScope): VerificationEvidence {
	executedEvidence.set(evidence, { scope, snapshot: JSON.stringify(evidence) });
	return evidence;
}

function isPathExposure(finding: VulnerabilityFinding): boolean {
	const request = finding.evidence?.probeRequest;
	if (request?.method !== "GET" || request.body || finding.parameter) return false;
	const status = finding.evidence!.probeResponse.status;
	if (status < 200 || status >= 300) return false;
	if (!["misconfig", "nuclei", "other"].includes(finding.category) || !EXPOSURE_TITLE.test(finding.title)) return false;
	const url = new URL(request.url);
	return url.pathname !== "/" && !url.search;
}

/** Rejects unexecuted AI evidence and suppresses captured path exposures matching a missing-path control. */
export async function filterVerificationFindings(
	findings: VulnerabilityFinding[],
	options: ScopedHttpOptions,
	log: (message: string) => void = () => undefined,
): Promise<FindingFilterResult> {
	const retained: VulnerabilityFinding[] = [];
	const warnings: string[] = [];
	for (const finding of findings) {
		const evidence = finding.evidence;
		const captured = evidence ? executedEvidence.get(evidence) : undefined;
		if (finding.source === "ai-chain" && finding.status !== "FalsePositive" && (!evidence || captured?.scope !== options.scope || captured.snapshot !== JSON.stringify(evidence) || evidence.verdict?.status !== finding.status)) {
			warnings.push(`Finding ${finding.id} rejected: missing or modified executed HTTP evidence`);
			log(`Hallucination gate rejected ${finding.id}: missing or modified executed HTTP evidence`);
			continue;
		}
		try {
			if (finding.status !== "FalsePositive" && evidence && isPathExposure(finding)) {
				const baseline = await recordMissingPathBaseline(evidence.probeRequest, options);
				if (matchesMissingPathBaseline(evidence.probeRequest, evidence.probeResponse, baseline)) {
					const reason = `Soft 404: captured response matches missing-path control ${baseline.request.url}`;
					log(`Filtered ${finding.id} as FalsePositive (${reason})`);
					retained.push({ ...finding, status: "FalsePositive", description: `${finding.description} (${reason})`, evidence: { ...evidence, verdict: { status: "FalsePositive", reason } } });
					continue;
				}
			}
		} catch (error) {
			warnings.push(`Finding ${finding.id} catch-all check skipped: ${getErrorMessage(error)}`);
		}
		retained.push(finding);
	}
	return { findings: retained, warnings };
}
