import {
	type DifferentialMetrics,
	type FindingStatus,
	type HttpRequestSpec,
	type VerificationEvidence,
} from "@/types/index.ts";

import {
	summarizeVerificationEvidence,
} from "./evidence.ts";
import {
	buildCurlCommand,
	type CapturedHttpResponse,
	sendScopedRequest,
	type ScopedHttpOptions,
} from "./http.ts";
import {
	recordExecutedEvidence,
} from "./runner.ts";



const DEFAULT_TIME_DELAY_THRESHOLD_MS = 3_000;
const SIGNIFICANT_LENGTH_DELTA = 100;
const HTML_CONTEXT_CHAR_PATTERN = /[<>"']/;
const BUILTIN_ERROR_DEBUG_INDICATORS = [
	"traceback (most recent call last):",
	"using the urlconf defined in",
	"django tried these url patterns",
	"fatal error:",
	"stack trace:",
	"at /var/www/",
	"exception in thread",
	"werkzeug debugger",
	"symfony\\component\\",
	"laravel\\framework\\",
] as const;



/** Options for computing differential metrics between baseline and probe responses. */
export interface DifferentialMatchOptions {
	/** Unique diagnostic canary token expected to reflect in the probe response. */
	reflectionToken?: string;
	/** Case-insensitive indicator strings expected only in a positive probe response. */
	expectedIndicators?: string[];
}

/** Inputs for executing a baseline + probe differential HTTP verification cycle. */
export interface DifferentialProbeOptions extends DifferentialMatchOptions, Omit<ScopedHttpOptions, "maxRedirects"> {
	baselineRequest: HttpRequestSpec;
	probeRequest: HttpRequestSpec;
	/** Optional pre-recorded baseline response to avoid duplicate baseline requests. */
	baseline?: CapturedHttpResponse;
	/** Latency delta threshold in milliseconds for timing-based confirmation (default: `3000`). */
	timeDelayThresholdMs?: number;
}

/** Classification verdict and reproducible evidence produced by `verifyDifferentialProbe`. */
export interface DifferentialVerificationResult {
	status: FindingStatus;
	reason: string;
	evidence: VerificationEvidence;
}



/** Records the normal baseline HTTP response for an endpoint within `options.scope`. */
export async function recordBaseline(
	request: HttpRequestSpec,
	options: ScopedHttpOptions,
): Promise<CapturedHttpResponse> {
	return sendScopedRequest(request, options);
}

/** Computes status, length, latency, structure hash, reflection, and indicator deltas against a baseline response. */
export function computeDifferentialMetrics(
	baseline: CapturedHttpResponse,
	probe: CapturedHttpResponse,
	options: DifferentialMatchOptions = {},
): DifferentialMetrics {
	const baselineLower = baseline.body.toLowerCase();
	const probeLower = probe.body.toLowerCase();

	const token = options.reflectionToken?.trim();
	const exactReflection = Boolean(
		token
		&& probe.body.includes(token)
		&& !baseline.body.includes(token),
	);
	const hasHtmlContextChars = Boolean(token && HTML_CONTEXT_CHAR_PATTERN.test(token));
	const segments = token ? token.split(/[<>"']+/).filter(Boolean) : [];
	const primarySegment = segments.reduce((longest, seg) => (seg.length > longest.length ? seg : longest), "");
	const encodedOrAlnumReflection = Boolean(
		!exactReflection
		&& hasHtmlContextChars
		&& primarySegment.length >= 4
		&& segments.every((seg) => probe.body.includes(seg))
		&& !baseline.body.includes(primarySegment),
	);
	const reflectionMatched = exactReflection || encodedOrAlnumReflection;
	const unencodedReflection = exactReflection && hasHtmlContextChars;

	const matchedIndicators: string[] = [];
	const seenLower = new Set<string>();
	const candidates = [
		...(options.expectedIndicators ?? []),
		...(probe.snapshot.status >= 400 ? BUILTIN_ERROR_DEBUG_INDICATORS : []),
	];
	for (const indicator of candidates) {
		const trimmed = indicator.trim();
		if (!trimmed) continue;
		const lower = trimmed.toLowerCase();
		if (seenLower.has(lower)) continue;
		if (probeLower.includes(lower) && !baselineLower.includes(lower)) {
			seenLower.add(lower);
			matchedIndicators.push(trimmed);
		}
	}

	return {
		statusDelta: probe.snapshot.status - baseline.snapshot.status,
		lengthDelta: probe.snapshot.bodyLength - baseline.snapshot.bodyLength,
		latencyDeltaMs: Math.round((probe.snapshot.latencyMs - baseline.snapshot.latencyMs) * 100) / 100,
		structureHashChanged: probe.snapshot.structureHash !== baseline.snapshot.structureHash,
		reflectionMatched,
		unencodedReflection,
		matchedIndicators,
	};
}

/** Classifies a probe as `Confirmed`, `Suspected`, or `FalsePositive` based on measurable differential evidence. */
export function classifyDifferentialResult(
	diff: DifferentialMetrics,
	baselineStatus: number,
	probeStatus: number,
	timeDelayThresholdMs = DEFAULT_TIME_DELAY_THRESHOLD_MS,
): { status: FindingStatus; reason: string } {
	if (diff.reflectionMatched && diff.unencodedReflection) {
		return { status: "Confirmed", reason: "Unencoded HTML-context reflection token appeared exclusively in probe response" };
	}

	if (diff.matchedIndicators.length > 0) {
		return {
			status: "Confirmed",
			reason: `Matched differential indicator(s): ${diff.matchedIndicators.join(", ")}`,
		};
	}

	if (diff.latencyDeltaMs >= timeDelayThresholdMs) {
		return {
			status: "Confirmed",
			reason: `Response latency increased by ${diff.latencyDeltaMs}ms (threshold ${timeDelayThresholdMs}ms)`,
		};
	}

	if (diff.reflectionMatched) {
		return {
			status: "Suspected",
			reason: "Reflected parameter value appeared without surviving unencoded HTML-context characters",
		};
	}

	if (baselineStatus < 500 && probeStatus >= 500 && diff.structureHashChanged) {
		return {
			status: "Suspected",
			reason: `Probe triggered server error transition (${baselineStatus} -> ${probeStatus}) without explicit error signature`,
		};
	}

	if (baselineStatus >= 200 && baselineStatus < 300 && probeStatus === 404) {
		return {
			status: "FalsePositive",
			reason: `Baseline (${baselineStatus}) transitioned to 404 Not Found without reflection or indicator matches`,
		};
	}

	if (diff.statusDelta !== 0 && diff.structureHashChanged) {
		return {
			status: "Suspected",
			reason: `Status code changed (${baselineStatus} -> ${probeStatus}) with body structure difference`,
		};
	}

	if (diff.structureHashChanged && Math.abs(diff.lengthDelta) >= SIGNIFICANT_LENGTH_DELTA) {
		return {
			status: "Suspected",
			reason: `Body structure changed with length delta of ${diff.lengthDelta} bytes`,
		};
	}

	return {
		status: "FalsePositive",
		reason: "No significant differential signal compared to baseline response",
	};
}

/**
 * Executes a scoped differential verification cycle against a baseline and returns a classified `VerificationEvidence` bundle.
 * @throws {ScopeViolationError} If either baseline or probe URL (or redirect) escapes `options.scope`.
 * @throws {DestructivePayloadError} If the probe request contains a blocked destructive pattern.
 */
export async function verifyDifferentialProbe(
	options: DifferentialProbeOptions,
): Promise<DifferentialVerificationResult> {
	const baselineRequest = structuredClone(options.baselineRequest);
	const probeRequest = structuredClone(options.probeRequest);
	const httpOptions: ScopedHttpOptions = {
		scope: options.scope,
		timeoutMs: options.timeoutMs,
		fetchFn: options.fetchFn,
		parameter: options.parameter,
	};

	const baseline = options.baseline ?? await recordBaseline(baselineRequest, httpOptions);
	const probe = await sendScopedRequest(probeRequest, httpOptions);
	const diff = computeDifferentialMetrics(baseline, probe, {
		reflectionToken: options.reflectionToken,
		expectedIndicators: options.expectedIndicators,
	});

	const verdict = classifyDifferentialResult(
		diff,
		baseline.snapshot.status,
		probe.snapshot.status,
		options.timeDelayThresholdMs,
	);

	return {
		status: verdict.status,
		reason: verdict.reason,
		evidence: recordExecutedEvidence(summarizeVerificationEvidence({
			baselineRequest: baseline.request ?? baselineRequest,
			baseline: baseline.snapshot,
			probeRequest: probe.request ?? probeRequest,
			probeResponse: probe.snapshot,
			diff,
			verdict,
			curlCommand: buildCurlCommand(probe.request ?? probeRequest),
		}), options.scope),
	};
}
