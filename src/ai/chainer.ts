import {
	type AuthContext,
	type ExploitExtractRule,
	type ExploitHypothesis,
	type ExploitStep,
	type FindingStatus,
	type HttpRequestSpec,
	type TargetScope,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	type CapturedHttpResponse,
	type FetchLike,
	sendScopedRequest,
	verifyDifferentialProbe,
} from "@/verifier/index.ts";



/** Options controlling multi-step HTTP hypothesis execution. */
export interface ChainExecutionOptions {
	scope: TargetScope;
	timeoutMs?: number;
	headers?: Record<string, string>;
	fetchFn?: FetchLike;
}

/** Result of executing a single multi-step hypothesis against a target. */
export interface ChainExecutionResult {
	status: FindingStatus;
	finding?: VulnerabilityFinding;
	extractedVars: Record<string, string>;
	authContext?: AuthContext;
	warnings: string[];
}



/** Replaces `{{varName}}` placeholders with values captured from earlier steps. */
export function substituteTemplateVars(input: string, vars: Record<string, string>): string {
	return input.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (full, name: string) => vars[name] ?? full);
}

function hasHeaderCaseInsensitive(headers: Record<string, string>, name: string): boolean {
	const target = name.toLowerCase();
	return Object.keys(headers).some((k) => k.toLowerCase() === target);
}

function buildStepRequest(
	step: ExploitStep,
	vars: Record<string, string>,
	baseHeaders: Record<string, string>,
	capturedHeaders: Record<string, string>,
	capturedCookies: Record<string, string>,
): HttpRequestSpec {
	const resolvedHeaders: Record<string, string> = {
		...baseHeaders,
		...capturedHeaders,
	};
	for (const [k, v] of Object.entries(step.headers ?? {})) {
		resolvedHeaders[k] = substituteTemplateVars(v, vars);
	}
	const cookieEntries = Object.entries(capturedCookies);
	if (cookieEntries.length > 0 && !hasHeaderCaseInsensitive(resolvedHeaders, "cookie")) {
		resolvedHeaders.Cookie = cookieEntries.map(([k, v]) => `${k}=${v}`).join("; ");
	}
	return {
		method: step.method,
		url: substituteTemplateVars(step.url, vars),
		headers: resolvedHeaders,
		body: step.body !== undefined ? substituteTemplateVars(step.body, vars) : undefined,
	};
}

function parseSetCookiePairs(rawSetCookie: string): Map<string, string> {
	const pairs = new Map<string, string>();
	// Split newline-delimited headers first, then split comma-joined headers without breaking Expires=Wed, ... dates.
	const chunks = rawSetCookie
		.split(/\r?\n/)
		.flatMap((line) => line.replace(/expires=[^;]+/gi, "").split(","));

	for (const chunk of chunks) {
		const firstSegment = chunk.split(";")[0]?.trim();
		if (!firstSegment) continue;
		const eqIdx = firstSegment.indexOf("=");
		if (eqIdx <= 0) continue;
		const name = firstSegment.slice(0, eqIdx).trim().toLowerCase();
		const value = firstSegment.slice(eqIdx + 1).trim();
		if (name && value) {
			pairs.set(name, value);
		}
	}
	return pairs;
}

/** Extracts a single value from a captured HTTP response according to an `ExploitExtractRule`. */
export function extractRuleValue(
	rule: ExploitExtractRule,
	response: CapturedHttpResponse,
): string | undefined {
	if (rule.from === "body") {
		try {
			const match = new RegExp(rule.pattern).exec(response.body);
			return match?.[1] ?? match?.[0];
		} catch {
			return undefined;
		}
	}

	if (rule.from === "header") {
		const lowerKey = rule.pattern.toLowerCase();
		const direct = response.snapshot.headers[lowerKey];
		if (direct !== undefined) {
			return direct;
		}
		const joined = Object.entries(response.snapshot.headers)
			.map(([k, v]) => `${k}: ${v}`)
			.join("\n");
		try {
			const match = new RegExp(rule.pattern, "i").exec(joined);
			return match?.[1] ?? match?.[0];
		} catch {
			return undefined;
		}
	}

	const setCookie = response.snapshot.headers["set-cookie"];
	if (!setCookie) return undefined;

	const cookiePairs = parseSetCookiePairs(setCookie);
	const exactValue = cookiePairs.get(rule.pattern.trim().toLowerCase());
	if (exactValue !== undefined) {
		return exactValue;
	}

	try {
		const regexMatch = new RegExp(rule.pattern, "i").exec(setCookie);
		return regexMatch?.[1] ?? regexMatch?.[0];
	} catch {
		return undefined;
	}
}

/**
 * Executes a multi-step `ExploitHypothesis` through scoped HTTP requests and verifies the final step via `verifyDifferentialProbe`.
 * Captures extracted tokens/cookies into an `AuthContext` for downstream graph updates.
 */
export async function executeHypothesisChain(
	hypothesis: ExploitHypothesis,
	options: ChainExecutionOptions,
): Promise<ChainExecutionResult> {
	const vars: Record<string, string> = {};
	const capturedHeaders: Record<string, string> = {};
	const capturedCookies: Record<string, string> = {};
	const warnings: string[] = [];
	const baseHeaders = options.headers ?? {};

	const steps = hypothesis.steps;
	const setupSteps = steps.slice(0, -1);
	const finalStep = steps[steps.length - 1];

	if (!finalStep) {
		return { status: "FalsePositive", extractedVars: vars, warnings: ["Hypothesis has no steps"] };
	}

	let sourceEndpoint: string | undefined;
	for (const step of setupSteps) {
		const req = buildStepRequest(step, vars, baseHeaders, capturedHeaders, capturedCookies);
		const res = await sendScopedRequest(req, {
			scope: options.scope,
			timeoutMs: options.timeoutMs,
			fetchFn: options.fetchFn,
		});

		for (const rule of step.extract ?? []) {
			const val = extractRuleValue(rule, res);
			if (val !== undefined) {
				vars[rule.name] = val;
				sourceEndpoint = req.url;
				if (rule.from === "cookie") {
					capturedCookies[rule.name] = val;
				} else if (rule.from === "header") {
					capturedHeaders[rule.name] = val;
				} else if (/token|jwt|auth|session/i.test(rule.name)) {
					capturedHeaders.Authorization = `Bearer ${val}`;
				}
			} else {
				warnings.push(`Step "${step.name}" failed to extract "${rule.name}"`);
			}
		}
	}

	const probeRequest = buildStepRequest(finalStep, vars, baseHeaders, capturedHeaders, capturedCookies);
	const baselineRequest: HttpRequestSpec = {
		method: "GET",
		url: hypothesis.targetEndpoint,
		headers: baseHeaders,
	};

	const verification = await verifyDifferentialProbe({
		scope: options.scope,
		baselineRequest,
		probeRequest,
		expectedIndicators: hypothesis.expectedIndicators,
		timeoutMs: options.timeoutMs,
		fetchFn: options.fetchFn,
	});

	const hasAuth = Object.keys(capturedHeaders).length > 0 || Object.keys(capturedCookies).length > 0;
	let authContext: AuthContext | undefined;
	if (hasAuth) {
		authContext = {
			name: `chain:${hypothesis.title.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 32)}`,
			headers: capturedHeaders,
			cookies: capturedCookies,
			sourceEndpoint,
		};
	}

	let finding: VulnerabilityFinding | undefined;
	if (verification.status !== "FalsePositive") {
		finding = {
			id: `ai-chain:${Date.now()}:${hypothesis.title.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 24)}`,
			title: hypothesis.title,
			severity: hypothesis.severity,
			status: verification.status,
			category: hypothesis.category,
			endpointUrl: hypothesis.targetEndpoint,
			parameter: hypothesis.parameter,
			description: `${hypothesis.rationale} (${verification.reason})`,
			source: "ai-chain",
			evidence: verification.evidence,
			detectedAt: new Date().toISOString(),
		};
	}

	return {
		status: verification.status,
		finding,
		extractedVars: vars,
		authContext,
		warnings,
	};
}
