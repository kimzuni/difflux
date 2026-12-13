import {
	type HttpRequestSpec,
	type TargetScope,
} from "@/types/index.ts";

import {
	assertNonDestructivePayload,
	normalizeSafetyInput,
} from "./safety.ts";
import {
	assertInScope,
} from "./scope.ts";



const ALLOWED_METHODS = new Set(["GET", "HEAD", "OPTIONS", "POST"]);
const CREDENTIAL_FIELD = /(?:^|[?&;,\s{"'[])(?:password|passwd|pwd|pass)["'\]\s]*(?:=|:)/i;
const MUTATING_PATH = /\/(?:delete|remove|destroy|truncate|update|write|upload|logout|reboot|shutdown)(?:\/|$)/i;
const MUTATING_ACTION = /\b(?:action|op|operation|_method)["'\s]*(?:=|:)\s*["']?(?:delete|remove|destroy|truncate|update|write|upload|put|patch)\b/i;
const ID_SEGMENT = /^(?:\d+|[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}|[\da-f]{16,})$/i;
/** Bucket shared by requests whose tested parameter cannot be attributed to a single name. */
const SHARED_PARAMETER_KEY = "*";

/** Request cap per `(normalized endpoint path + parameter key)`, counting baselines, probes, and redirect hops. */
export const MAX_PARAMETER_REQUESTS = 5;
/** Endpoint-wide ceiling across all parameter keys so rotating parameter names cannot loop unbounded. */
export const MAX_ENDPOINT_REQUESTS = 20;



/** Counter keys used by the request cap: a normalized endpoint and the parameter under test. */
export interface RequestCapKey {
	endpoint: string;
	parameter: string;
}

/** Error raised when an outbound request violates the unconditional probe policy. */
export class ProbePolicyError extends Error {
	constructor(rule: string) {
		super(`Probe policy blocked request: ${rule}`);
		this.name = "ProbePolicyError";
	}
}



/**
 * Validates scope, method, credentials, and payloads before a request can consume a permit.
 * When `scope.relaxPolicy` is set (`--no-probe-policy`) only the scope check runs; content checks are skipped.
 */
export function assertProbePolicy(request: HttpRequestSpec, scope: TargetScope): URL {
	const url = assertInScope(request.url, scope);
	if (scope.relaxPolicy) {
		return url;
	}
	if (!ALLOWED_METHODS.has(request.method.toUpperCase())) {
		throw new ProbePolicyError("state-mutating HTTP method");
	}
	if (MUTATING_PATH.test(normalizeSafetyInput(url.pathname))) {
		throw new ProbePolicyError("state-mutating endpoint");
	}
	for (const name of Object.keys(request.headers)) {
		if (/^x-(?:http-)?method(?:-override)?$/i.test(name)) {
			throw new ProbePolicyError("HTTP method override");
		}
	}
	for (const value of [request.url, request.body ?? "", ...Object.entries(request.headers).map(([name, content]) => `${name}: ${content}`)]) {
		assertNonDestructivePayload(value);
		const normalized = normalizeSafetyInput(value);
		if (CREDENTIAL_FIELD.test(normalized)) {
			throw new ProbePolicyError("credential submission");
		}
		if (MUTATING_ACTION.test(normalized)) {
			throw new ProbePolicyError("state-mutating action");
		}
	}
	return url;
}

function normalizeParameterName(name: string): string {
	return normalizeSafetyInput(name).trim().toLowerCase();
}

function normalizeCapPath(pathname: string): string {
	const segments = normalizeSafetyInput(pathname).toLowerCase().split("/").filter(Boolean);
	return `/${segments.map((segment) => ID_SEGMENT.test(segment) ? "{id}" : segment).join("/")}`;
}

function parseJsonKeys(body: string): string[] | undefined {
	try {
		const parsed: unknown = JSON.parse(body);
		return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? Object.keys(parsed) : undefined;
	} catch {
		return undefined;
	}
}

function collectParameterNames(url: URL, body?: string): Set<string> {
	const names = [...url.searchParams.keys()];
	const trimmed = body?.trim() ?? "";
	const jsonKeys = trimmed.startsWith("{") ? parseJsonKeys(trimmed) : undefined;
	if (jsonKeys) names.push(...jsonKeys);
	else if (trimmed.includes("=")) names.push(...new URLSearchParams(trimmed).keys());
	return new Set(names.map(normalizeParameterName).filter(Boolean));
}

/**
 * Derives request-cap counters from a policy-checked URL. A `parameter` hint is honored only when that
 * name is actually sent; otherwise a lone parameter names the bucket and anything else shares `*`.
 * Numeric, UUID, and long hex path segments collapse to `{id}` so ID enumeration shares one endpoint budget.
 */
export function resolveRequestCapKey(url: URL, body?: string, parameter?: string): RequestCapKey {
	const names = collectParameterNames(url, body);
	const hint = parameter === undefined ? undefined : normalizeParameterName(parameter);
	let key = SHARED_PARAMETER_KEY;
	if (hint && names.has(hint)) key = hint;
	else if (names.size === 1) key = [...names][0] ?? SHARED_PARAMETER_KEY;
	return { endpoint: `${url.origin}${normalizeCapPath(url.pathname)}`, parameter: key };
}
