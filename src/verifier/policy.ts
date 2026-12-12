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



/** Error raised when an outbound request violates the unconditional probe policy. */
export class ProbePolicyError extends Error {
	constructor(rule: string) {
		super(`Probe policy blocked request: ${rule}`);
		this.name = "ProbePolicyError";
	}
}



/** Validates scope, method, credentials, and payloads before a request can consume a permit. */
export function assertProbePolicy(request: HttpRequestSpec, scope: TargetScope): URL {
	const url = assertInScope(request.url, scope);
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
