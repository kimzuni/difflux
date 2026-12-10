import {
	type EndpointNode,
} from "@/types/index.ts";



const HIGH_RISK_KEYWORDS = [
	"admin",
	"auth",
	"login",
	"token",
	"session",
	"password",
	"secret",
	"upload",
	"file",
	"path",
	"redirect",
	"url",
	"next",
	"callback",
	"debug",
	"config",
	"graphql",
] as const;

const MEDIUM_RISK_KEYWORDS = [
	"id",
	"user",
	"account",
	"profile",
	"order",
	"search",
	"query",
	"filter",
	"export",
	"import",
	"api",
] as const;

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);



/** Computes a bounded attack-surface priority score (`0`–`100`) for an endpoint based on inputs, method, and security-sensitive keywords. */
export function scoreEndpoint(endpoint: EndpointNode): number {
	let score = 10;

	const paramCount = endpoint.queryParams.length + endpoint.formFields.length;
	score += Math.min(paramCount * 12, 36);

	if (MUTATING_METHODS.has(endpoint.method)) {
		score += 15;
	}

	if (endpoint.authRequired) {
		score += 10;
	}

	if (endpoint.contentType?.toLowerCase().includes("json")) {
		score += 5;
	}

	const searchable = [
		endpoint.path,
		...endpoint.queryParams,
		...endpoint.formFields,
	].join(" ").toLowerCase();

	let keywordBonus = 0;
	for (const kw of HIGH_RISK_KEYWORDS) {
		if (searchable.includes(kw)) {
			keywordBonus += 12;
		}
	}
	for (const kw of MEDIUM_RISK_KEYWORDS) {
		if (searchable.includes(kw)) {
			keywordBonus += 6;
		}
	}
	score += Math.min(keywordBonus, 35);

	return Math.min(100, Math.max(0, score));
}
