import {
	serializeGraphForAI,
} from "@/graph/index.ts";
import {
	type AttackSurfaceGraph,
} from "@/types/index.ts";

import {
	type ChatMessage,
} from "./client.ts";



const DEFAULT_MAX_ENDPOINTS = 25;
const DEFAULT_MAX_HYPOTHESES = 5;



/** Options controlling prompt size and hypothesis budget for `buildPlannerMessages`. */
export interface PlannerPromptOptions {
	/** Maximum endpoints included from the graph (default: `25`). */
	maxEndpoints?: number;
	/** Maximum hypotheses requested from the model (default: `5`). */
	maxHypotheses?: number;
}



/** Builds system and user chat messages instructing an LLM to propose non-destructive multi-step verification hypotheses. */
export function buildPlannerMessages(
	graph: AttackSurfaceGraph,
	options: PlannerPromptOptions = {},
): ChatMessage[] {
	const maxEndpoints = options.maxEndpoints ?? DEFAULT_MAX_ENDPOINTS;
	const maxHypotheses = options.maxHypotheses ?? DEFAULT_MAX_HYPOTHESES;
	const serializedGraph = serializeGraphForAI(graph, { maxEndpoints });

	const systemPrompt = [
		"You are a security verification planner for an authorized black-box web scanner.",
		"Analyze the provided AttackSurfaceGraph JSON and propose up to "
		+ `${maxHypotheses} non-destructive HTTP verification hypotheses.`,
		"Rules:",
		"1. Strictly stay within the target origin shown in the graph.",
		"2. Never propose destructive actions (no DROP/DELETE/TRUNCATE/rm/reboot/DoS).",
		"3. Use endpoint context (`pageTitle`, `generator`, `bodySnippet`, `formFields`, `technologies`) to tailor hypotheses to the actual application (e.g., CMS/framework routes, login/search forms, parameter injection, IDOR).",
		"4. For multi-step flows (e.g., obtaining a session token or cookie then querying a protected endpoint),",
		"   define `extract` rules (`name`, `from`: 'header'|'body'|'cookie', `pattern`: regex or exact cookie/header name)",
		"   and reference extracted values in later steps using `{{varName}}` (extracted auth/cookie headers also propagate automatically).",
		"5. Allowed `category` values: 'sqli' | 'xss' | 'path-traversal' | 'idor' | 'ssrf' | 'ssti' | 'auth' | 'misconfig' | 'other'.",
		"6. Allowed `severity` values: 'info' | 'low' | 'medium' | 'high' | 'critical'.",
		"7. Return ONLY raw valid JSON (no markdown code fences) matching:",
		"   { \"hypotheses\": [{ \"title\", \"category\", \"severity\", \"targetEndpoint\", \"parameter\"?, \"rationale\",",
		"   \"steps\": [{ \"name\", \"method\", \"url\", \"headers\"?, \"body\"?, \"extract\"?: [{ \"name\", \"from\", \"pattern\" }] }],",
		"   \"expectedIndicators\": [] }] }.",
	].join("\n");

	const userPrompt = [
		`Target: ${graph.target}`,
		"AttackSurfaceGraph:",
		serializedGraph,
	].join("\n\n");

	return [
		{ role: "system", content: systemPrompt },
		{ role: "user", content: userPrompt },
	];
}
