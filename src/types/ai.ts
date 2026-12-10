import {
	type Severity,
	type VulnerabilityCategory,
} from "./finding.ts";
import {
	type HttpMethod,
} from "./graph.ts";



/** Extraction rule for capturing tokens, headers, or cookies between chained HTTP steps. */
export interface ExploitExtractRule {
	name: string;
	from: "header" | "body" | "cookie";
	pattern: string;
}

/** Single HTTP request step within a multi-step exploit hypothesis. */
export interface ExploitStep {
	name: string;
	method: HttpMethod;
	url: string;
	headers?: Record<string, string>;
	body?: string;
	extract?: ExploitExtractRule[];
}

/** Non-destructive exploit hypothesis proposed by the AI planner for differential verification. */
export interface ExploitHypothesis {
	title: string;
	category: VulnerabilityCategory;
	severity: Severity;
	targetEndpoint: string;
	parameter?: string;
	rationale: string;
	steps: ExploitStep[];
	expectedIndicators: string[];
}

/** Validated top-level JSON schema returned by the LLM exploit planner. */
export interface LLMPlanResponse {
	hypotheses: ExploitHypothesis[];
}
