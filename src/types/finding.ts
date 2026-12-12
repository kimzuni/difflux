import {
	type HttpMethod,
} from "./graph.ts";



/** Standardized vulnerability severity levels aligned with Nuclei templates. */
export type Severity = "info" | "low" | "medium" | "high" | "critical";

/** Verification outcome after differential HTTP comparison against a baseline. */
export type FindingStatus = "Confirmed" | "Suspected" | "FalsePositive";

/** Component that originally surfaced a finding. */
export type FindingSource = "nmap" | "nuclei" | "heuristic" | "ai-chain";

/** High-level vulnerability class used for reporting and template tagging. */
export type VulnerabilityCategory =
	| "sqli"
	| "xss"
	| "path-traversal"
	| "idor"
	| "ssrf"
	| "ssti"
	| "auth"
	| "misconfig"
	| "nuclei"
	| "other";

/** Concrete HTTP request sent during baseline recording or differential probing. */
export interface HttpRequestSpec {
	method: HttpMethod;
	url: string;
	headers: Record<string, string>;
	body?: string;
}

/** Summarized HTTP response metrics used for differential comparison. */
export interface HttpResponseSnapshot {
	status: number;
	bodyLength: number;
	/** Round-trip response time in milliseconds. */
	latencyMs: number;
	structureHash: string;
	headers: Record<string, string>;
	bodySnippet?: string;
}

/** Computed delta between a baseline response and a probe response. */
export interface DifferentialMetrics {
	statusDelta: number;
	lengthDelta: number;
	/** Probe latency minus baseline latency in milliseconds. */
	latencyDeltaMs: number;
	structureHashChanged: boolean;
	reflectionMatched: boolean;
	/** Whether unencoded HTML-context characters (`<`, `>`, `"`, `'`) survived in the reflected probe token. */
	unencodedReflection?: boolean;
	matchedIndicators: string[];
}

/** Reproducible proof bundle attached to a verified or suspected finding. */
export interface VerificationEvidence {
	/** Original baseline request; absent in reports written before request provenance was captured. */
	baselineRequest?: HttpRequestSpec;
	baseline: HttpResponseSnapshot;
	probeRequest: HttpRequestSpec;
	probeResponse: HttpResponseSnapshot;
	diff: DifferentialMetrics;
	/** Verifier-assigned status and explanation; absent in legacy evidence. */
	verdict?: { status: FindingStatus; reason: string };
	curlCommand: string;
}

/** Security finding produced by Nuclei scanning, heuristic probes, or AI exploit chains. */
export interface VulnerabilityFinding {
	id: string;
	title: string;
	severity: Severity;
	status: FindingStatus;
	category: VulnerabilityCategory;
	endpointUrl: string;
	parameter?: string;
	description: string;
	remediation?: string;
	source: FindingSource;
	evidence?: VerificationEvidence;
	nucleiTemplatePath?: string;
	detectedAt: string;
}
