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

/** Captured request and its existing shell-escaped command for report consumers. */
export interface FindingReproduction extends HttpRequestSpec {
	curlCommand: string;
}

/** Human review conditions; these descriptions do not execute checks or assign a verdict. */
export interface VerificationCriteria {
	pass: string[];
	fail: string[];
}

/** Summarized HTTP response metrics used for differential comparison. */
export interface HttpResponseSnapshot {
	status: number;
	bodyLength: number;
	/** Round-trip response time in milliseconds. */
	latencyMs: number;
	structureHash: string;
	/** Full-body digest used for conservative catch-all comparisons; absent in legacy snapshots. */
	bodyHash?: string;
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
	/** Captured baseline request; absent in reports written before request provenance was captured. */
	baselineRequest?: HttpRequestSpec;
	baseline: HttpResponseSnapshot;
	probeRequest: HttpRequestSpec;
	probeResponse: HttpResponseSnapshot;
	diff: DifferentialMetrics;
	/** Verifier-assigned status and explanation; absent in legacy evidence. */
	verdict?: { status: FindingStatus; reason: string };
	curlCommand: string;
	/** Optional response summary fields preserve compatibility with older reports. */
	baselineStatus?: number;
	baselineLength?: number;
	probeStatus?: number;
	probeLength?: number;
	contentType?: string;
	/** Captured response excerpt, limited to 250 characters for report display. */
	bodySnippet?: string;
	/** Observed tool output only; omitted when no extraction was captured. */
	extracted?: string[];
	verificationCriteria?: VerificationCriteria;
}

/** Raw scanner output attached to Nuclei/Nmap findings; never treated as verifier execution proof. */
export interface ToolEvidence {
	tool: "nmap" | "nuclei";
	/** NSE script ids or the Nuclei template id that produced the match. */
	checks: string[];
	matcherName?: string;
	/** HTTP status parsed from a captured raw response, when the check spoke HTTP. */
	status?: number;
	/** Key response headers (`Content-Type`, `Content-Length`) parsed from a captured raw HTTP response. */
	headers?: Record<string, string>;
	/** Captured request excerpt, limited to 250 characters. */
	request?: string;
	/** Captured response body, banner, or script output excerpt, limited to 250 characters. */
	output?: string;
	extracted?: string[];
	/** Read-only commands that re-run the observed check. */
	commands: string[];
	verificationCriteria: VerificationCriteria;
}

/** CVE/CWE identifiers and CVSS score extracted from a scanner template's classification metadata. */
export interface FindingClassification {
	cveIds?: string[];
	cweIds?: string[];
	cvssScore?: number;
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
	reproduction?: FindingReproduction;
	evidence?: VerificationEvidence;
	toolEvidence?: ToolEvidence;
	classification?: FindingClassification;
	nucleiTemplatePath?: string;
	/** Detection time as epoch milliseconds. */
	detectedAt: number;
}
