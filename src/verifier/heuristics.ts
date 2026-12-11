import {
	type AttackSurfaceGraph,
	type EndpointNode,
	type HttpRequestSpec,
	type Severity,
	type VulnerabilityCategory,
} from "@/types/index.ts";



const DEFAULT_MAX_ENDPOINTS = 10;
const ID_PARAM_PATTERN = /^(?:id|.*_id|userId|accountId|orderId|itemId)$/i;
const NUMERIC_BOOL_PARAM_PATTERN = /^(?:id|user|item|no|num|page|idx|p|cat|post|uid|pid|order|sort|limit|s|q|search|query)$/i;
const REDIRECT_PARAM_PATTERN = /(?:url|uri|next|redirect|return|goto|dest|target|callback|continue|link|ref|host)/i;



/** Single deterministic diagnostic probe specification paired with expected differential signals. */
export interface DiagnosticProbeCase {
	id: string;
	title: string;
	category: VulnerabilityCategory;
	severity: Severity;
	endpointUrl: string;
	parameter: string;
	baselineRequest: HttpRequestSpec;
	probeRequest: HttpRequestSpec;
	reflectionToken?: string;
	expectedIndicators?: string[];
}

/** Custom probe template descriptor injected by callers for specialized diagnostic checks. */
export interface CustomProbeTemplate {
	label: string;
	category: VulnerabilityCategory;
	severity: Severity;
	value: string;
	expectedIndicators?: string[];
	/** Optional predicate restricting which parameter names receive this template. */
	matchParam?: (paramName: string) => boolean;
}

/** Options for generating deterministic diagnostic probes from an `AttackSurfaceGraph`. */
export interface HeuristicProbeOptions {
	/** Maximum number of top-scored endpoints to probe (default: `10`). */
	maxEndpoints?: number;
	/** Custom headers merged into baseline and probe requests. */
	headers?: Record<string, string>;
	/** Optional caller-supplied diagnostic probe templates (e.g., syntax or path-normalization checks). */
	customTemplates?: CustomProbeTemplate[];
	/** Deterministic token generator override for reproducible tests. */
	tokenFactory?: (index: number) => string;
}



/**
 * Placeholder hook for user-defined diagnostic templates (syntax error markers, path normalization probes, etc.).
 * Populate this function or pass `options.customTemplates` to enable additional category-specific checks.
 */
export function getDefaultCustomProbeTemplates(): CustomProbeTemplate[] {
	return [
		{
			label: "SQL syntax quote boundary probe",
			category: "sqli",
			severity: "high",
			value: "'\"",
			expectedIndicators: ["sql syntax", "syntax error", "unclosed quotation mark", "quoted string not properly terminated", "pg_query", "sqlite3", "mysql_fetch", "ora-"],
		},
		{
			label: "String boolean tautology differential probe",
			category: "sqli",
			severity: "medium",
			value: "' OR '1'='1",
			expectedIndicators: [],
		},
		{
			label: "Numeric boolean tautology differential probe",
			category: "sqli",
			severity: "medium",
			value: "1 AND 1=1",
			expectedIndicators: [],
			matchParam: (paramName) => NUMERIC_BOOL_PARAM_PATTERN.test(paramName),
		},
		{
			label: "Relative path traversal normalization probe",
			category: "path-traversal",
			severity: "high",
			value: "../../../nonexistent_difflux_probe_path",
			expectedIndicators: ["no such file or directory", "failed to open stream", "path traversal", "invalid path", "enoent"],
		},
		{
			label: "Template expression evaluation probe",
			category: "ssti",
			severity: "medium",
			value: "dfx{{7*7}}",
			expectedIndicators: ["dfx49"],
		},
		{
			label: "URL redirect and SSRF reflection probe",
			category: "ssrf",
			severity: "medium",
			value: "https://difflux-probe.invalid/",
			expectedIndicators: ["difflux-probe.invalid"],
			matchParam: (paramName) => REDIRECT_PARAM_PATTERN.test(paramName),
		},
	];
}

function buildMutatedRequest(
	endpoint: EndpointNode,
	paramName: string,
	value: string,
	isFormParam: boolean,
	extraHeaders: Record<string, string>,
): HttpRequestSpec {
	const headers = { ...endpoint.headers, ...extraHeaders };
	const urlObj = new URL(endpoint.url);

	if (!isFormParam) {
		urlObj.searchParams.set(paramName, value);
		return {
			method: endpoint.method,
			url: urlObj.toString(),
			headers,
		};
	}

	const params = new URLSearchParams();
	for (const field of endpoint.formFields) {
		params.set(field, field === paramName ? value : "sample");
	}
	return {
		method: endpoint.method === "GET" ? "POST" : endpoint.method,
		url: urlObj.toString(),
		headers: {
			"Content-Type": "application/x-www-form-urlencoded",
			...headers,
		},
		body: params.toString(),
	};
}

function buildBaselineRequest(
	endpoint: EndpointNode,
	isFormParam: boolean,
	extraHeaders: Record<string, string>,
): HttpRequestSpec {
	const headers = { ...endpoint.headers, ...extraHeaders };
	if (isFormParam || (endpoint.formFields.length > 0 && endpoint.method !== "GET")) {
		const params = new URLSearchParams();
		for (const field of endpoint.formFields) params.set(field, "sample");
		return {
			method: endpoint.method === "GET" ? "POST" : endpoint.method,
			url: endpoint.url,
			headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers },
			body: params.toString(),
		};
	}
	return { method: endpoint.method, url: endpoint.url, headers };
}

/** Generates deterministic, non-destructive diagnostic probes for top-ranked parameterized endpoints. */
export function generateHeuristicProbes(
	graph: AttackSurfaceGraph,
	options: HeuristicProbeOptions = {},
): DiagnosticProbeCase[] {
	const maxEndpoints = options.maxEndpoints ?? DEFAULT_MAX_ENDPOINTS;
	const extraHeaders = options.headers ?? {};
	const customTemplates = options.customTemplates ?? getDefaultCustomProbeTemplates();
	const tokenFactory = options.tokenFactory ?? ((idx: number) => `difflux"'<>${idx}`);

	const cases: DiagnosticProbeCase[] = [];
	const candidates = graph.endpoints
		.filter((ep) => ep.queryParams.length > 0 || ep.formFields.length > 0)
		.slice(0, maxEndpoints);

	let seq = 1;
	for (const ep of candidates) {
		const urlObj = new URL(ep.url);
		const allParams: { name: string; isForm: boolean }[] = [
			...ep.queryParams.map((name) => ({ name, isForm: false })),
			...ep.formFields.map((name) => ({ name, isForm: true })),
		];

		for (const param of allParams) {
			const baselineRequest = buildBaselineRequest(ep, param.isForm, extraHeaders);
			const canary = tokenFactory(seq++);
			cases.push({
				id: `heuristic:canary:${cases.length + 1}`,
				title: `Unencoded Parameter Reflection (${param.name})`,
				category: "xss",
				severity: "medium",
				endpointUrl: ep.url,
				parameter: param.name,
				baselineRequest,
				probeRequest: buildMutatedRequest(ep, param.name, canary, param.isForm, extraHeaders),
				reflectionToken: canary,
			});

			const existingVal = !param.isForm ? urlObj.searchParams.get(param.name) : null;
			if (ID_PARAM_PATTERN.test(param.name) && existingVal && /^\d+$/.test(existingVal)) {
				const offsetVal = String(Number.parseInt(existingVal, 10) + 1);
				cases.push({
					id: `heuristic:id-offset:${cases.length + 1}`,
					title: `Sequential Identifier Boundary Check (${param.name})`,
					category: "idor",
					severity: "medium",
					endpointUrl: ep.url,
					parameter: param.name,
					baselineRequest,
					probeRequest: buildMutatedRequest(ep, param.name, offsetVal, param.isForm, extraHeaders),
				});
			}

			for (const tpl of customTemplates) {
				if (tpl.matchParam && !tpl.matchParam(param.name)) {
					continue;
				}
				cases.push({
					id: `heuristic:custom:${cases.length + 1}`,
					title: `${tpl.label} (${param.name})`,
					category: tpl.category,
					severity: tpl.severity,
					endpointUrl: ep.url,
					parameter: param.name,
					baselineRequest,
					probeRequest: buildMutatedRequest(ep, param.name, tpl.value, param.isForm, extraHeaders),
					expectedIndicators: tpl.expectedIndicators,
				});
			}
		}
	}

	return cases;
}
