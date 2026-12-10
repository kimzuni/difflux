import {
	stringify,
} from "yaml";

import {
	type ExploitStep,
	type HttpRequestSpec,
	type VulnerabilityFinding,
} from "@/types/index.ts";



/** Options for compiling a `Confirmed` finding into a Nuclei v3 YAML template. */
export interface CompileTemplateOptions {
	/** Optional multi-step exploit chain steps to serialize as `raw` requests with `extractors`. */
	steps?: ExploitStep[];
	/** Optional author string written to `info.author` (default: `"difflux"`). */
	author?: string;
}

/** Compiled Nuclei v3 YAML template artifact in memory. */
export interface CompiledNucleiTemplate {
	templateId: string;
	fileName: string;
	yamlContent: string;
}



function slugify(value: string): string {
	return value
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, "-")
		.replace(/^-+|-+$/g, "")
		.slice(0, 48);
}

/** Generates a collision-resistant Nuclei template ID (`difflux-<slug>-<hash6>`) from a finding. */
export function buildTemplateId(finding: VulnerabilityFinding): string {
	const base = slugify(`${finding.category}-${finding.title}`) || slugify(finding.id) || "finding";
	const suffix = Bun.hash(`${finding.id}|${finding.endpointUrl}|${finding.parameter ?? ""}`).toString(16).slice(0, 6);
	return `difflux-${base}-${suffix}`;
}

function extractPathAndQuery(rawUrl: string): string {
	try {
		const parsed = new URL(rawUrl);
		return `${parsed.pathname}${parsed.search}`;
	} catch {
		return rawUrl.startsWith("/") ? rawUrl : `/${rawUrl}`;
	}
}

function formatRawHttpRequest(step: ExploitStep): string {
	const pathWithQuery = extractPathAndQuery(step.url);
	const lines: string[] = [
		`${step.method} ${pathWithQuery} HTTP/1.1`,
		"Host: {{Hostname}}",
	];

	let hasContentType = false;
	let hasContentLength = false;
	for (const [k, v] of Object.entries(step.headers ?? {})) {
		const lower = k.toLowerCase();
		if (lower === "host") continue;
		if (lower === "content-type") hasContentType = true;
		if (lower === "content-length") hasContentLength = true;
		lines.push(`${k}: ${v}`);
	}

	if (step.body !== undefined && step.body.length > 0) {
		if (!hasContentType) {
			const trimmed = step.body.trim();
			const defaultType = trimmed.startsWith("{") || trimmed.startsWith("[")
				? "application/json"
				: "application/x-www-form-urlencoded";
			lines.push(`Content-Type: ${defaultType}`);
		}
		if (!hasContentLength) {
			lines.push(`Content-Length: ${Buffer.byteLength(step.body, "utf8")}`);
		}
		lines.push("", step.body);
	}

	return lines.join("\n");
}

function buildMatchers(finding: VulnerabilityFinding): Record<string, unknown>[] {
	const evidence = finding.evidence;
	const matchers: Record<string, unknown>[] = [];
	if (!evidence) return matchers;

	matchers.push({
		type: "status",
		status: [evidence.probeResponse.status],
	});

	const words = new Set<string>(evidence.diff.matchedIndicators);
	if (evidence.diff.reflectionMatched) {
		try {
			const probeUrl = new URL(evidence.probeRequest.url);
			for (const val of probeUrl.searchParams.values()) {
				if (val.includes("difflux_")) words.add(val);
			}
		} catch {
			// Ignore URL parse error
		}
	}

	if (words.size > 0) {
		matchers.push({
			type: "word",
			part: "body",
			words: [...words],
		});
	} else {
		const dslExprs: string[] = [];
		if (evidence.diff.statusDelta !== 0) {
			dslExprs.push(`status_code != ${evidence.baseline.status}`);
		}
		if (evidence.diff.lengthDelta !== 0) {
			dslExprs.push(`len(body) != ${evidence.baseline.bodyLength}`);
		}
		if (dslExprs.length > 0) {
			matchers.push({
				type: "dsl",
				condition: "and",
				dsl: dslExprs,
			});
		}
	}

	return matchers;
}

function buildExtractors(steps: ExploitStep[]): Record<string, unknown>[] {
	const extractors: Record<string, unknown>[] = [];
	for (const step of steps) {
		for (const rule of step.extract ?? []) {
			const part = rule.from === "body" ? "body" : "header";
			const regex = rule.from === "cookie" && !/[()[\]|+*?^$]/.test(rule.pattern)
				? `${rule.pattern}=([^;\\s]+)`
				: rule.pattern;

			extractors.push({
				type: "regex",
				name: rule.name,
				part,
				group: 1,
				internal: true,
				regex: [regex],
			});
		}
	}
	return extractors;
}

function buildSingleStepHttpBlock(
	probeRequest: HttpRequestSpec,
	matchers: Record<string, unknown>[],
): Record<string, unknown> {
	const block: Record<string, unknown> = {
		method: probeRequest.method,
		path: [`{{BaseURL}}${extractPathAndQuery(probeRequest.url)}`],
	};

	if (Object.keys(probeRequest.headers).length > 0) {
		block.headers = probeRequest.headers;
	}
	if (probeRequest.body !== undefined && probeRequest.body.length > 0) {
		block.body = probeRequest.body;
	}
	if (matchers.length > 0) {
		block["matchers-condition"] = "and";
		block.matchers = matchers;
	}

	return block;
}

/**
 * Compiles a `Confirmed` `VulnerabilityFinding` with `VerificationEvidence` into a Nuclei v3 HTTP YAML template.
 * @throws {Error} If the finding is not `Confirmed` or lacks `VerificationEvidence`.
 */
export function compileFindingToNucleiYaml(
	finding: VulnerabilityFinding,
	options: CompileTemplateOptions = {},
): CompiledNucleiTemplate {
	if (finding.status !== "Confirmed") {
		throw new Error(`Only Confirmed findings can be compiled (received status="${finding.status}")`);
	}
	if (!finding.evidence) {
		throw new Error(`Finding "${finding.id}" is missing VerificationEvidence`);
	}

	const templateId = buildTemplateId(finding);
	const matchers = buildMatchers(finding);
	const multiSteps = options.steps && options.steps.length > 1 ? options.steps : undefined;

	let httpEntry: Record<string, unknown>;
	if (multiSteps) {
		const extractors = buildExtractors(multiSteps);
		httpEntry = {
			"raw": multiSteps.map(formatRawHttpRequest),
			"cookie-reuse": true,
		};
		if (extractors.length > 0) {
			httpEntry.extractors = extractors;
		}
		if (matchers.length > 0) {
			httpEntry["matchers-condition"] = "and";
			httpEntry.matchers = matchers;
		}
	} else {
		httpEntry = buildSingleStepHttpBlock(finding.evidence.probeRequest, matchers);
	}

	const templateDoc = {
		id: templateId,
		info: {
			name: finding.title,
			author: options.author ?? "difflux",
			severity: finding.severity,
			description: finding.description,
			tags: `difflux,${finding.category}`,
		},
		http: [httpEntry],
	};

	const yamlContent = stringify(templateDoc, { indent: 2, lineWidth: 0 });
	return {
		templateId,
		fileName: `${templateId}.yaml`,
		yamlContent,
	};
}
