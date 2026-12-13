import {
	z,
} from "zod";

import {
	type FindingClassification,
	type Severity,
	type ToolEvidence,
	type VerificationCriteria,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	getHeaderCaseInsensitive,
	nonEmpty,
	parseJsonlWithSchema,
	shellArg,
	toEpochMs,
	toEvidenceSnippet,
} from "@/utils/index.ts";

import {
	inferNucleiCategory,
} from "./nuclei-tags.ts";



const VALID_SEVERITIES = new Set<Severity>(["info", "low", "medium", "high", "critical"]);
const KEY_RESPONSE_HEADERS = ["Content-Type", "Content-Length"] as const;

const NucleiLineSchema = z.object({
	"template-id": z.string().min(1),
	"info": z.object({
		name: z.string().min(1),
		severity: z.string().optional(),
		description: z.string().optional(),
		remediation: z.string().optional(),
		tags: z.union([z.array(z.string()), z.string()]).optional(),
		classification: z.object({
			"cve-id": z.union([z.array(z.string()), z.string()]).nullish(),
			"cwe-id": z.union([z.array(z.string()), z.string()]).nullish(),
			"cvss-score": z.number().nullish(),
		}).nullish(),
	}),
	"host": z.string().optional(),
	"matched-at": z.string().optional(),
	"matcher-name": z.string().optional(),
	"extracted-results": z.array(z.string()).optional(),
	"request": z.string().optional(),
	"response": z.string().optional(),
	"curl-command": z.string().optional(),
	"timestamp": z.string().optional(),
});



type NucleiLine = z.infer<typeof NucleiLineSchema>;

interface ParsedRawResponse {
	status?: number;
	headers?: Record<string, string>;
	body: string;
}



function normalizeSeverity(raw?: string): Severity {
	const lower = (raw ?? "info").toLowerCase() as Severity;
	return VALID_SEVERITIES.has(lower) ? lower : "info";
}

function normalizeTemplateTags(raw?: string[] | string): string[] {
	if (!raw) return [];
	const items = Array.isArray(raw) ? raw : raw.split(",");
	return items.map((t) => t.trim().toLowerCase()).filter(Boolean);
}

function normalizeIds(raw?: string[] | string | null): string[] {
	if (!raw) return [];
	const items = Array.isArray(raw) ? raw : raw.split(",");
	return [...new Set(items.map((t) => t.trim().toUpperCase()).filter(Boolean))];
}

function buildClassification(item: NucleiLine): FindingClassification | undefined {
	const c = item.info.classification;
	if (!c) return undefined;
	const cveIds = normalizeIds(c["cve-id"]);
	const cweIds = normalizeIds(c["cwe-id"]);
	const cvssScore = typeof c["cvss-score"] === "number" ? c["cvss-score"] : undefined;
	if (cveIds.length === 0 && cweIds.length === 0 && cvssScore === undefined) return undefined;
	return {
		...(cveIds.length > 0 ? { cveIds } : {}),
		...(cweIds.length > 0 ? { cweIds } : {}),
		...(cvssScore !== undefined ? { cvssScore } : {}),
	};
}

function parseRawResponse(raw: string): ParsedRawResponse {
	const statusMatch = /^HTTP\/\d(?:\.\d)?\s+(\d{3})/.exec(raw);
	if (!statusMatch) return { body: raw };

	const separator = /\r?\n\r?\n/.exec(raw);
	const head = separator ? raw.slice(0, separator.index) : raw;
	const body = separator ? raw.slice(separator.index + separator[0].length) : "";
	const allHeaders: Record<string, string> = {};
	for (const line of head.split(/\r?\n/).slice(1)) {
		const colon = line.indexOf(":");
		if (colon > 0) allHeaders[line.slice(0, colon).trim()] = line.slice(colon + 1).trim();
	}
	const headers: Record<string, string> = {};
	for (const name of KEY_RESPONSE_HEADERS) {
		const value = getHeaderCaseInsensitive(allHeaders, name);
		if (value !== undefined) headers[name] = value;
	}
	return { status: Number(statusMatch[1]), headers, body };
}

function buildRerunCommand(templateId: string, target: string, isHttp: boolean): string {
	const parts = ["nuclei", "-duc"];
	if (!isHttp) parts.push("-nh");
	parts.push("-id", shellArg(templateId), "-u", shellArg(target));
	return parts.join(" ");
}

function buildCriteria(item: NucleiLine, target: string, status?: number): VerificationCriteria {
	const templateId = item["template-id"];
	const matcher = nonEmpty(item["matcher-name"]);
	const pass = [`Re-running nuclei template ${templateId} reports a match at ${target}${matcher ? ` (matcher: ${matcher})` : ""}`];
	const extracted = item["extracted-results"]?.filter((value) => value.trim().length > 0) ?? [];
	if (extracted.length > 0) pass.push(`Captured output includes the extracted value(s): ${extracted.join(", ")}`);
	if (status !== undefined) pass.push(`The request returns HTTP ${status} with content matching the captured snippet`);

	const fail = [`Re-running nuclei template ${templateId} reports no match`];
	if (status !== undefined) {
		fail.push("A request to a non-existent path on the same host returns the same status and body (catch-all / soft 404)");
	}
	return { pass, fail };
}

function buildNucleiToolEvidence(item: NucleiLine, target: string): ToolEvidence {
	const isHttp = /^https?:\/\//i.test(target);
	const response = item.response === undefined ? undefined : parseRawResponse(item.response);
	const extracted = item["extracted-results"]?.filter((value) => value.trim().length > 0);
	const curlCommand = nonEmpty(item["curl-command"]);
	const request = toEvidenceSnippet(item.request);
	const output = toEvidenceSnippet(response?.body);
	const headers = response?.headers && Object.keys(response.headers).length > 0 ? response.headers : undefined;

	return {
		tool: "nuclei",
		checks: [item["template-id"]],
		...(nonEmpty(item["matcher-name"]) ? { matcherName: nonEmpty(item["matcher-name"]) } : {}),
		...(response?.status !== undefined ? { status: response.status } : {}),
		...(headers ? { headers } : {}),
		...(request ? { request } : {}),
		...(output ? { output } : {}),
		...(extracted?.length ? { extracted } : {}),
		commands: [...(curlCommand ? [curlCommand] : []), buildRerunCommand(item["template-id"], target, isHttp)],
		verificationCriteria: buildCriteria(item, target, response?.status),
	};
}

/** Parses `nuclei -jsonl` stdout into findings with captured tool evidence, skipping malformed lines. */
export function parseNucleiJsonl(jsonl: string): VulnerabilityFinding[] {
	const findings: VulnerabilityFinding[] = [];
	const items = parseJsonlWithSchema(jsonl, NucleiLineSchema);

	for (const item of items) {
		const endpointUrl = nonEmpty(item["matched-at"]) ?? nonEmpty(item.host);
		if (!endpointUrl) continue;

		const tags = normalizeTemplateTags(item.info.tags);
		const extractedNote = item["extracted-results"]?.length
			? ` Extracted: ${item["extracted-results"].join(", ")}`
			: "";
		const description = (nonEmpty(item.info.description) ?? `Matched Nuclei template ${item["template-id"]}`) + extractedNote;

		findings.push({
			id: `nuclei:${item["template-id"]}:${findings.length + 1}`,
			title: item.info.name,
			severity: normalizeSeverity(item.info.severity),
			status: "Confirmed",
			category: inferNucleiCategory(tags),
			endpointUrl,
			description,
			remediation: nonEmpty(item.info.remediation),
			source: "nuclei",
			toolEvidence: buildNucleiToolEvidence(item, endpointUrl),
			...(buildClassification(item) ? { classification: buildClassification(item) } : {}),
			detectedAt: toEpochMs(item.timestamp) ?? Date.now(),
		});
	}

	return findings;
}
