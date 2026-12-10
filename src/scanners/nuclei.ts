import {
	z,
} from "zod";

import {
	type ServiceNode,
	type Severity,
	type VulnerabilityCategory,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	appendHeaderFlags,
	evaluateSubprocessResult,
	getErrorMessage,
	nonEmpty,
	parseJsonlWithSchema,
	runSubprocess,
	type SubprocessRunner,
} from "@/utils/index.ts";

import {
	resolveNucleiTags,
} from "./nuclei-tags.ts";



const VALID_SEVERITIES = new Set<Severity>(["info", "low", "medium", "high", "critical"]);

const NucleiLineSchema = z.object({
	"template-id": z.string().min(1),
	"info": z.object({
		name: z.string().min(1),
		severity: z.string().optional(),
		description: z.string().optional(),
		remediation: z.string().optional(),
		tags: z.union([z.array(z.string()), z.string()]).optional(),
	}),
	"host": z.string().optional(),
	"matched-at": z.string().optional(),
	"matcher-name": z.string().optional(),
	"extracted-results": z.array(z.string()).optional(),
	"timestamp": z.string().optional(),
});



/** Options controlling `runNucleiScan` execution, tag targeting, and test mocking. */
export interface NucleiScanOptions {
	/** Subprocess timeout in milliseconds (default: `120000`). */
	timeoutMs?: number;
	/** Technologies discovered in the attack surface graph for dynamic `-tags` mapping. */
	technologies?: string[];
	/** Discovered services used as additional signals for dynamic `-tags` mapping. */
	services?: ServiceNode[];
	/** Explicit Nuclei tags to include alongside mapped technology tags. */
	tags?: string[];
	/** Optional single template file or directory passed to `-t`. */
	templatePath?: string;
	/** Custom HTTP headers forwarded via `-H`. */
	headers?: Record<string, string>;
	/** Cookies forwarded via `-H "Cookie: ..."`. */
	cookies?: string[];
	/** Optional subprocess runner override for unit testing. */
	runCmd?: SubprocessRunner;
}

/** Structured result returned by `runNucleiScan` without throwing on partial scanner failures. */
export interface NucleiScanResult {
	findings: VulnerabilityFinding[];
	tags: string[];
	warnings: string[];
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

function inferCategory(tags: string[]): VulnerabilityCategory {
	const tagSet = new Set(tags);
	if (tagSet.has("sqli")) return "sqli";
	if (tagSet.has("xss")) return "xss";
	if (tagSet.has("lfi") || tagSet.has("traversal") || tagSet.has("path-traversal")) return "path-traversal";
	if (tagSet.has("idor")) return "idor";
	if (tagSet.has("ssrf")) return "ssrf";
	if (tagSet.has("ssti")) return "ssti";
	if (tagSet.has("auth") || tagSet.has("default-login")) return "auth";
	if (tagSet.has("misconfig") || tagSet.has("exposure")) return "misconfig";
	return "nuclei";
}

/** Parses `nuclei -jsonl` stdout into `VulnerabilityFinding` entries, skipping malformed lines. */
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
			category: inferCategory(tags),
			endpointUrl,
			description,
			remediation: nonEmpty(item.info.remediation),
			source: "nuclei",
			detectedAt: nonEmpty(item.timestamp) ?? new Date().toISOString(),
		});
	}

	return findings;
}

/** Runs `nuclei -jsonl -silent -u <targetUrl>` with dynamically mapped tags and returns parsed findings. */
export async function runNucleiScan(
	targetUrl: string,
	options: NucleiScanOptions = {},
): Promise<NucleiScanResult> {
	const timeoutMs = options.timeoutMs ?? 120_000;
	const runCmd = options.runCmd ?? runSubprocess;
	const tags = resolveNucleiTags(options.technologies ?? [], options.services ?? [], options.tags ?? []);

	const args = ["nuclei", "-jsonl", "-silent", "-u", targetUrl];
	if (options.templatePath?.trim()) {
		args.push("-t", options.templatePath.trim());
	} else if (tags.length > 0) {
		args.push("-tags", tags.join(","));
	}
	appendHeaderFlags(args, options.headers, options.cookies);

	try {
		const res = await runCmd(args, timeoutMs);
		const { warnings, hasUsableOutput } = evaluateSubprocessResult("nuclei", targetUrl, res, timeoutMs);
		if (!hasUsableOutput) {
			return { findings: [], tags, warnings };
		}
		return { findings: parseNucleiJsonl(res.stdout), tags, warnings };
	} catch (error) {
		return { findings: [], tags, warnings: [`nuclei execution failed: ${getErrorMessage(error)}`] };
	}
}
