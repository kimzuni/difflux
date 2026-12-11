import {
	readdir,
} from "node:fs/promises";
import {
	homedir,
} from "node:os";
import {
	join,
} from "node:path";

import {
	z,
} from "zod";

import {
	type EndpointNode,
	type ServiceNode,
	type Severity,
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
	buildNonHttpTargetPlans,
	buildParameterizedDastUrls,
	inferNucleiCategory,
	resolveNucleiTags,
} from "./nuclei-tags.ts";



const VALID_SEVERITIES = new Set<Severity>(["info", "low", "medium", "high", "critical"]);
const REQUIRED_TEMPLATE_DIRS = ["http", "network", "ssl", "dast"] as const;
const NETWORK_TEMPLATE_PATHS = ["network/", "ssl/"] as const;
const EXCLUDED_NETWORK_TAGS = "brute,bruteforce";
const EXCLUDED_HTTP_TAGS = "wp-plugin,wp-theme,brute,bruteforce,dos,fuzz";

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



/** Shared subprocess and template directory options for Nuclei runners. */
export interface NucleiBaseOptions {
	/** Subprocess timeout in milliseconds (default: `120000`). */
	timeoutMs?: number;
	/** Directory checked for cached Nuclei templates before running `nuclei -ut` (default: `~/nuclei-templates`). */
	templatesDir?: string;
	/** Optional subprocess runner override for unit testing. */
	runCmd?: SubprocessRunner;
}

/** Options controlling `runNucleiScan` execution, tag targeting, and test mocking. */
export interface NucleiScanOptions extends NucleiBaseOptions {
	technologies?: string[];
	services?: ServiceNode[];
	tags?: string[];
	templatePath?: string;
	headers?: Record<string, string>;
	cookies?: string[];
}

/** Options controlling `runNucleiNetworkScan` for non-HTTP `host:port` targets. */
export type NucleiNetworkScanOptions = NucleiBaseOptions;

/** Options controlling `runNucleiDastScan` for parameterized HTTP(S) endpoints. */
export interface NucleiDastScanOptions extends NucleiBaseOptions {
	/** Maximum parameterized URLs passed to `nuclei -dast` (default: `20`). */
	maxUrls?: number;
	headers?: Record<string, string>;
	cookies?: string[];
}

/** Structured result returned by Nuclei scan runners without throwing on partial failures. */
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
			category: inferNucleiCategory(tags),
			endpointUrl,
			description,
			remediation: nonEmpty(item.info.remediation),
			source: "nuclei",
			detectedAt: nonEmpty(item.timestamp) ?? new Date().toISOString(),
		});
	}

	return findings;
}

async function readTemplateDirEntries(dir: string): Promise<Set<string>> {
	try {
		return new Set(await readdir(dir));
	} catch {
		return new Set();
	}
}

async function ensureNucleiTemplates(
	templatesDir: string,
	timeoutMs: number,
	runCmd: SubprocessRunner,
): Promise<string[]> {
	const entries = await readTemplateDirEntries(templatesDir);
	if (REQUIRED_TEMPLATE_DIRS.every((dir) => entries.has(dir))) return [];
	try {
		const res = await runCmd(["nuclei", "-ut", "-silent"], timeoutMs);
		return evaluateSubprocessResult("nuclei -ut", templatesDir, res, timeoutMs).warnings;
	} catch (error) {
		return [`nuclei template bootstrap failed: ${getErrorMessage(error)}`];
	}
}

async function executeNucleiCommand(
	args: string[],
	label: string,
	tags: string[],
	bootstrapWarnings: string[],
	timeoutMs: number,
	runCmd: SubprocessRunner,
): Promise<NucleiScanResult> {
	try {
		const res = await runCmd(args, timeoutMs);
		const { warnings, hasUsableOutput } = evaluateSubprocessResult("nuclei", label, res, timeoutMs);
		const allWarnings = [...bootstrapWarnings, ...warnings];
		if (!hasUsableOutput) return { findings: [], tags, warnings: allWarnings };
		return { findings: parseNucleiJsonl(res.stdout), tags, warnings: allWarnings };
	} catch (error) {
		return { findings: [], tags, warnings: [...bootstrapWarnings, `nuclei execution failed: ${getErrorMessage(error)}`] };
	}
}

/** Runs `nuclei -jsonl -silent -duc -u <targetUrl>...` with dynamically mapped tags and returns parsed findings. */
export async function runNucleiScan(targetUrl: string | string[], options: NucleiScanOptions = {}): Promise<NucleiScanResult> {
	const targets = (Array.isArray(targetUrl) ? targetUrl : [targetUrl]).map((u) => u.trim()).filter(Boolean);
	const tags = resolveNucleiTags(options.technologies ?? [], options.services ?? [], options.tags ?? []);
	if (targets.length === 0) return { findings: [], tags, warnings: [] };

	const timeoutMs = options.timeoutMs ?? 120_000;
	const runCmd = options.runCmd ?? runSubprocess;
	const templatesDir = options.templatesDir ?? join(homedir(), "nuclei-templates");
	const bootstrapWarnings = options.templatePath?.trim() ? [] : await ensureNucleiTemplates(templatesDir, timeoutMs, runCmd);

	const args = ["nuclei", "-jsonl", "-silent", "-duc"];
	for (const target of targets) args.push("-u", target);
	if (options.templatePath?.trim()) args.push("-t", options.templatePath.trim());
	else {
		if (tags.length > 0) args.push("-tags", tags.join(","));
		args.push("-etags", EXCLUDED_HTTP_TAGS, "-timeout", "5", "-retries", "0", "-c", "50", "-mhe", "10");
	}
	appendHeaderFlags(args, options.headers, options.cookies);

	return executeNucleiCommand(args, targets.join(", "), tags, bootstrapWarnings, timeoutMs, runCmd);
}

/** Runs service-targeted `nuclei -nh` network/SSL scans (excluding brute-force) per non-HTTP `host:port` service. */
export async function runNucleiNetworkScan(services: ServiceNode[], options: NucleiNetworkScanOptions = {}): Promise<NucleiScanResult> {
	const plans = buildNonHttpTargetPlans(services);
	const tags = ["network", "ssl"];
	if (plans.length === 0) return { findings: [], tags, warnings: [] };

	const timeoutMs = options.timeoutMs ?? 120_000;
	const runCmd = options.runCmd ?? runSubprocess;
	const templatesDir = options.templatesDir ?? join(homedir(), "nuclei-templates");
	const bootstrapWarnings = await ensureNucleiTemplates(templatesDir, timeoutMs, runCmd);
	if (bootstrapWarnings.length > 0) {
		const entries = await readTemplateDirEntries(templatesDir);
		if (!NETWORK_TEMPLATE_PATHS.some((p) => entries.has(p.slice(0, -1)))) return { findings: [], tags, warnings: bootstrapWarnings };
	}

	const findings: VulnerabilityFinding[] = [];
	const warnings: string[] = [...bootstrapWarnings];
	for (const plan of plans) {
		const args = ["nuclei", "-jsonl", "-silent", "-duc", "-nh"];
		for (const tplPath of plan.templatePaths) args.push("-t", tplPath);
		if (plan.tags.length > 0) args.push("-tags", plan.tags.join(","));
		args.push("-etags", EXCLUDED_NETWORK_TAGS, "-timeout", "3", "-retries", "0", "-c", "50", "-mhe", "10", "-u", plan.target);
		const res = await executeNucleiCommand(args, plan.target, tags, [], timeoutMs, runCmd);
		findings.push(...res.findings);
		warnings.push(...res.warnings);
	}
	return { findings, tags, warnings };
}

/** Runs `nuclei -dast -duc` against parameterized HTTP(S) endpoints collected in `AttackSurfaceGraph`. */
export async function runNucleiDastScan(endpoints: EndpointNode[], options: NucleiDastScanOptions = {}): Promise<NucleiScanResult> {
	const targets = buildParameterizedDastUrls(endpoints, options.maxUrls);
	const tags = ["dast"];
	if (targets.length === 0) return { findings: [], tags, warnings: [] };

	const timeoutMs = options.timeoutMs ?? 120_000;
	const runCmd = options.runCmd ?? runSubprocess;
	const templatesDir = options.templatesDir ?? join(homedir(), "nuclei-templates");
	const bootstrapWarnings = await ensureNucleiTemplates(templatesDir, timeoutMs, runCmd);

	const args = ["nuclei", "-jsonl", "-silent", "-duc", "-dast"];
	for (const target of targets) args.push("-u", target);
	appendHeaderFlags(args, options.headers, options.cookies);

	return executeNucleiCommand(args, targets.join(", "), tags, bootstrapWarnings, timeoutMs, runCmd);
}
