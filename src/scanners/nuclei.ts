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
	type EndpointNode,
	type ServiceNode,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	appendHeaderFlags,
	evaluateSubprocessResult,
	getErrorMessage,
	runSubprocess,
	type SubprocessRunner,
} from "@/utils/index.ts";

import {
	parseNucleiJsonl,
} from "./nuclei-parser.ts";
import {
	buildNonHttpTargetPlans,
	buildParameterizedDastUrls,
	resolveNucleiTags,
} from "./nuclei-tags.ts";



const REQUIRED_TEMPLATE_DIRS = ["http", "network", "ssl", "dast"] as const;
const NETWORK_TEMPLATE_PATHS = ["network/", "ssl/"] as const;
const EXCLUDED_NETWORK_TAGS = "brute,bruteforce";
const EXCLUDED_HTTP_TAGS = "wp-plugin,wp-theme,brute,bruteforce,dos,fuzz";



/** Verbose progress callback; `durationMs` is the elapsed time of the logged subprocess. */
export type NucleiLog = (message: string, durationMs?: number) => void;

/** Shared subprocess and template directory options for Nuclei runners. */
export interface NucleiBaseOptions {
	/** Subprocess timeout in milliseconds; omit to run without a timeout. */
	timeoutMs?: number;
	/** Directory checked for cached Nuclei templates before running `nuclei -ut` (default: `~/nuclei-templates`). */
	templatesDir?: string;
	/** Optional subprocess runner override for unit testing. */
	runCmd?: SubprocessRunner;
	/** Optional verbose logger receiving one detailed `completed for` line per subprocess with elapsed milliseconds. */
	log?: NucleiLog;
}

/** Options controlling `runNucleiScan` execution, tag targeting, and test mocking. */
export interface NucleiScanOptions extends NucleiBaseOptions {
	technologies?: string[];
	services?: ServiceNode[];
	tags?: string[];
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



async function readTemplateDirEntries(dir: string): Promise<Set<string>> {
	try {
		return new Set(await readdir(dir));
	} catch {
		return new Set();
	}
}

async function runTemplateUpdate(
	templatesDir: string,
	timeoutMs: number | undefined,
	runCmd: SubprocessRunner,
	log: NucleiLog = () => undefined,
): Promise<string[]> {
	const startMs = performance.now();
	try {
		const res = await runCmd(["nuclei", "-ut", "-silent"], timeoutMs);
		const warnings = evaluateSubprocessResult("nuclei -ut", templatesDir, res, timeoutMs).warnings;
		log(`nuclei template update completed for ${templatesDir}: exit=${res.exitCode}${res.timedOut ? ", timed out" : ""}, warnings=${warnings.length}`, performance.now() - startMs);
		return warnings;
	} catch (error) {
		log(`nuclei template update failed for ${templatesDir}: ${getErrorMessage(error)}`, performance.now() - startMs);
		return [`nuclei template bootstrap failed: ${getErrorMessage(error)}`];
	}
}

/** Forces a Nuclei template database update via `nuclei -ut`, returning subprocess warnings (empty on success). */
export async function updateNucleiTemplates(options: NucleiBaseOptions = {}): Promise<string[]> {
	const templatesDir = options.templatesDir ?? join(homedir(), "nuclei-templates");
	return runTemplateUpdate(templatesDir, options.timeoutMs, options.runCmd ?? runSubprocess, options.log);
}

async function ensureNucleiTemplates(
	templatesDir: string,
	timeoutMs: number | undefined,
	runCmd: SubprocessRunner,
	log: NucleiLog = () => undefined,
): Promise<string[]> {
	const entries = await readTemplateDirEntries(templatesDir);
	if (REQUIRED_TEMPLATE_DIRS.every((dir) => entries.has(dir))) return [];
	return runTemplateUpdate(templatesDir, timeoutMs, runCmd, log);
}

function describeTargets(targets: string[]): string {
	return targets.length === 1 ? targets[0]! : `${targets.length} targets`;
}

async function executeNucleiCommand(
	args: string[],
	label: string,
	tags: string[],
	bootstrapWarnings: string[],
	timeoutMs: number | undefined,
	runCmd: SubprocessRunner,
	report: { kind: string; target: string; log?: NucleiLog },
): Promise<NucleiScanResult> {
	const startMs = performance.now();
	const prefix = `nuclei ${report.kind} scan`;
	try {
		const res = await runCmd(args, timeoutMs);
		const { warnings, hasUsableOutput } = evaluateSubprocessResult("nuclei", label, res, timeoutMs);
		const allWarnings = [...bootstrapWarnings, ...warnings];
		const findings = hasUsableOutput ? parseNucleiJsonl(res.stdout) : [];
		report.log?.(`${prefix} completed for ${report.target}: exit=${res.exitCode}${res.timedOut ? ", timed out" : ""}, findings=${findings.length}, tags=[${tags.join(", ")}], warnings=${warnings.length}`, performance.now() - startMs);
		return { findings, tags, warnings: allWarnings };
	} catch (error) {
		report.log?.(`${prefix} failed for ${report.target}: ${getErrorMessage(error)}`, performance.now() - startMs);
		return { findings: [], tags, warnings: [...bootstrapWarnings, `nuclei execution failed: ${getErrorMessage(error)}`] };
	}
}

/** Runs `nuclei -jsonl -silent -duc -u <targetUrl>...` with dynamically mapped tags and returns parsed findings. */
export async function runNucleiScan(targetUrl: string | string[], options: NucleiScanOptions = {}): Promise<NucleiScanResult> {
	const targets = (Array.isArray(targetUrl) ? targetUrl : [targetUrl]).map((u) => u.trim()).filter(Boolean);
	const tags = resolveNucleiTags(options.technologies ?? [], options.services ?? [], options.tags ?? []);
	if (targets.length === 0) return { findings: [], tags, warnings: [] };

	const timeoutMs = options.timeoutMs;
	const runCmd = options.runCmd ?? runSubprocess;
	const templatesDir = options.templatesDir ?? join(homedir(), "nuclei-templates");
	const bootstrapWarnings = await ensureNucleiTemplates(templatesDir, timeoutMs, runCmd, options.log);

	const args = ["nuclei", "-jsonl", "-silent", "-duc"];
	for (const target of targets) args.push("-u", target);
	if (tags.length > 0) args.push("-tags", tags.join(","));
	args.push("-etags", EXCLUDED_HTTP_TAGS, "-mhe", "10");
	appendHeaderFlags(args, options.headers, options.cookies);

	return executeNucleiCommand(args, targets.join(", "), tags, bootstrapWarnings, timeoutMs, runCmd, { kind: "HTTP", target: describeTargets(targets), log: options.log });
}

/** Runs service-targeted `nuclei -nh` network/SSL scans (excluding brute-force) per non-HTTP `host:port` service. */
export async function runNucleiNetworkScan(services: ServiceNode[], options: NucleiNetworkScanOptions = {}): Promise<NucleiScanResult> {
	const plans = buildNonHttpTargetPlans(services);
	const tags = ["network", "ssl"];
	if (plans.length === 0) {
		options.log?.("skipped nuclei network/ssl scan (0 non-HTTP services)");
		return { findings: [], tags, warnings: [] };
	}

	const timeoutMs = options.timeoutMs;
	const runCmd = options.runCmd ?? runSubprocess;
	const templatesDir = options.templatesDir ?? join(homedir(), "nuclei-templates");
	const bootstrapWarnings = await ensureNucleiTemplates(templatesDir, timeoutMs, runCmd, options.log);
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
		args.push("-etags", EXCLUDED_NETWORK_TAGS, "-mhe", "10", "-u", plan.target);
		const res = await executeNucleiCommand(args, plan.target, tags, [], timeoutMs, runCmd, { kind: "network/ssl", target: plan.target, log: options.log });
		findings.push(...res.findings);
		warnings.push(...res.warnings);
	}
	return { findings, tags, warnings };
}

/** Runs `nuclei -dast -duc` against parameterized HTTP(S) endpoints collected in `AttackSurfaceGraph`. */
export function runNucleiDastScan(endpoints: EndpointNode[], options: NucleiDastScanOptions = {}): Promise<NucleiScanResult> {
	return runNucleiDastUrls(buildParameterizedDastUrls(endpoints, options.maxUrls), options);
}

/** Runs `nuclei -dast -duc` against already-selected parameterized `targets` (see `buildParameterizedDastUrls`). */
export async function runNucleiDastUrls(targets: string[], options: NucleiDastScanOptions = {}): Promise<NucleiScanResult> {
	const tags = ["dast"];
	if (targets.length === 0) {
		options.log?.("skipped nuclei DAST scan (0 parameterized URLs)");
		return { findings: [], tags, warnings: [] };
	}

	const timeoutMs = options.timeoutMs;
	const runCmd = options.runCmd ?? runSubprocess;
	const templatesDir = options.templatesDir ?? join(homedir(), "nuclei-templates");
	const bootstrapWarnings = await ensureNucleiTemplates(templatesDir, timeoutMs, runCmd, options.log);

	const args = ["nuclei", "-jsonl", "-silent", "-duc", "-dast"];
	for (const target of targets) args.push("-u", target);
	appendHeaderFlags(args, options.headers, options.cookies);

	return executeNucleiCommand(args, targets.join(", "), tags, bootstrapWarnings, timeoutMs, runCmd, { kind: "DAST", target: describeTargets(targets), log: options.log });
}
