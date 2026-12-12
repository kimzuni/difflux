import {
	join,
} from "node:path";

import {
	runAiPlanner,
} from "@/ai/index.ts";
import {
	writeAndValidateNucleiTemplate,
} from "@/compiler/index.ts";
import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	writeScanReports,
} from "@/reporter/index.ts";
import {
	runNucleiScan,
} from "@/scanners/index.ts";
import {
	type AttackSurfaceGraph,
	type EndpointNode,
	type ScanConfig,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	createDebugLogger,
	type DebugLogger,
	getErrorMessage,
	hasHeaderCaseInsensitive,
	runSubprocess,
	shouldUseColor,
	type SubprocessRunner,
	withCommandLogging,
} from "@/utils/index.ts";
import {
	assertInScope,
	assertValidScanCidr,
	type FetchLike,
	filterVerificationFindings,
	isCidrTargetInput,
	onProbeBlocked,
	runHeuristicVerification,
} from "@/verifier/index.ts";

import {
	MetricsCollector,
	type PipelineStage,
	type ScanMetrics,
	writeMetricsJson,
} from "./metrics.ts";



const DEFAULT_LLM_TIMEOUT_MS = 120_000;



/** Optional dependency overrides for `runVerifyPipeline`. */
export interface VerifyPipelineDependencies {
	runCmd?: SubprocessRunner;
	fetchFn?: FetchLike;
	llmFetchFn?: FetchLike;
	debugLog?: DebugLogger;
	/** Optional pre-loaded `AttackSurfaceGraph` (`verify --graph`); skips Recon and Nuclei and runs Verify -> Compile -> Report. */
	preloadedGraph?: AttackSurfaceGraph;
	/** Optional callback invoked when a verification stage begins. */
	onStageStart?: (stage: PipelineStage) => void;
	/** Optional callback invoked when a verification stage finishes. */
	onStageComplete?: (stage: PipelineStage, summary: string) => void;
}

/** Result returned by `runVerifyPipeline`. */
export interface VerifyPipelineResult {
	graph: AttackSurfaceGraph;
	findings: VulnerabilityFinding[];
	compiledTemplates?: string[];
	reportPaths?: string[];
	metrics?: ScanMetrics;
	metricsPath?: string;
	warnings: string[];
}



/** Merges `config.headers` with a `Cookie` header assembled from `config.cookies`. */
export function buildHeadersWithCookies(config: ScanConfig): Record<string, string> {
	const headers: Record<string, string> = { ...config.headers };
	if (config.cookies.length > 0 && !hasHeaderCaseInsensitive(headers, "cookie")) {
		headers.Cookie = config.cookies.join("; ");
	}
	return headers;
}

/** Synthesizes a seed `EndpointNode` from the user-supplied target URL when crawlers return no endpoints. */
export function buildSeedEndpoint(targetUrl: string): EndpointNode {
	const parsed = new URL(targetUrl);
	return {
		id: `GET:${parsed.origin}${parsed.pathname}`,
		url: parsed.toString(),
		method: "GET",
		path: parsed.pathname || "/",
		queryParams: [...new Set(parsed.searchParams.keys())],
		formFields: [],
		headers: {},
		authRequired: false,
		attackSurfaceScore: 0,
		tags: [],
		source: "manual",
	};
}

/** Runs shared verification and evidence filters before findings reach compilation or reporting. */
export async function runVerifyStageChecks(
	config: ScanConfig,
	initialGraph: AttackSurfaceGraph,
	requestHeaders: Record<string, string>,
	deps: VerifyPipelineDependencies,
	log: DebugLogger,
	collector?: MetricsCollector,
	initialFindings: VulnerabilityFinding[] = [],
): Promise<{ graph: AttackSurfaceGraph; findings: VulnerabilityFinding[]; warnings: string[]; probesExecuted: number }> {
	let graph = initialGraph;
	const findings: VulnerabilityFinding[] = [...initialFindings];
	const warnings: string[] = [];
	let probesExecuted = 0;

	const verifyLog = log.bind(undefined, "Verify");
	onProbeBlocked(config.scope, verifyLog);
	log("Verify", `Running deterministic heuristics across ${graph.endpoints.length} endpoint(s)`);
	const heuristicStartMs = performance.now();
	const heuristicRes = await runHeuristicVerification(graph, { scope: config.scope, concurrency: config.concurrency, timeoutMs: config.timeoutMs, headers: requestHeaders, fetchFn: deps.fetchFn });
	log("Verify", `Heuristics completed: probes=${heuristicRes.probesExecuted}, findings=${heuristicRes.findings.length}`, performance.now() - heuristicStartMs);
	probesExecuted += heuristicRes.probesExecuted;
	collector?.addProbes(heuristicRes.probesExecuted);
	warnings.push(...heuristicRes.warnings);
	findings.push(...heuristicRes.findings);

	if (!config.noAi && config.llm) {
		const llmTimeoutMs = config.llmTimeoutMs ?? DEFAULT_LLM_TIMEOUT_MS;
		log("Verify", `Requesting LLM plan (model=${config.llm.model}, baseUrl=${config.llm.baseUrl}, llmTimeout=${llmTimeoutMs}ms)`);
		const aiStartMs = performance.now();
		const aiRes = await runAiPlanner(graph, { scope: config.scope, llm: config.llm, timeoutMs: config.timeoutMs, llmTimeoutMs, headers: requestHeaders, fetchFn: deps.fetchFn, llmFetchFn: deps.llmFetchFn, log: verifyLog });
		log("Verify", `LLM planner completed: hypotheses=${aiRes.hypothesesProposed}, probes=${aiRes.probesExecuted}, findings=${aiRes.findings.length}, totalTokens=${aiRes.usage.totalTokens}`, performance.now() - aiStartMs);
		graph = aiRes.updatedGraph;
		probesExecuted += aiRes.probesExecuted;
		collector?.addHypothesesProposed(aiRes.hypothesesProposed);
		collector?.addProbes(aiRes.probesExecuted);
		collector?.addLlmUsage(aiRes.usage);
		warnings.push(...aiRes.warnings);
		findings.push(...aiRes.findings);
	} else {
		log("Verify", `skipped LLM planner (${config.noAi ? "--no-ai" : "no LLM configured"})`);
	}

	const filterStartMs = performance.now();
	const filtered = await filterVerificationFindings(findings, { scope: config.scope, timeoutMs: config.timeoutMs, fetchFn: deps.fetchFn }, verifyLog);
	warnings.push(...filtered.warnings);
	const softFiltered = filtered.findings.filter((f) => f.status === "FalsePositive").length - findings.filter((f) => f.status === "FalsePositive").length;
	log("Verify", `Post-filter completed: checked=${findings.length}, rejected=${findings.length - filtered.findings.length}, soft404=${softFiltered}`, performance.now() - filterStartMs);
	return { graph, findings: filtered.findings, warnings, probesExecuted };
}

async function runGraphVerifyPipeline(
	config: ScanConfig,
	initialGraph: AttackSurfaceGraph,
	deps: VerifyPipelineDependencies,
	log: DebugLogger,
): Promise<VerifyPipelineResult> {
	const rawCidr = config.targetCidr ?? (isCidrTargetInput(config.target) ? config.target : undefined);
	if (rawCidr) assertValidScanCidr(rawCidr);
	else assertInScope(config.target, config.scope);

	const mode = config.noAi || !config.llm ? "deterministic" : "ai-hybrid";
	const collector = new MetricsCollector(config.target, mode);
	const warnings: string[] = [];
	const requestHeaders = buildHeadersWithCookies(config);
	let graph = initialGraph;
	const graphSkip = `skipped (cached: services=${graph.services.length}, endpoints=${graph.endpoints.length}, tech=${graph.technologies.length})`;
	collector.recordStage("Recon", 0, "skipped");
	deps.onStageComplete?.("Recon", "skipped (cached)");
	log("Recon", "skipped (cached)");
	collector.recordStage("Graph", 0, "skipped");
	deps.onStageComplete?.("Graph", graphSkip);
	log("Graph", graphSkip);
	collector.recordStage("Scan", 0, "skipped");
	deps.onStageComplete?.("Scan", "skipped (verify --graph)");
	log("Scan", "skipped (verify --graph)");

	const findings = await collector.timeStage("Verify", async () => {
		deps.onStageStart?.("Verify");
		const checked = await runVerifyStageChecks(config, graph, requestHeaders, deps, log, collector);
		graph = checked.graph;
		warnings.push(...checked.warnings);
		deps.onStageComplete?.("Verify", `confirmed=${checked.findings.filter((f) => f.status === "Confirmed").length}, suspected=${checked.findings.filter((f) => f.status === "Suspected").length}`);
		return checked.findings;
	});

	const templatesDir = join(config.outputDir, "templates");
	const compiledTemplates = await collector.timeStage("Compile", async () => {
		deps.onStageStart?.("Compile");
		const compiled: string[] = [];
		const compileCmd = withCommandLogging(deps.runCmd ?? runSubprocess, log, "Compile");
		for (const finding of findings) {
			if (finding.status !== "Confirmed" || !finding.evidence) continue;
			try {
				const compileStartMs = performance.now();
				const written = await writeAndValidateNucleiTemplate(finding, templatesDir, { timeoutMs: config.timeoutMs, runCmd: compileCmd });
				finding.nucleiTemplatePath = written.filePath;
				compiled.push(written.filePath);
				warnings.push(...written.validation.warnings);
				log("Compile", `nuclei -validate completed for ${written.filePath}: valid=${written.validation.valid}, warnings=${written.validation.warnings.length}`, performance.now() - compileStartMs);
			} catch (error) {
				warnings.push(`Template compilation failed for ${finding.id}: ${getErrorMessage(error)}`);
			}
		}
		deps.onStageComplete?.("Compile", `templates=${compiled.length}`);
		return compiled;
	});

	collector.recordStage("Report", 0, "ok");
	const metrics = collector.finalize(findings, compiledTemplates.length);
	const metricsPath = await writeMetricsJson(metrics, config.outputDir);
	const written = await writeScanReports({ graph, findings, metrics, warnings }, config.outputDir);
	return { graph, findings, compiledTemplates, reportPaths: [written.markdownPath, written.jsonPath], metrics, metricsPath, warnings };
}

/** Runs targeted verification for `difflux verify` using a saved graph, a specific Nuclei template, or deterministic heuristics. */
export async function runVerifyPipeline(
	config: ScanConfig,
	templatePath?: string,
	deps: VerifyPipelineDependencies = {},
): Promise<VerifyPipelineResult> {
	config = { ...config, scope: { ...config.scope } };
	const log = deps.debugLog ?? createDebugLogger(config.outputMode === "verbose", console.error, shouldUseColor({ noColor: config.noColor }));

	if (deps.preloadedGraph) {
		return runGraphVerifyPipeline(config, deps.preloadedGraph, deps, log);
	}

	const targetUrl = assertInScope(config.target, config.scope);
	const graph = buildAttackSurfaceGraph({ target: targetUrl.toString(), endpoints: [buildSeedEndpoint(targetUrl.toString())] });

	if (templatePath?.trim()) {
		deps.onStageStart?.("Verify");
		const res = await runNucleiScan(targetUrl.toString(), { templatePath: templatePath.trim(), timeoutMs: config.scannerTimeoutMs ?? 120_000, headers: config.headers, cookies: config.cookies, runCmd: withCommandLogging(deps.runCmd ?? runSubprocess, log, "Verify"), log: log.bind(undefined, "Verify") });
		const filtered = await filterVerificationFindings(res.findings, { scope: config.scope, timeoutMs: config.timeoutMs, fetchFn: deps.fetchFn }, log.bind(undefined, "Verify"));
		deps.onStageComplete?.("Verify", `findings=${res.findings.length}`);
		return { graph, findings: filtered.findings, warnings: [...res.warnings, ...filtered.warnings] };
	}

	deps.onStageStart?.("Verify");
	const startMs = performance.now();
	const checked = await runVerifyStageChecks(config, graph, buildHeadersWithCookies(config), deps, log);
	log("Verify", `Verification completed: probes=${checked.probesExecuted}, findings=${checked.findings.length}`, performance.now() - startMs);
	deps.onStageComplete?.("Verify", `probes=${checked.probesExecuted}, findings=${checked.findings.length}`);
	return { graph: checked.graph, findings: checked.findings, warnings: checked.warnings };
}
