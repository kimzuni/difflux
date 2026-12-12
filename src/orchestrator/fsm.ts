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
	enrichGraphPageContext,
	writeAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	writeScanReports,
} from "@/reporter/index.ts";
import {
	buildNucleiHttpTargets,
	extractServiceMetadataFindings,
	mergeHttpxIntoGraph,
	runHttpxScan,
	runNucleiDastScan,
	runNucleiNetworkScan,
	runNucleiScan,
} from "@/scanners/index.ts";
import {
	type AttackSurfaceGraph,
	type ScanConfig,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	createDebugLogger,
	getErrorMessage,
	shouldUseColor,
} from "@/utils/index.ts";
import {
	assertInScope,
	assertValidScanCidr,
	type FetchLike,
	isCidrTargetInput,
	runHeuristicVerification,
} from "@/verifier/index.ts";

import {
	MetricsCollector,
	type PipelineStage,
	type ScanMetrics,
	writeMetricsJson,
} from "./metrics.ts";
import {
	discoverHttpBaseUrls,
	type ReconDependencies,
	runCidrReconStage,
	runReconStage,
} from "./recon.ts";
import {
	buildHeadersWithCookies,
	buildSeedEndpoint,
} from "./verify.ts";



const DEFAULT_SCANNER_TIMEOUT_MS = 120_000;
const DEFAULT_LLM_TIMEOUT_MS = 120_000;



/** Optional dependency overrides for testing or extending the FSM pipeline. */
export interface OrchestratorDependencies extends ReconDependencies {
	fetchFn?: FetchLike;
	llmFetchFn?: FetchLike;
	/** Optional pre-loaded `AttackSurfaceGraph` (`--use-cache`); skips `Recon` and `Graph` stages when set. */
	preloadedGraph?: AttackSurfaceGraph;
	onStageStart?: (stage: PipelineStage) => void;
	onStageComplete?: (stage: PipelineStage, summary: string) => void;
	onReport?: (ctx: { config: ScanConfig; graph: AttackSurfaceGraph; findings: VulnerabilityFinding[]; metrics: ScanMetrics }) => Promise<string[]>;
}

/** Aggregated output returned by `runScanPipeline`. */
export interface OrchestratorResult {
	graph: AttackSurfaceGraph;
	findings: VulnerabilityFinding[];
	compiledTemplates: string[];
	reportPaths: string[];
	metrics: ScanMetrics;
	metricsPath: string;
	warnings: string[];
}



function deduplicateFindings(findings: VulnerabilityFinding[]): VulnerabilityFinding[] {
	const seen = new Set<string>();
	const unique: VulnerabilityFinding[] = [];
	for (const finding of findings) {
		const key = `${finding.source}|${finding.category}|${finding.endpointUrl}|${finding.parameter ?? ""}|${finding.title}`;
		if (seen.has(key)) continue;
		seen.add(key);
		unique.push(finding);
	}
	return unique;
}

/** Runs the full `Recon -> Graph -> Scan -> Verify -> Compile -> Report` FSM pipeline for single URLs or `/24`–`/32` CIDRs. */
export async function runScanPipeline(_config: ScanConfig, deps: OrchestratorDependencies = {}): Promise<OrchestratorResult> {
	const config = { ..._config, scope: { ..._config.scope } };
	const rawCidr = config.targetCidr ?? (isCidrTargetInput(config.target) ? config.target : undefined);
	const parsedCidr = rawCidr ? assertValidScanCidr(rawCidr) : undefined;
	const targetCidr = parsedCidr?.cidr;
	const isSubnetRange = Boolean(parsedCidr && parsedCidr.prefix < 32);
	const targetUrl = targetCidr ? undefined : assertInScope(config.target, config.scope);
	const displayTarget = targetCidr ?? targetUrl!.toString();
	const mode = config.noAi || !config.llm ? "deterministic" : "ai-hybrid";
	const scannerTimeoutMs = config.scannerTimeoutMs ?? DEFAULT_SCANNER_TIMEOUT_MS;
	const llmTimeoutMs = config.llmTimeoutMs ?? DEFAULT_LLM_TIMEOUT_MS;
	const log = deps.debugLog ?? createDebugLogger(config.outputMode === "verbose", console.error, shouldUseColor({ noColor: config.noColor }));
	const collector = new MetricsCollector(config.target, mode);
	const warnings: string[] = [];
	const requestHeaders = buildHeadersWithCookies(config);

	const runStage = async <T>(stage: PipelineStage, fn: () => Promise<T>, summarize: (v: T) => string, skipStart = false): Promise<T> => {
		if (!skipStart) deps.onStageStart?.(stage);
		const value = await collector.timeStage(stage, fn);
		deps.onStageComplete?.(stage, summarize(value));
		return value;
	};

	let graph: AttackSurfaceGraph;
	if (deps.preloadedGraph) {
		graph = deps.preloadedGraph;
		collector.recordStage("Recon", 0, "skipped");
		deps.onStageComplete?.("Recon", "skipped (cached)");
		collector.recordStage("Graph", 0, "skipped");
		deps.onStageComplete?.("Graph", `skipped (cached: services=${graph.services.length}, endpoints=${graph.endpoints.length}, tech=${graph.technologies.length})`);
		log("Graph", `Reusing preloaded graph: services=${graph.services.length}, endpoints=${graph.endpoints.length}, technologies=[${graph.technologies.join(", ")}]`);
	} else {
		const recon = await runStage("Recon", async () => {
			const res = targetCidr
				? await runCidrReconStage(targetCidr, config, scannerTimeoutMs, {
						...deps,
						debugLog: log,
						onHostsStart: isSubnetRange ? deps.onHostsStart : undefined,
						onHostsDiscovered: isSubnetRange ? deps.onHostsDiscovered : undefined,
						onReconStart: isSubnetRange ? () => deps.onStageStart?.("Recon") : undefined,
					})
				: await runReconStage(targetUrl!, config, scannerTimeoutMs, { ...deps, debugLog: log });
			warnings.push(...res.warnings);
			return res;
		}, (res) => (targetCidr
			? `hosts=${res.activeHosts?.length ?? 0} (skipped=${res.skippedHosts?.length ?? 0}), services=${res.services.length}, endpoints=${res.endpoints.length}`
			: `services=${res.services.length}, endpoints=${res.endpoints.length}`), isSubnetRange);

		graph = await runStage("Graph", async () => {
			const endpoints = recon.endpoints.length > 0 || targetCidr ? recon.endpoints : [buildSeedEndpoint(targetUrl!.toString())];
			const built = buildAttackSurfaceGraph({ target: displayTarget, services: recon.services, endpoints });
			const baseHttp = targetCidr ? discoverHttpBaseUrls(undefined, built.services, config.scope) : [targetUrl!.toString()];
			const httpxRes = await runHttpxScan(buildNucleiHttpTargets(baseHttp, built.endpoints, undefined, config.scope), { scope: config.scope, timeoutMs: scannerTimeoutMs, headers: config.headers, cookies: config.cookies, whichFn: deps.whichFn, runCmd: deps.runCmd });
			warnings.push(...httpxRes.warnings);
			mergeHttpxIntoGraph(built, httpxRes.results);
			await enrichGraphPageContext(built, { scope: config.scope, timeoutMs: Math.min(config.timeoutMs, 5_000), headers: requestHeaders, fetchFn: deps.fetchFn });
			await writeAttackSurfaceGraph(built, config.outputDir);
			log("Graph", `Built: services=${built.services.length}, endpoints=${built.endpoints.length}, technologies=[${built.technologies.join(", ")}]`);
			return built;
		}, (built) => `services=${built.services.length}, endpoints=${built.endpoints.length}, tech=${built.technologies.length}`);
	}

	const nucleiFindings = await runStage("Scan", async () => {
		const collected: VulnerabilityFinding[] = [];
		const baseHttpTargets = targetCidr ? discoverHttpBaseUrls(undefined, graph.services, config.scope) : [targetUrl!.toString()];
		const httpTargets = buildNucleiHttpTargets(baseHttpTargets, graph.endpoints, undefined, config.scope);
		if (httpTargets.length > 0) {
			log("Scan", `Running nuclei against ${httpTargets.length} HTTP target(s) (scannerTimeout=${scannerTimeoutMs}ms)`);
			const res = await runNucleiScan(httpTargets, { timeoutMs: scannerTimeoutMs, technologies: graph.technologies, services: graph.services, headers: config.headers, cookies: config.cookies, runCmd: deps.runCmd });
			warnings.push(...res.warnings);
			collected.push(...res.findings);
			log("Scan", `Completed HTTP scan: targets=${httpTargets.length}, findings=${res.findings.length}, tags=[${res.tags.join(", ")}]`);
		}
		const netRes = await runNucleiNetworkScan(graph.services, { timeoutMs: scannerTimeoutMs, runCmd: deps.runCmd });
		warnings.push(...netRes.warnings);
		if (netRes.findings.length > 0) log("Scan", `Completed network/ssl scan: findings=${netRes.findings.length}`);
		const dastRes = await runNucleiDastScan(graph.endpoints, { timeoutMs: scannerTimeoutMs, headers: config.headers, cookies: config.cookies, runCmd: deps.runCmd });
		warnings.push(...dastRes.warnings);
		if (dastRes.findings.length > 0) log("Scan", `Completed DAST parameter scan: findings=${dastRes.findings.length}`);
		return deduplicateFindings([...collected, ...netRes.findings, ...dastRes.findings, ...extractServiceMetadataFindings(graph.services)]);
	}, (findings) => `findings=${findings.length}`);

	const allFindings = await runStage("Verify", async () => {
		if (graph.endpoints.length === 0) return deduplicateFindings(nucleiFindings);
		const collected: VulnerabilityFinding[] = [];
		log("Verify", `Running deterministic heuristics across ${graph.endpoints.length} endpoint(s) (timeout=${config.timeoutMs}ms)`);
		const heuristicRes = await runHeuristicVerification(graph, {
			scope: config.scope,
			concurrency: config.concurrency,
			timeoutMs: config.timeoutMs,
			headers: requestHeaders,
			fetchFn: deps.fetchFn,
		});
		collector.addProbes(heuristicRes.probesExecuted);
		warnings.push(...heuristicRes.warnings);
		collected.push(...heuristicRes.findings);
		log("Verify", `Heuristics completed: probes=${heuristicRes.probesExecuted}, findings=${heuristicRes.findings.length}`);

		if (mode === "ai-hybrid" && config.llm) {
			log("Verify", `Requesting LLM plan (model=${config.llm.model}, baseUrl=${config.llm.baseUrl}, llmTimeout=${llmTimeoutMs}ms)`);
			const aiRes = await runAiPlanner(graph, {
				scope: config.scope,
				llm: config.llm,
				timeoutMs: config.timeoutMs,
				llmTimeoutMs,
				headers: requestHeaders,
				fetchFn: deps.fetchFn,
				llmFetchFn: deps.llmFetchFn,
			});
			graph = aiRes.updatedGraph;
			collector.addHypothesesProposed(aiRes.hypothesesProposed);
			collector.addProbes(aiRes.probesExecuted);
			collector.addLlmUsage(aiRes.usage);
			warnings.push(...aiRes.warnings);
			collected.push(...aiRes.findings);
			log("Verify", `LLM planner completed: hypotheses=${aiRes.hypothesesProposed}, probes=${aiRes.probesExecuted}, findings=${aiRes.findings.length}, tokens=${aiRes.usage.totalTokens}, fallback=${aiRes.fallbackUsed}`);
		}
		return deduplicateFindings([...nucleiFindings, ...collected]);
	}, (findings) => `confirmed=${findings.filter((f) => f.status === "Confirmed").length}, suspected=${findings.filter((f) => f.status === "Suspected").length}`);

	const templatesDir = join(config.outputDir, "templates");
	const compiledTemplates = await runStage("Compile", async () => {
		const compiled: string[] = [];
		for (const finding of allFindings) {
			if (finding.status !== "Confirmed" || !finding.evidence) continue;
			try {
				const written = await writeAndValidateNucleiTemplate(finding, templatesDir, { timeoutMs: config.timeoutMs, runCmd: deps.runCmd });
				finding.nucleiTemplatePath = written.filePath;
				compiled.push(written.filePath);
				warnings.push(...written.validation.warnings);
				log("Compile", `Compiled ${written.filePath} (valid=${written.validation.valid})`);
			} catch (error) {
				warnings.push(`Template compilation failed for ${finding.id}: ${getErrorMessage(error)}`);
			}
		}
		return compiled;
	}, (compiled) => `templates=${compiled.length}`);

	const reportStartMs = performance.now();
	collector.recordStage("Report", Math.max(0, performance.now() - reportStartMs), "ok");
	const metrics = collector.finalize(allFindings, compiledTemplates.length);
	const reportPaths: string[] = [];
	const metricsPath = await writeMetricsJson(metrics, config.outputDir);
	if (deps.onReport) {
		reportPaths.push(...await deps.onReport({ config, graph, findings: allFindings, metrics }));
	} else {
		const w = await writeScanReports({ graph, findings: allFindings, metrics, warnings }, config.outputDir);
		reportPaths.push(w.markdownPath, w.jsonPath);
	}
	log("Report", `Wrote ${[...reportPaths, metricsPath].join(", ")}`);
	return { graph, findings: allFindings, compiledTemplates, reportPaths, metrics, metricsPath, warnings };
}
