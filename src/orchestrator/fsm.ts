import {
	join,
} from "node:path";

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
	runSubprocess,
	shouldUseColor,
	withCommandLogging,
} from "@/utils/index.ts";
import {
	assertInScope,
	assertValidScanCidr,
	type FetchLike,
	isCidrTargetInput,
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
	runVerifyStageChecks,
} from "./verify.ts";



const DEFAULT_SCANNER_TIMEOUT_MS = 120_000;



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
	const log = deps.debugLog ?? createDebugLogger(config.outputMode === "verbose", console.error, shouldUseColor({ noColor: config.noColor }));
	const collector = new MetricsCollector(config.target, mode);
	const warnings: string[] = [];
	const requestHeaders = buildHeadersWithCookies(config);
	const loggedCmd = (stage: PipelineStage) => withCommandLogging(deps.runCmd ?? runSubprocess, log, stage);

	const runStage = async <T>(stage: PipelineStage, fn: () => Promise<T>, summarize: (v: T) => string, skipStart = false): Promise<T> => {
		if (!skipStart) deps.onStageStart?.(stage);
		const value = await collector.timeStage(stage, fn);
		deps.onStageComplete?.(stage, summarize(value));
		return value;
	};

	let graph: AttackSurfaceGraph;
	if (deps.preloadedGraph) {
		graph = deps.preloadedGraph;
		const graphSkip = `skipped (cached: services=${graph.services.length}, endpoints=${graph.endpoints.length}, tech=${graph.technologies.length})`;
		collector.recordStage("Recon", 0, "skipped");
		deps.onStageComplete?.("Recon", "skipped (cached)");
		log("Recon", "skipped nmap (cached)");
		log("Recon", "skipped ffuf (cached)");
		log("Recon", "skipped katana (cached)");
		collector.recordStage("Graph", 0, "skipped");
		deps.onStageComplete?.("Graph", graphSkip);
		log("Graph", graphSkip);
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
			const graphStartMs = performance.now();
			const endpoints = recon.endpoints.length > 0 || targetCidr ? recon.endpoints : [buildSeedEndpoint(targetUrl!.toString())];
			const built = buildAttackSurfaceGraph({ target: displayTarget, services: recon.services, endpoints });
			const baseHttp = targetCidr ? discoverHttpBaseUrls(undefined, built.services, config.scope) : [targetUrl!.toString()];
			const httpxTargets = buildNucleiHttpTargets(baseHttp, built.endpoints, undefined, config.scope);
			const httpxStartMs = performance.now();
			const httpxRes = await runHttpxScan(httpxTargets, { scope: config.scope, timeoutMs: scannerTimeoutMs, headers: config.headers, cookies: config.cookies, whichFn: deps.whichFn, runCmd: loggedCmd("Graph") });
			warnings.push(...httpxRes.warnings);
			if (httpxRes.skipped) log("Graph", "skipped httpx (binary not found)");
			else log("Graph", `httpx completed for ${httpxTargets.length} target(s): results=${httpxRes.results.length}, technologies=[${httpxRes.technologies.join(", ")}], warnings=${httpxRes.warnings.length}`, performance.now() - httpxStartMs);
			mergeHttpxIntoGraph(built, httpxRes.results);
			await enrichGraphPageContext(built, { scope: config.scope, timeoutMs: Math.min(config.timeoutMs, 5_000), headers: requestHeaders, fetchFn: deps.fetchFn });
			await writeAttackSurfaceGraph(built, config.outputDir);
			log("Graph", `Built: services=${built.services.length}, endpoints=${built.endpoints.length}, technologies=[${built.technologies.join(", ")}]`, performance.now() - graphStartMs);
			return built;
		}, (built) => `services=${built.services.length}, endpoints=${built.endpoints.length}, tech=${built.technologies.length}`);
	}

	const nucleiFindings = await runStage("Scan", async () => {
		const scanCmd = loggedCmd("Scan");
		const scanLog = log.bind(undefined, "Scan");
		const collected: VulnerabilityFinding[] = [];
		const baseHttpTargets = targetCidr ? discoverHttpBaseUrls(undefined, graph.services, config.scope) : [targetUrl!.toString()];
		const httpTargets = buildNucleiHttpTargets(baseHttpTargets, graph.endpoints, undefined, config.scope);
		if (httpTargets.length > 0) {
			const res = await runNucleiScan(httpTargets, { timeoutMs: scannerTimeoutMs, technologies: graph.technologies, services: graph.services, headers: config.headers, cookies: config.cookies, runCmd: scanCmd, log: scanLog });
			warnings.push(...res.warnings);
			collected.push(...res.findings);
		} else {
			log("Scan", "skipped nuclei HTTP scan (0 HTTP targets)");
		}
		const netRes = await runNucleiNetworkScan(graph.services, { timeoutMs: scannerTimeoutMs, runCmd: scanCmd, log: scanLog });
		warnings.push(...netRes.warnings);
		const dastRes = await runNucleiDastScan(graph.endpoints, { timeoutMs: scannerTimeoutMs, headers: config.headers, cookies: config.cookies, runCmd: scanCmd, log: scanLog });
		warnings.push(...dastRes.warnings);
		return deduplicateFindings([...collected, ...netRes.findings, ...dastRes.findings, ...extractServiceMetadataFindings(graph.services)]);
	}, (findings) => `findings=${findings.length}`);

	const allFindings = await runStage("Verify", async () => {
		if (graph.endpoints.length === 0) {
			log("Verify", "skipped (0 endpoints)");
			return deduplicateFindings(nucleiFindings);
		}
		const checked = await runVerifyStageChecks(config, graph, requestHeaders, deps, log, collector, nucleiFindings);
		graph = checked.graph;
		warnings.push(...checked.warnings);
		return deduplicateFindings(checked.findings);
	}, (findings) => `confirmed=${findings.filter((f) => f.status === "Confirmed").length}, suspected=${findings.filter((f) => f.status === "Suspected").length}`);

	const templatesDir = join(config.outputDir, "templates");
	const compiledTemplates = await runStage("Compile", async () => {
		const compiled: string[] = [];
		const compileCmd = loggedCmd("Compile");
		for (const finding of allFindings) {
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
	log("Report", `Wrote ${[...reportPaths, metricsPath].join(", ")}`, performance.now() - reportStartMs);
	return { graph, findings: allFindings, compiledTemplates, reportPaths, metrics, metricsPath, warnings };
}
