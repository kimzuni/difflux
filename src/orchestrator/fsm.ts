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
	type FetchLike,
	runHeuristicVerification,
} from "@/verifier/index.ts";

import {
	MetricsCollector,
	type PipelineStage,
	type ScanMetrics,
	writeMetricsJson,
} from "./metrics.ts";
import {
	type ReconDependencies,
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
	/** Optional callback invoked as each pipeline stage begins. */
	onStageStart?: (stage: PipelineStage) => void;
	/** Optional callback invoked as each pipeline stage finishes. */
	onStageComplete?: (stage: PipelineStage, summary: string) => void;
	/** Optional callback invoked during the `Report` stage to write Markdown/JSON reports. */
	onReport?: (ctx: {
		config: ScanConfig;
		graph: AttackSurfaceGraph;
		findings: VulnerabilityFinding[];
		metrics: ScanMetrics;
	}) => Promise<string[]>;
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

/**
 * Runs the full `Recon -> Graph -> Scan -> Verify -> Compile -> Report` FSM pipeline for `config`.
 * Enforces `assertInScope` before starting and degrades gracefully with warnings if individual stages fail.
 */
export async function runScanPipeline(
	config: ScanConfig,
	deps: OrchestratorDependencies = {},
): Promise<OrchestratorResult> {
	const targetUrl = assertInScope(config.target, config.scope);
	const mode = config.noAi || !config.llm ? "deterministic" : "ai-hybrid";
	const scannerTimeoutMs = config.scannerTimeoutMs ?? DEFAULT_SCANNER_TIMEOUT_MS;
	const llmTimeoutMs = config.llmTimeoutMs ?? DEFAULT_LLM_TIMEOUT_MS;
	const log = deps.debugLog ?? createDebugLogger(config.outputMode === "verbose", console.error, shouldUseColor({ noColor: config.noColor }));
	const collector = new MetricsCollector(config.target, mode);
	const warnings: string[] = [];
	const requestHeaders = buildHeadersWithCookies(config);

	const runStage = async <T>(stage: PipelineStage, fn: () => Promise<T>, summarize: (v: T) => string): Promise<T> => {
		deps.onStageStart?.(stage);
		const value = await collector.timeStage(stage, fn);
		deps.onStageComplete?.(stage, summarize(value));
		return value;
	};

	const recon = await runStage("Recon", async () => {
		const res = await runReconStage(targetUrl, config, scannerTimeoutMs, { ...deps, debugLog: log });
		warnings.push(...res.warnings);
		return { services: res.services, endpoints: res.endpoints };
	}, (res) => `services=${res.services.length}, endpoints=${res.endpoints.length}`);

	let graph = await runStage("Graph", () => {
		const endpoints = recon.endpoints.length > 0 ? recon.endpoints : [buildSeedEndpoint(targetUrl.toString())];
		const built = buildAttackSurfaceGraph({ target: targetUrl.toString(), services: recon.services, endpoints });
		log("Graph", `Built: services=${built.services.length}, endpoints=${built.endpoints.length}, technologies=[${built.technologies.join(", ")}]`);
		return Promise.resolve(built);
	}, (built) => `services=${built.services.length}, endpoints=${built.endpoints.length}, tech=${built.technologies.length}`);

	const nucleiFindings = await runStage("Scan", async () => {
		log("Scan", `Running nuclei against ${targetUrl.toString()} (scannerTimeout=${scannerTimeoutMs}ms)`);
		const res = await runNucleiScan(targetUrl.toString(), {
			timeoutMs: scannerTimeoutMs,
			technologies: graph.technologies,
			services: graph.services,
			headers: config.headers,
			cookies: config.cookies,
			runCmd: deps.runCmd,
		});
		warnings.push(...res.warnings);
		log("Scan", `Completed HTTP scan: findings=${res.findings.length}, tags=[${res.tags.join(", ")}]`);

		const netRes = await runNucleiNetworkScan(graph.services, {
			timeoutMs: scannerTimeoutMs,
			runCmd: deps.runCmd,
		});
		warnings.push(...netRes.warnings);
		if (netRes.findings.length > 0) {
			log("Scan", `Completed network/ssl scan: findings=${netRes.findings.length}`);
		}
		return [...res.findings, ...netRes.findings];
	}, (findings) => `findings=${findings.length}`);

	const allFindings = await runStage("Verify", async () => {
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
			log(
				"Verify",
				`LLM planner completed: hypotheses=${aiRes.hypothesesProposed}, probes=${aiRes.probesExecuted}, `
				+ `findings=${aiRes.findings.length}, tokens=${aiRes.usage.totalTokens}, fallback=${aiRes.fallbackUsed}`,
			);
		}
		return deduplicateFindings([...nucleiFindings, ...collected]);
	}, (findings) => {
		const confirmed = findings.filter((f) => f.status === "Confirmed").length;
		const suspected = findings.filter((f) => f.status === "Suspected").length;
		return `confirmed=${confirmed}, suspected=${suspected}`;
	});

	const templatesDir = join(config.outputDir, "templates");
	const compiledTemplates = await runStage("Compile", async () => {
		const compiled: string[] = [];
		for (const finding of allFindings) {
			if (finding.status !== "Confirmed" || !finding.evidence) continue;
			try {
				const written = await writeAndValidateNucleiTemplate(finding, templatesDir, {
					timeoutMs: config.timeoutMs,
					runCmd: deps.runCmd,
				});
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
		const written = await writeScanReports({ graph, findings: allFindings, metrics, warnings }, config.outputDir);
		reportPaths.push(written.markdownPath, written.jsonPath);
	}
	log("Report", `Wrote ${[...reportPaths, metricsPath].join(", ")}`);

	return { graph, findings: allFindings, compiledTemplates, reportPaths, metrics, metricsPath, warnings };
}
