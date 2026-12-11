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
	runKatanaScan,
	runNmapScan,
	runNucleiScan,
} from "@/scanners/index.ts";
import {
	type AttackSurfaceGraph,
	type ScanConfig,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	createDebugLogger,
	type DebugLogger,
	getErrorMessage,
	type SubprocessRunner,
} from "@/utils/index.ts";
import {
	assertInScope,
	type FetchLike,
	runHeuristicVerification,
} from "@/verifier/index.ts";

import {
	MetricsCollector,
	type ScanMetrics,
	writeMetricsJson,
} from "./metrics.ts";
import {
	buildHeadersWithCookies,
	buildSeedEndpoint,
} from "./verify.ts";



/** Optional dependency overrides for testing or extending the FSM pipeline. */
export interface OrchestratorDependencies {
	runCmd?: SubprocessRunner;
	fetchFn?: FetchLike;
	llmFetchFn?: FetchLike;
	debugLog?: DebugLogger;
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

function runReconNmap(targetHost: string, config: ScanConfig, deps: OrchestratorDependencies) {
	const nmap = config.nmap;
	if (nmap?.mode === "skip") {
		return Promise.resolve({ services: [], warnings: [] });
	}
	if (nmap?.mode === "full") {
		return runNmapScan(targetHost, { timeoutMs: config.timeoutMs, ports: "-", runCmd: deps.runCmd });
	}
	if (nmap?.mode === "custom") {
		return runNmapScan(targetHost, { timeoutMs: config.timeoutMs, ports: nmap.ports, runCmd: deps.runCmd });
	}
	return runNmapScan(targetHost, {
		timeoutMs: config.timeoutMs,
		topPorts: nmap?.topPorts ?? 1_000,
		runCmd: deps.runCmd,
	});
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
	const log = deps.debugLog ?? createDebugLogger(config.debug);
	const collector = new MetricsCollector(config.target, mode);
	const warnings: string[] = [];
	const requestHeaders = buildHeadersWithCookies(config);

	// 1. Recon
	log("Recon", `Running nmap (mode=${config.nmap?.mode ?? "top-ports"}) and katana against ${targetUrl.toString()} (scannerTimeout=${config.timeoutMs}ms)`);
	const recon = await collector.timeStage("Recon", async () => {
		const [nmapRes, katanaRes] = await Promise.all([
			runReconNmap(targetUrl.hostname, config, deps),
			runKatanaScan(targetUrl.toString(), {
				timeoutMs: config.timeoutMs,
				headers: config.headers,
				cookies: config.cookies,
				runCmd: deps.runCmd,
			}),
		]);
		warnings.push(...nmapRes.warnings, ...katanaRes.warnings);
		return { services: nmapRes.services, endpoints: katanaRes.endpoints };
	});
	log("Recon", `Completed: services=${recon.services.length}, endpoints=${recon.endpoints.length}`);

	// 2. Graph
	let graph = await collector.timeStage("Graph", () => {
		const endpoints = recon.endpoints.length > 0 ? recon.endpoints : [buildSeedEndpoint(targetUrl.toString())];
		return Promise.resolve(
			buildAttackSurfaceGraph({
				target: targetUrl.toString(),
				services: recon.services,
				endpoints,
			}),
		);
	});
	log("Graph", `Built: services=${graph.services.length}, endpoints=${graph.endpoints.length}, technologies=[${graph.technologies.join(", ")}]`);

	// 3. Scan (targeted Nuclei)
	log("Scan", `Running nuclei against ${targetUrl.toString()} (scannerTimeout=${config.timeoutMs}ms)`);
	const nucleiFindings = await collector.timeStage("Scan", async () => {
		const res = await runNucleiScan(targetUrl.toString(), {
			timeoutMs: config.timeoutMs,
			technologies: graph.technologies,
			services: graph.services,
			headers: config.headers,
			cookies: config.cookies,
			runCmd: deps.runCmd,
		});
		warnings.push(...res.warnings);
		log("Scan", `Completed: findings=${res.findings.length}, tags=[${res.tags.join(", ")}]`);
		return res.findings;
	});

	// 4. Verify (Deterministic Heuristics + optional AI Chaining)
	const verifiedFindings = await collector.timeStage("Verify", async () => {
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
			log("Verify", `Requesting LLM plan (model=${config.llm.model}, baseUrl=${config.llm.baseUrl}, llmTimeout=${config.timeoutMs}ms)`);
			const aiRes = await runAiPlanner(graph, {
				scope: config.scope,
				llm: config.llm,
				timeoutMs: config.timeoutMs,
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

		return collected;
	});

	const allFindings = deduplicateFindings([...nucleiFindings, ...verifiedFindings]);

	// 5. Compile (Confirmed findings with VerificationEvidence -> Nuclei YAML)
	const compiledTemplates: string[] = [];
	const templatesDir = join(config.outputDir, "templates");
	await collector.timeStage("Compile", async () => {
		for (const finding of allFindings) {
			if (finding.status !== "Confirmed" || !finding.evidence) continue;
			try {
				const written = await writeAndValidateNucleiTemplate(finding, templatesDir, {
					timeoutMs: config.timeoutMs,
					runCmd: deps.runCmd,
				});
				finding.nucleiTemplatePath = written.filePath;
				compiledTemplates.push(written.filePath);
				warnings.push(...written.validation.warnings);
				log("Compile", `Compiled ${written.filePath} (valid=${written.validation.valid})`);
			} catch (error) {
				warnings.push(`Template compilation failed for ${finding.id}: ${getErrorMessage(error)}`);
			}
		}
	});

	// 6. Report & Metrics (single consistent ScanMetrics snapshot shared across metrics.json, report.md, report.json)
	const reportStartMs = performance.now();
	collector.recordStage("Report", Math.max(0, performance.now() - reportStartMs), "ok");
	const metrics = collector.finalize(allFindings, compiledTemplates.length);
	const reportPaths: string[] = [];
	const metricsPath = await writeMetricsJson(metrics, config.outputDir);
	if (deps.onReport) {
		const extraPaths = await deps.onReport({ config, graph, findings: allFindings, metrics });
		reportPaths.push(...extraPaths);
	} else {
		const written = await writeScanReports({ graph, findings: allFindings, metrics, warnings }, config.outputDir);
		reportPaths.push(written.markdownPath, written.jsonPath);
	}
	log("Report", `Wrote ${[...reportPaths, metricsPath].join(", ")}`);

	return {
		graph,
		findings: allFindings,
		compiledTemplates,
		reportPaths,
		metrics,
		metricsPath,
		warnings,
	};
}
