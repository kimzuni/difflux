import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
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
	hasHeaderCaseInsensitive,
	shouldUseColor,
	type SubprocessRunner,
} from "@/utils/index.ts";
import {
	assertInScope,
	type FetchLike,
	runHeuristicVerification,
} from "@/verifier/index.ts";

import {
	type PipelineStage,
} from "./metrics.ts";



/** Optional dependency overrides for `runVerifyPipeline`. */
export interface VerifyPipelineDependencies {
	runCmd?: SubprocessRunner;
	fetchFn?: FetchLike;
	debugLog?: DebugLogger;
	/** Optional callback invoked when the verification stage begins. */
	onStageStart?: (stage: PipelineStage) => void;
	/** Optional callback invoked when the verification stage finishes. */
	onStageComplete?: (stage: PipelineStage, summary: string) => void;
}

/** Result returned by `runVerifyPipeline`. */
export interface VerifyPipelineResult {
	graph: AttackSurfaceGraph;
	findings: VulnerabilityFinding[];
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

/** Runs targeted verification for `difflux verify` using either a specific Nuclei template or deterministic heuristics. */
export async function runVerifyPipeline(
	config: ScanConfig,
	templatePath?: string,
	deps: VerifyPipelineDependencies = {},
): Promise<VerifyPipelineResult> {
	const targetUrl = assertInScope(config.target, config.scope);
	const log = deps.debugLog ?? createDebugLogger(
		config.outputMode === "verbose",
		console.error,
		shouldUseColor({ noColor: config.noColor }),
	);
	const graph = buildAttackSurfaceGraph({
		target: targetUrl.toString(),
		endpoints: [buildSeedEndpoint(targetUrl.toString())],
	});

	if (templatePath?.trim()) {
		deps.onStageStart?.("Verify");
		log("Verify", `Running nuclei template ${templatePath.trim()} against ${targetUrl.toString()}`);
		const res = await runNucleiScan(targetUrl.toString(), {
			templatePath: templatePath.trim(),
			timeoutMs: config.scannerTimeoutMs ?? 120_000,
			headers: config.headers,
			cookies: config.cookies,
			runCmd: deps.runCmd,
		});
		log("Verify", `Nuclei template completed: findings=${res.findings.length}`);
		deps.onStageComplete?.("Verify", `findings=${res.findings.length}`);
		return { graph, findings: res.findings, warnings: res.warnings };
	}

	deps.onStageStart?.("Verify");
	log("Verify", `Running deterministic heuristics against ${targetUrl.toString()}`);
	const res = await runHeuristicVerification(graph, {
		scope: config.scope,
		concurrency: config.concurrency,
		timeoutMs: config.timeoutMs,
		headers: buildHeadersWithCookies(config),
		fetchFn: deps.fetchFn,
	});
	log("Verify", `Heuristics completed: probes=${res.probesExecuted}, findings=${res.findings.length}`);
	deps.onStageComplete?.("Verify", `probes=${res.probesExecuted}, findings=${res.findings.length}`);
	return { graph, findings: res.findings, warnings: res.warnings };
}
