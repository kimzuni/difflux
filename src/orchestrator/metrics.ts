import {
	mkdir,
} from "node:fs/promises";
import {
	join,
} from "node:path";

import {
	type LLMTokenUsage,
} from "@/ai/index.ts";
import {
	type VulnerabilityFinding,
} from "@/types/index.ts";



/** Ordered stages of the `difflux` scan state machine. */
export type PipelineStage = "Recon" | "Graph" | "Scan" | "Verify" | "Compile" | "Report";

/** Duration and completion status for a single pipeline stage. */
export interface StageTiming {
	stage: PipelineStage;
	durationMs: number;
	status: "ok" | "skipped" | "warn";
}

/** Structured scan telemetry written to `metrics.json` for A/B benchmarking. */
export interface ScanMetrics {
	target: string;
	mode: "deterministic" | "ai-hybrid";
	/** Whether the probe policy gate was bypassed for this run (`--no-probe-policy`). */
	probePolicyBypassed: boolean;
	startedAt: string;
	finishedAt: string;
	totalDurationMs: number;
	stages: StageTiming[];
	hypothesesProposed: number;
	probesExecuted: number;
	llmUsage: LLMTokenUsage;
	counts: {
		confirmed: number;
		suspected: number;
		falsePositivesFiltered: number;
		compiledTemplates: number;
	};
}



/** Collects per-stage timings, probe counts, LLM token usage, and verification tallies. */
export class MetricsCollector {
	private readonly target: string;
	private readonly mode: "deterministic" | "ai-hybrid";
	private readonly probePolicyBypassed: boolean;
	private readonly startedAt: string;
	private readonly startedMs: number;
	private readonly stages: StageTiming[] = [];
	private hypothesesProposed = 0;
	private probesExecuted = 0;
	private llmUsage: LLMTokenUsage = { promptTokens: 0, completionTokens: 0, totalTokens: 0 };

	constructor(target: string, mode: "deterministic" | "ai-hybrid", probePolicyBypassed = false) {
		this.target = target;
		this.mode = mode;
		this.probePolicyBypassed = probePolicyBypassed;
		this.startedAt = new Date().toISOString();
		this.startedMs = performance.now();
	}

	/** Times an async pipeline stage and records its duration and status. */
	async timeStage<T>(stage: PipelineStage, fn: () => Promise<T>): Promise<T> {
		const t0 = performance.now();
		try {
			const result = await fn();
			this.stages.push({
				stage,
				durationMs: Math.round((performance.now() - t0) * 100) / 100,
				status: "ok",
			});
			return result;
		} catch (error) {
			this.stages.push({
				stage,
				durationMs: Math.round((performance.now() - t0) * 100) / 100,
				status: "warn",
			});
			throw error;
		}
	}

	/** Records a completed stage entry with an explicit duration and status. */
	recordStage(stage: PipelineStage, durationMs: number, status: StageTiming["status"] = "ok"): void {
		this.stages.push({ stage, durationMs: Math.round(durationMs * 100) / 100, status });
	}

	/** Records a skipped stage with zero elapsed duration. */
	recordSkipped(stage: PipelineStage): void {
		this.stages.push({ stage, durationMs: 0, status: "skipped" });
	}

	/** Adds LLM-proposed hypothesis count to the running total. */
	addHypothesesProposed(count: number): void {
		this.hypothesesProposed += count;
	}

	/** Adds executed differential probe count to the running total. */
	addProbes(count: number): void {
		this.probesExecuted += count;
	}

	/** Accumulates LLM prompt/completion/total token usage. */
	addLlmUsage(usage: LLMTokenUsage): void {
		this.llmUsage = {
			promptTokens: this.llmUsage.promptTokens + usage.promptTokens,
			completionTokens: this.llmUsage.completionTokens + usage.completionTokens,
			totalTokens: this.llmUsage.totalTokens + usage.totalTokens,
		};
	}

	/** Produces the finalized `ScanMetrics` snapshot. */
	finalize(findings: VulnerabilityFinding[], compiledTemplates: number): ScanMetrics {
		const confirmed = findings.filter((f) => f.status === "Confirmed").length;
		const suspected = findings.filter((f) => f.status === "Suspected").length;
		const verifiedNonFp = findings.filter((f) => (f.source === "heuristic" || f.source === "ai-chain") && f.status !== "FalsePositive").length;
		const toolFalsePositives = findings.filter((f) => f.source === "nuclei" && f.status === "FalsePositive").length;
		const falsePositivesFiltered = Math.max(0, this.probesExecuted - verifiedNonFp) + toolFalsePositives;

		return {
			target: this.target,
			mode: this.mode,
			probePolicyBypassed: this.probePolicyBypassed,
			startedAt: this.startedAt,
			finishedAt: new Date().toISOString(),
			totalDurationMs: Math.round((performance.now() - this.startedMs) * 100) / 100,
			stages: [...this.stages],
			hypothesesProposed: this.hypothesesProposed,
			probesExecuted: this.probesExecuted,
			llmUsage: { ...this.llmUsage },
			counts: {
				confirmed,
				suspected,
				falsePositivesFiltered,
				compiledTemplates,
			},
		};
	}
}

/** Writes `metrics` as formatted JSON to `<outputDir>/metrics.json` and returns the file path. */
export async function writeMetricsJson(metrics: ScanMetrics, outputDir: string): Promise<string> {
	await mkdir(outputDir, { recursive: true });
	const filePath = join(outputDir, "metrics.json");
	await Bun.write(filePath, `${JSON.stringify(metrics, null, "\t")}\n`);
	return filePath;
}
