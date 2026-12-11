import {
	mkdir,
} from "node:fs/promises";
import {
	join,
} from "node:path";

import {
	writeAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	type ScanMetrics,
} from "@/orchestrator/index.ts";
import {
	type AttackSurfaceGraph,
	type VulnerabilityFinding,
} from "@/types/index.ts";

import {
	renderMarkdownReport,
} from "./markdown.ts";



/** Inputs required to render and persist `report.md` and `report.json`. */
export interface ReportInput {
	graph: AttackSurfaceGraph;
	findings: VulnerabilityFinding[];
	metrics: ScanMetrics;
	warnings?: string[];
}

/** Disk paths produced by `writeScanReports`. */
export interface WrittenReports {
	markdownPath: string;
	jsonPath: string;
	graphPath: string;
}



/** Writes `report.md`, `report.json`, and `graph.json` into `outputDir` and returns their paths. */
export async function writeScanReports(
	input: ReportInput,
	outputDir: string,
): Promise<WrittenReports> {
	await mkdir(outputDir, { recursive: true });

	const markdownPath = join(outputDir, "report.md");
	const jsonPath = join(outputDir, "report.json");

	const markdown = renderMarkdownReport(input);
	const jsonReport = {
		generatedAt: input.metrics.finishedAt,
		target: input.graph.target,
		mode: input.metrics.mode,
		metrics: input.metrics,
		summary: {
			services: input.graph.services.length,
			endpoints: input.graph.endpoints.length,
			technologies: input.graph.technologies,
			...input.metrics.counts,
		},
		findings: input.findings,
		warnings: input.warnings ?? [],
	};

	const [graphPath] = await Promise.all([
		writeAttackSurfaceGraph(input.graph, outputDir),
		Bun.write(markdownPath, markdown),
		Bun.write(jsonPath, `${JSON.stringify(jsonReport, null, "\t")}\n`),
	]);

	return { markdownPath, jsonPath, graphPath };
}
