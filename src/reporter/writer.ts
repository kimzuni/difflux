import {
	mkdir,
} from "node:fs/promises";
import {
	join,
} from "node:path";

import {
	z,
} from "zod";

import {
	loadAttackSurfaceGraph,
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
	getErrorMessage,
	VulnerabilityFindingSchema,
} from "@/utils/index.ts";

import {
	buildHistoryRunId,
} from "./history.ts";
import {
	renderMarkdownReport,
} from "./markdown.ts";



const SavedReportSchema = z.object({
	findings: z.array(VulnerabilityFindingSchema),
	warnings: z.array(z.string()).default([]),
	summary: z.object({
		confirmed: z.number().int().nonnegative().optional(),
		suspected: z.number().int().nonnegative().optional(),
		compiledTemplates: z.number().int().nonnegative().optional(),
	}).optional(),
});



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
	archiveDir: string;
}



/** Loaded graph, findings, warnings, and summary counts read back from `<outputDir>` for `difflux report`. */
export interface LoadedScanReport {
	graph: AttackSurfaceGraph;
	findings: VulnerabilityFinding[];
	warnings: string[];
	confirmed: number;
	suspected: number;
	compiledTemplates: number;
	reportPaths: string[];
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
	const jsonText = `${JSON.stringify({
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
	}, null, "\t")}\n`;
	const archiveDir = join(outputDir, "history", buildHistoryRunId(input.graph.target));
	await mkdir(archiveDir, { recursive: true });

	const [graphPath] = await Promise.all([
		writeAttackSurfaceGraph(input.graph, outputDir),
		Bun.write(markdownPath, markdown),
		Bun.write(jsonPath, jsonText),
		writeAttackSurfaceGraph(input.graph, archiveDir),
		Bun.write(join(archiveDir, "report.md"), markdown),
		Bun.write(join(archiveDir, "report.json"), jsonText),
	]);

	return { markdownPath, jsonPath, graphPath, archiveDir };
}

/**
 * Loads saved `graph.json` and `report.json` from `outputDir` so `difflux report` can re-render the terminal tree.
 * @throws {Error} If `graph.json` or `report.json` is missing, malformed JSON, or fails schema validation.
 */
export async function loadScanReport(outputDir: string): Promise<LoadedScanReport> {
	const graphPath = join(outputDir, "graph.json");
	const jsonPath = join(outputDir, "report.json");
	const markdownPath = join(outputDir, "report.md");

	const graph = await loadAttackSurfaceGraph(graphPath);
	const reportFile = Bun.file(jsonPath);
	if (!(await reportFile.exists())) {
		throw new Error(`Report file not found: ${jsonPath}`);
	}

	let rawParsed: unknown;
	try {
		rawParsed = JSON.parse(await reportFile.text());
	} catch (error) {
		throw new Error(`Invalid report JSON: ${getErrorMessage(error)}`, { cause: error });
	}

	const validated = SavedReportSchema.safeParse(rawParsed);
	if (!validated.success) {
		const issue = validated.error.issues[0];
		throw new Error(`Invalid report.json schema: ${issue?.message ?? "validation failed"}`);
	}

	const { findings, warnings, summary } = validated.data;
	return {
		graph,
		findings,
		warnings,
		confirmed: summary?.confirmed ?? findings.filter((f) => f.status === "Confirmed").length,
		suspected: summary?.suspected ?? findings.filter((f) => f.status === "Suspected").length,
		compiledTemplates: summary?.compiledTemplates ?? 0,
		reportPaths: [markdownPath, jsonPath],
	};
}
