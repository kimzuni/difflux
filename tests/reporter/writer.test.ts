import {
	rm,
} from "node:fs/promises";
import {
	tmpdir,
} from "node:os";
import {
	join,
} from "node:path";

import {
	afterAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	type ScanMetrics,
} from "@/orchestrator/index.ts";
import {
	loadScanReport,
	writeScanReports,
} from "@/reporter/index.ts";
import {
	type VulnerabilityFinding,
} from "@/types/index.ts";



const TEMP_DIR = join(tmpdir(), `difflux-reporter-writer-test-${Date.now()}`);

const SAMPLE_METRICS: ScanMetrics = {
	target: "http://app.local:8080",
	mode: "deterministic",
	startedAt: "2026-12-11T00:00:00.000Z",
	finishedAt: "2026-12-11T00:00:01.000Z",
	totalDurationMs: 1000,
	stages: [],
	hypothesesProposed: 0,
	probesExecuted: 2,
	llmUsage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
	counts: { confirmed: 1, suspected: 0, falsePositivesFiltered: 1, compiledTemplates: 1 },
};

const SAMPLE_FINDINGS: VulnerabilityFinding[] = [
	{
		id: "f-1",
		title: "Server Header Disclosure",
		severity: "low",
		status: "Confirmed",
		category: "misconfig",
		endpointUrl: "http://app.local:8080/",
		description: "Server banner discloses nginx version.",
		source: "nuclei",
		detectedAt: "2026-12-11T00:00:01.000Z",
	},
];



afterAll(async () => {
	await rm(TEMP_DIR, { recursive: true, force: true });
});



describe("writeScanReports", () => {
	it("writes both report.md and report.json to outputDir", async () => {
		const graph = buildAttackSurfaceGraph({ target: "http://app.local:8080" });
		const written = await writeScanReports(
			{ graph, findings: SAMPLE_FINDINGS, metrics: SAMPLE_METRICS },
			TEMP_DIR,
		);

		expect(await Bun.file(written.markdownPath).exists()).toBe(true);
		expect(await Bun.file(written.jsonPath).exists()).toBe(true);

		const json = await Bun.file(written.jsonPath).json() as {
			target: string;
			summary: { confirmed: number; compiledTemplates: number };
			findings: VulnerabilityFinding[];
		};
		expect(json.target).toBe("http://app.local:8080");
		expect(json.summary.confirmed).toBe(1);
		expect(json.summary.compiledTemplates).toBe(1);
		expect(json.findings).toHaveLength(1);

		const loaded = await loadScanReport(TEMP_DIR);
		expect(loaded.graph.target).toBe("http://app.local:8080");
		expect(loaded.findings).toHaveLength(1);
		expect(loaded.confirmed).toBe(1);
		expect(loaded.suspected).toBe(0);
		expect(loaded.compiledTemplates).toBe(1);

		const fallbackDir = join(TEMP_DIR, "no-summary");
		await writeScanReports({ graph, findings: SAMPLE_FINDINGS, metrics: SAMPLE_METRICS }, fallbackDir);
		await Bun.write(join(fallbackDir, "report.json"), JSON.stringify({ findings: SAMPLE_FINDINGS }));
		const loadedFallback = await loadScanReport(fallbackDir);
		expect(loadedFallback.confirmed).toBe(1);
		expect(loadedFallback.suspected).toBe(0);
		expect(loadedFallback.compiledTemplates).toBe(0);

		const missingReportDir = join(TEMP_DIR, "missing-report");
		await writeScanReports({ graph, findings: [], metrics: SAMPLE_METRICS }, missingReportDir);
		await rm(join(missingReportDir, "report.json"));
		let missingErr: unknown;
		try {
			await loadScanReport(missingReportDir);
		} catch (error) {
			missingErr = error;
		}
		expect((missingErr as Error).message).toContain("Report file not found");

		await Bun.write(join(missingReportDir, "report.json"), "{bad json");
		let badJsonErr: unknown;
		try {
			await loadScanReport(missingReportDir);
		} catch (error) {
			badJsonErr = error;
		}
		expect((badJsonErr as Error).message).toContain("Invalid report JSON");

		await Bun.write(join(missingReportDir, "report.json"), JSON.stringify({ findings: "not-array" }));
		let badSchemaErr: unknown;
		try {
			await loadScanReport(missingReportDir);
		} catch (error) {
			badSchemaErr = error;
		}
		expect((badSchemaErr as Error).message).toContain("Invalid report.json schema");
	});
});
