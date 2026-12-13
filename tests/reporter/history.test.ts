import {
	mkdir,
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
	buildHistoryRunId,
	compareReportRuns,
	diffScanReports,
	listHistoryRuns,
	renderHistoryList,
	renderReportDiff,
	resolveReportDir,
	writeScanReports,
} from "@/reporter/index.ts";
import {
	type VulnerabilityFinding,
} from "@/types/index.ts";



const TEMP_DIR = join(tmpdir(), `difflux-history-test-${Date.now()}`);

const BASE_METRICS: ScanMetrics = {
	target: "http://192.168.56.114/",
	mode: "deterministic",
	probePolicyBypassed: false,
	startedAt: "2026-12-12T00:00:00.000Z",
	finishedAt: "2026-12-12T00:00:02.000Z",
	totalDurationMs: 2_000,
	stages: [],
	hypothesesProposed: 0,
	probesExecuted: 5,
	llmUsage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
	counts: { confirmed: 1, suspected: 1, falsePositivesFiltered: 0, compiledTemplates: 0 },
};

function makeFinding(overrides: Partial<VulnerabilityFinding> & { id: string; title: string }): VulnerabilityFinding {
	return {
		severity: "medium",
		status: "Confirmed",
		category: "xss",
		endpointUrl: "http://192.168.56.114/secret",
		parameter: "s",
		description: "Sample finding",
		source: "heuristic",
		detectedAt: "2026-12-12T00:00:01.000Z",
		...overrides,
	};
}



afterAll(async () => {
	await rm(TEMP_DIR, { recursive: true, force: true });
});



describe("report history archiving, listing, and diffing", () => {
	it("builds sanitized run IDs and resolves report directories accurately", () => {
		const date = new Date(2026, 11, 12, 5, 30, 9);
		expect(buildHistoryRunId("http://192.168.56.114/", date)).toBe("192.168.56.114_20261212-053009");
		expect(buildHistoryRunId("192.168.56.0/24", date)).toBe("192.168.56.0_24_20261212-053009");
		expect(buildHistoryRunId("///", date)).toBe("target_20261212-053009");

		expect(resolveReportDir("./out")).toBe("./out");
		expect(resolveReportDir("./out", "latest")).toBe("./out");
		expect(resolveReportDir("./out", "./custom/dir")).toBe("./custom/dir");
		expect(resolveReportDir("./out", "192.168.56.114_20261212-053009")).toBe(join("./out", "history", "192.168.56.114_20261212-053009"));
	});

	it("archives runs into history/, lists valid entries, skips corrupt entries, and diffs two runs", async () => {
		expect(await listHistoryRuns(join(TEMP_DIR, "non-existent"))).toEqual([]);
		expect(renderHistoryList([], { noColor: true })).toContain("No archived scan runs found");

		const prevGraph = buildAttackSurfaceGraph({
			target: "http://192.168.56.114/",
			endpoints: [
				{
					id: "ep1",
					url: "http://192.168.56.114/secret",
					method: "GET",
					path: "/secret",
					queryParams: ["s"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 5,
					tags: [],
					source: "katana",
				},
				{
					id: "ep2",
					url: "http://192.168.56.114/old",
					method: "GET",
					path: "/old",
					queryParams: [],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 1,
					tags: [],
					source: "ffuf",
				},
			],
		});
		const currGraph = buildAttackSurfaceGraph({
			target: "http://192.168.56.114/",
			endpoints: [
				prevGraph.endpoints[0]!,
				{
					id: "ep3",
					url: "http://192.168.56.114/new",
					method: "POST",
					path: "/new",
					queryParams: [],
					formFields: ["u"],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 6,
					tags: [],
					source: "katana",
				},
			],
		});

		const prevFindings: VulnerabilityFinding[] = [
			makeFinding({ id: "f1", title: "Old Bug", status: "Confirmed" }),
			makeFinding({ id: "f2", title: "Promoted Bug", status: "Suspected", severity: "low" }),
			makeFinding({ id: "fp", title: "Ignored FP", status: "FalsePositive" }),
		];
		const currFindings: VulnerabilityFinding[] = [
			makeFinding({ id: "f2", title: "Promoted Bug", status: "Confirmed", severity: "high" }),
			makeFinding({ id: "f3", title: "Brand New Bug", status: "Confirmed", severity: "high" }),
		];

		const run1Dir = join(TEMP_DIR, "history", "run_20261212-050000");
		await writeScanReports({ graph: prevGraph, findings: prevFindings, metrics: BASE_METRICS }, TEMP_DIR);
		await mkdir(run1Dir, { recursive: true });
		await Bun.write(join(run1Dir, "graph.json"), await Bun.file(join(TEMP_DIR, "graph.json")).text());
		await Bun.write(join(run1Dir, "report.json"), await Bun.file(join(TEMP_DIR, "report.json")).text());

		// Also create an empty dir and a corrupted dir in history/ to test resilience
		await mkdir(join(TEMP_DIR, "history", "empty-dir"), { recursive: true });
		await mkdir(join(TEMP_DIR, "history", "corrupt-dir"), { recursive: true });
		await Bun.write(join(TEMP_DIR, "history", "corrupt-dir", "report.json"), "{not-json");

		await writeScanReports({ graph: currGraph, findings: currFindings, metrics: { ...BASE_METRICS, counts: { confirmed: 2, suspected: 0, falsePositivesFiltered: 0, compiledTemplates: 0 } } }, TEMP_DIR);

		const runs = await listHistoryRuns(TEMP_DIR);
		expect(runs.length).toBeGreaterThanOrEqual(2);
		const table = renderHistoryList(runs, { noColor: true });
		expect(table).toContain("RUN ID");
		expect(table).toContain("run_20261212-050000");

		const diffText = await compareReportRuns(TEMP_DIR, "run_20261212-050000", undefined, { noColor: true });
		expect(diffText).toContain("Diff: run_20261212-050000 -> latest");
		expect(diffText).toContain("+ New");
		expect(diffText).toContain("Brand New Bug");
		expect(diffText).toContain("- Resolved");
		expect(diffText).toContain("Old Bug");
		expect(diffText).toContain("~ Changed");
		expect(diffText).toContain("Suspected/low -> Confirmed/high");
		expect(diffText).toContain("+ Endpoint POST http://192.168.56.114/new");
		expect(diffText).toContain("- Endpoint GET http://192.168.56.114/old");

		const directDiff = diffScanReports(
			{ graph: prevGraph, findings: prevFindings, warnings: [], confirmed: 1, suspected: 1, compiledTemplates: 0, reportPaths: [] },
			{ graph: currGraph, findings: currFindings, warnings: [], confirmed: 2, suspected: 0, compiledTemplates: 0, reportPaths: [] },
		);
		expect(renderReportDiff("a", "b", directDiff, { useColor: true })).toContain("Promoted Bug");
	});
});
