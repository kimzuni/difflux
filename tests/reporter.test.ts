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
	renderMarkdownReport,
	writeScanReports,
} from "@/reporter/index.ts";
import {
	type VulnerabilityFinding,
} from "@/types/index.ts";



const TEMP_DIR = join(tmpdir(), `difflux-reporter-test-${Date.now()}`);

const SAMPLE_METRICS: ScanMetrics = {
	target: "http://app.local:8080",
	mode: "ai-hybrid",
	startedAt: "2026-12-11T00:00:00.000Z",
	finishedAt: "2026-12-11T00:00:05.000Z",
	totalDurationMs: 5000,
	stages: [{ stage: "Recon", durationMs: 1000, status: "ok" }],
	hypothesesProposed: 2,
	probesExecuted: 12,
	llmUsage: { promptTokens: 200, completionTokens: 80, totalTokens: 280 },
	counts: {
		confirmed: 2,
		suspected: 0,
		falsePositivesFiltered: 10,
		compiledTemplates: 1,
	},
};

const SAMPLE_FINDINGS: VulnerabilityFinding[] = [
	{
		id: "f-low",
		title: "Server Header Disclosure",
		severity: "low",
		status: "Confirmed",
		category: "misconfig",
		endpointUrl: "http://app.local:8080/",
		description: "Server banner discloses nginx version.",
		source: "nuclei",
		detectedAt: "2026-12-11T00:00:02.000Z",
	},
	{
		id: "f-high",
		title: "SQL Syntax Error Disclosure",
		severity: "high",
		status: "Confirmed",
		category: "sqli",
		endpointUrl: "http://app.local:8080/items?id=1",
		parameter: "id",
		description: "Differential probe triggered database syntax error.",
		source: "heuristic",
		nucleiTemplatePath: "/tmp/templates/difflux-sqli-1.yaml",
		detectedAt: "2026-12-11T00:00:03.000Z",
		evidence: {
			baseline: {
				status: 200,
				bodyLength: 40,
				latencyMs: 10,
				structureHash: "h1",
				headers: {},
			},
			probeRequest: {
				method: "GET",
				url: "http://app.local:8080/items?id=1'",
				headers: {},
			},
			probeResponse: {
				status: 500,
				bodyLength: 120,
				latencyMs: 18,
				structureHash: "h2",
				headers: {},
			},
			diff: {
				statusDelta: 300,
				lengthDelta: 80,
				latencyDeltaMs: 8,
				structureHashChanged: true,
				reflectionMatched: false,
				matchedIndicators: ["sql syntax"],
			},
			curlCommand: "curl -sS -i 'http://app.local:8080/items?id=1'\\'''",
		},
	},
];



afterAll(async () => {
	await rm(TEMP_DIR, { recursive: true, force: true });
});



describe("Markdown and JSON report generator", () => {
	it("renders Markdown report sorted by severity with evidence, curl PoC, template path, and remediation", () => {
		const graph = buildAttackSurfaceGraph({
			target: "http://app.local:8080",
			services: [
				{
					host: "app.local",
					port: 8080,
					protocol: "tcp",
					service: "http",
					isHttp: true,
					scheme: "http",
					technologies: ["nginx"],
				},
			],
		});

		const md = renderMarkdownReport({
			graph,
			findings: SAMPLE_FINDINGS,
			metrics: SAMPLE_METRICS,
			warnings: ["katana timed out"],
		});

		expect(md).toContain("# difflux Scan Report");
		expect(md).toContain("| Confirmed Findings | 2 |");
		expect(md).toContain("| False Positives Filtered | 10 |");
		expect(md).toContain("```bash");
		expect(md).toContain("/tmp/templates/difflux-sqli-1.yaml");
		expect(md).toContain("parameterized queries");
		expect(md).toContain("## Warnings");
		// High severity finding must appear before low severity finding
		expect(md.indexOf("[HIGH]")).toBeLessThan(md.indexOf("[LOW]"));
	});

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
		expect(json.summary.confirmed).toBe(2);
		expect(json.summary.compiledTemplates).toBe(1);
		expect(json.findings).toHaveLength(2);
	});
});
