import {
	readdir,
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
	rerenderScanReport,
	writeScanReports,
} from "@/reporter/index.ts";
import {
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	captureFindingReproduction,
	summarizeVerificationEvidence,
	verifyDifferentialProbe,
} from "@/verifier/index.ts";



const TEMP_DIR = join(tmpdir(), `difflux-reporter-writer-test-${Date.now()}`);

const SAMPLE_METRICS: ScanMetrics = {
	target: "http://app.local:8080",
	mode: "deterministic",
	probePolicyBypassed: false,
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
	it("preserves request provenance, summaries, and review criteria in current and archived reports", async () => {
		const graph = buildAttackSurfaceGraph({ target: "https://app.test" });
		const request = { method: "GET" as const, url: "https://app.test/health", headers: {} };
		const snapshot = { status: 200, bodyLength: 2, latencyMs: 1, structureHash: "health", headers: {}, bodySnippet: "ok" };
		const finding: VulnerabilityFinding = {
			...SAMPLE_FINDINGS[0]!,
			status: "Suspected",
			evidence: {
				baselineRequest: request,
				baseline: snapshot,
				probeRequest: request,
				probeResponse: snapshot,
				diff: { statusDelta: 0, lengthDelta: 0, latencyDeltaMs: 0, structureHashChanged: false, reflectionMatched: false, matchedIndicators: [] },
				verdict: { status: "Suspected", reason: "Manual review required" },
				curlCommand: "curl https://app.test/health",
			},
		};
		finding.evidence = summarizeVerificationEvidence({ ...finding.evidence!, extracted: ["observed output"] });
		finding.reproduction = captureFindingReproduction(finding.evidence);
		const outputDir = join(TEMP_DIR, "evidence");
		const written = await writeScanReports({ graph, findings: [finding], metrics: SAMPLE_METRICS }, outputDir);
		for (const path of [outputDir, written.archiveDir]) {
			const loaded = await loadScanReport(path);
			expect(loaded.findings[0]?.evidence).toEqual(finding.evidence);
			expect(loaded.findings[0]?.reproduction).toEqual(finding.reproduction);
		}
	});

	it("renders differential evidence table, verdict, and copy-pasteable curl in report.md after a live benign probe", async () => {
		const target = "https://app.test";
		const scope = {
			rawTarget: target,
			allowedHosts: ["app.test"],
			allowedCidrs: [],
			allowedPorts: [443],
			allowSubdomains: false,
		};
		const canary = "dfx<b>probe</b>";
		const fetchFn = (input: string | URL | Request) => {
			const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
			const q = url.searchParams.get("q") ?? "";
			return Promise.resolve(new Response(`<html><body><p>Result: ${q}</p></body></html>`, {
				status: 200,
				headers: { "Content-Type": "text/html" },
			}));
		};

		const verification = await verifyDifferentialProbe({
			scope,
			baselineRequest: { method: "GET", url: `${target}/search?q=normal`, headers: {} },
			probeRequest: { method: "GET", url: `${target}/search?q=${encodeURIComponent(canary)}`, headers: {} },
			reflectionToken: canary,
			expectedIndicators: [canary],
			fetchFn,
		});
		expect(verification.status).toBe("Confirmed");

		const finding: VulnerabilityFinding = {
			id: "f-live-probe",
			title: "Unencoded Parameter Reflection (q)",
			severity: "medium",
			status: verification.status,
			category: "xss",
			endpointUrl: `${target}/search`,
			parameter: "q",
			description: verification.reason,
			source: "heuristic",
			evidence: verification.evidence,
			detectedAt: "2026-12-12T00:00:00.000Z",
		};
		const outputDir = join(TEMP_DIR, "live-probe-report");
		const written = await writeScanReports(
			{
				graph: buildAttackSurfaceGraph({ target }),
				findings: [finding],
				metrics: SAMPLE_METRICS,
			},
			outputDir,
		);

		const markdown = await Bun.file(written.markdownPath).text();
		expect(markdown).toContain("**Captured Evidence & Baseline Diff:**");
		expect(markdown).toContain(`- **Verdict**: \`Confirmed\` — ${verification.reason}`);
		expect(markdown).toContain(`| Request | \`GET ${target}/search?q=normal\` | \`GET ${target}/search?q=${encodeURIComponent(canary)}\` | — |`);
		expect(markdown).toContain("- **Reflection**: unencoded HTML-context characters reflected");
		expect(markdown).toContain("**Verification Criteria (오탐 판별 기준):**");
		expect(markdown).toContain("- **Pass**:");
		expect(markdown).toContain("- **Fail**:");
		expect(markdown).toContain("**Reproducible Command:**");
		expect(markdown).toContain("```bash\n" + verification.evidence.curlCommand + "\n```");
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
	it("rewrites report.md from saved metrics without archiving, and only lists report files that exist", async () => {
		const dir = join(TEMP_DIR, "rerender");
		const graph = buildAttackSurfaceGraph({ target: "http://app.local:8080", endpoints: [] });
		const written = await writeScanReports({ graph, findings: SAMPLE_FINDINGS, metrics: SAMPLE_METRICS }, dir);
		await rm(written.markdownPath);
		const historyBefore = await readdir(join(dir, "history"));

		const missing = await loadScanReport(dir);
		expect(missing.reportPaths).toEqual([join(dir, "report.json")]);
		expect(missing.metrics?.mode).toBe(SAMPLE_METRICS.mode);

		const rerendered = await rerenderScanReport(dir);
		expect(rerendered.reportPaths).toEqual([written.markdownPath, join(dir, "report.json")]);
		const markdown = await Bun.file(written.markdownPath).text();
		expect(markdown).toContain("# difflux Scan Report");
		expect(markdown).toContain(SAMPLE_FINDINGS[0]!.title);
		expect(await readdir(join(dir, "history"))).toEqual(historyBefore);

		const legacyDir = join(TEMP_DIR, "rerender-legacy");
		await writeScanReports({ graph, findings: SAMPLE_FINDINGS, metrics: SAMPLE_METRICS }, legacyDir);
		await rm(join(legacyDir, "report.md"));
		await Bun.write(join(legacyDir, "report.json"), JSON.stringify({ findings: SAMPLE_FINDINGS, metrics: { mode: "broken" } }));
		const legacy = await rerenderScanReport(legacyDir);
		expect(legacy.metrics).toBeUndefined();
		expect(legacy.reportPaths).toEqual([join(legacyDir, "report.json")]);
		expect(await Bun.file(join(legacyDir, "report.md")).exists()).toBe(false);
	});
});
