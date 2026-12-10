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
	MetricsCollector,
	type ScanMetrics,
	writeMetricsJson,
} from "@/orchestrator/index.ts";



const TEMP_DIR = join(tmpdir(), `difflux-metrics-test-${Date.now()}`);



afterAll(async () => {
	await rm(TEMP_DIR, { recursive: true, force: true });
});



describe("MetricsCollector and writeMetricsJson", () => {
	it("records ok, skipped, explicit, and failed stage timings plus token/probe totals", async () => {
		const collector = new MetricsCollector("http://app.local", "ai-hybrid");
		await collector.timeStage("Recon", () => Promise.resolve("ok"));
		collector.recordSkipped("Scan");
		collector.recordStage("Report", 1.5, "ok");
		collector.addHypothesesProposed(3);
		collector.addProbes(5);
		collector.addLlmUsage({ promptTokens: 40, completionTokens: 20, totalTokens: 60 });

		let caught: unknown;
		try {
			await collector.timeStage("Compile", () => Promise.reject(new Error("boom")));
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(Error);

		const snap = collector.finalize([], 0);
		expect(snap.stages.find((s) => s.stage === "Recon")?.status).toBe("ok");
		expect(snap.stages.find((s) => s.stage === "Scan")?.status).toBe("skipped");
		expect(snap.stages.find((s) => s.stage === "Compile")?.status).toBe("warn");
		expect(snap.hypothesesProposed).toBe(3);
		expect(snap.probesExecuted).toBe(5);
		expect(snap.llmUsage.totalTokens).toBe(60);

		const path = await writeMetricsJson(snap, TEMP_DIR);
		const saved = await Bun.file(path).json() as ScanMetrics;
		expect(saved.target).toBe("http://app.local");
		expect(saved.llmUsage.totalTokens).toBe(60);
	});
});
