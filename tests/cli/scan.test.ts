import {
	join,
} from "node:path";

import {
	describe,
	expect,
	it,
	spyOn,
} from "bun:test";

import {
	buildTargetOutputDirs,
	parseCliArgs,
	runCli,
} from "@/cli/index.ts";
import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	type OrchestratorResult,
} from "@/orchestrator/index.ts";
import {
	type ScanConfig,
} from "@/types/index.ts";



function mockResult(config: ScanConfig, confirmed: number): OrchestratorResult {
	return {
		graph: buildAttackSurfaceGraph({ target: config.target }),
		findings: [],
		compiledTemplates: [`${config.outputDir}/templates/t.yaml`],
		reportPaths: [`${config.outputDir}/report.md`],
		metricsPath: `${config.outputDir}/metrics.json`,
		warnings: [],
		metrics: {
			target: config.target,
			mode: "deterministic",
			probePolicyBypassed: false,
			startedAt: "2026-12-12T00:00:00.000Z",
			finishedAt: "2026-12-12T00:00:01.000Z",
			totalDurationMs: 1_000,
			stages: [],
			hypothesesProposed: 0,
			probesExecuted: 0,
			counts: { confirmed, suspected: 1, falsePositivesFiltered: 0, compiledTemplates: 1 },
			llmUsage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
		},
	};
}



describe("multi-target scan", () => {
	it("parses repeatable --target values and deduplicates them", () => {
		const parsed = parseCliArgs(["scan", "--target", "1.1.1.1", "-t", "2.2.2.2", "--target", "192.168.0.0/24", "--target", "1.1.1.1"]);
		expect(parsed.targets).toEqual(["1.1.1.1", "2.2.2.2", "192.168.0.0/24"]);
		expect(parseCliArgs(["verify", "--target", "http://127.0.0.1"]).targets).toEqual(["http://127.0.0.1"]);
		expect(parseCliArgs(["doctor"]).targets).toEqual([]);
		expect(() => parseCliArgs(["scan", "--target", "1.1.1.1", "--target", "10.0.0.0/16"])).toThrow();
	});

	it("maps targets to unique per-target output directories", () => {
		expect(buildTargetOutputDirs("out", ["1.1.1.1", "http://1.1.1.1", "https://app.test:8443/x", "192.168.0.0/24", "///"])).toEqual([
			join("out", "1-1-1-1"),
			join("out", "1-1-1-1-2"),
			join("out", "app-test-8443-x"),
			join("out", "192-168-0-0-24"),
			join("out", "target"),
		]);
	});

	it("scans each target with its own scope and output dir, continues past failures, and aggregates totals", async () => {
		const logs: string[] = [];
		const errors: string[] = [];
		const logSpy = spyOn(console, "log").mockImplementation((...args: unknown[]) => logs.push(args.join(" ")));
		const errSpy = spyOn(console, "error").mockImplementation((...args: unknown[]) => errors.push(args.join(" ")));
		const configs: ScanConfig[] = [];
		try {
			const code = await runCli(["scan", "-t", "1.1.1.1", "-t", "2.2.2.2", "-t", "192.168.0.0/24", "-o", "out", "--no-ai", "--no-color", "-q"], {
				isTTY: false,
				writeOut: () => undefined,
				syncBundledWordlistFn: () => Promise.resolve(null),
				runScanFn: (config) => {
					configs.push(config);
					return config.target.includes("2.2.2.2") ? Promise.reject(new Error("nmap missing")) : Promise.resolve(mockResult(config, 2));
				},
			});
			expect(code).toBe(1);
			expect(configs.map((cfg) => [cfg.target, cfg.outputDir, cfg.targetCidr])).toEqual([
				["http://1.1.1.1", join("out", "1-1-1-1"), undefined],
				["http://2.2.2.2", join("out", "2-2-2-2"), undefined],
				["192.168.0.0/24", join("out", "192-168-0-0-24"), "192.168.0.0/24"],
			]);
			expect(configs[0]?.scope.allowedHosts).toEqual(["1.1.1.1"]);
			expect(configs[2]?.scope.allowedCidrs).toEqual(["192.168.0.0/24"]);
			expect(configs.map((cfg) => cfg.cache?.dir)).toEqual(Array.from({ length: 3 }, () => join("out", "cache")));
			expect(errors).toContain("[ERROR] 2.2.2.2: nmap missing");
			expect(logs.at(-1)).toBe(`[DONE] Targets=3 (failed=2.2.2.2), Confirmed=4, Suspected=2, Templates=2, Outputs=${join("out", "1-1-1-1")}, ${join("out", "2-2-2-2")}, ${join("out", "192-168-0-0-24")}`);

			logs.length = 0;
			const ok = await runCli(["scan", "-t", "1.1.1.1", "-t", "3.3.3.3", "--no-ai", "--no-color", "-q"], {
				isTTY: false,
				writeOut: () => undefined,
				syncBundledWordlistFn: () => Promise.resolve(null),
				runScanFn: (config) => Promise.resolve(mockResult(config, 0)),
			});
			expect(ok).toBe(0);
			expect(logs.at(-1)).toStartWith("[DONE] Targets=2, Confirmed=0");
		} finally {
			logSpy.mockRestore();
			errSpy.mockRestore();
		}
	});

	it("prints a one-line --no-probe-policy warning unless quiet and flags the scope", async () => {
		const logs: string[] = [];
		const logSpy = spyOn(console, "log").mockImplementation((...args: unknown[]) => logs.push(args.join(" ")));
		const configs: ScanConfig[] = [];
		const run = (extra: string[]) => runCli(["scan", "-t", "192.168.56.130", "--no-probe-policy", "--no-ai", "--no-color", ...extra], {
			isTTY: false,
			writeOut: () => undefined,
			syncBundledWordlistFn: () => Promise.resolve(null),
			runScanFn: (config) => {
				configs.push(config);
				return Promise.resolve(mockResult(config, 0));
			},
		});
		try {
			await run([]);
			expect(configs[0]?.scope.relaxPolicy).toBe(true);
			expect(logs.some((l) => l.includes("--no-probe-policy") && l.includes("DISABLED"))).toBe(true);

			logs.length = 0;
			await run(["-q"]);
			expect(logs.some((l) => l.includes("--no-probe-policy"))).toBe(false);
		} finally {
			logSpy.mockRestore();
		}
	});
});
