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
	describe,
	expect,
	it,
	spyOn,
} from "bun:test";

import {
	runCli,
} from "@/cli/index.ts";
import {
	buildAttackSurfaceGraph,
	writeAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	writeScanReports,
} from "@/reporter/index.ts";
import {
	type OrchestratorResult,
	type VerifyPipelineResult,
} from "@/orchestrator/index.ts";
import {
	type ScanConfig,
} from "@/types/index.ts";

import * as pkg from "@/pkg";



function createMockScanResult(): OrchestratorResult {
	return {
		graph: {
			target: "http://127.0.0.1:8080",
			generatedAt: 1796947200000,
			services: [
				{
					host: "127.0.0.1",
					port: 8080,
					protocol: "tcp",
					service: "http",
					isHttp: true,
					scheme: "http",
					technologies: [],
				},
			],
			endpoints: [],
			technologies: [],
			authContexts: [],
		},
		findings: [],
		compiledTemplates: [],
		reportPaths: ["./out/report.md"],
		metricsPath: "./out/metrics.json",
		metrics: {
			target: "http://127.0.0.1:8080",
			mode: "deterministic",
			probePolicyBypassed: false,
			startedAt: 1796947200000,
			finishedAt: 1796947201000,
			totalDurationMs: 100,
			stages: [],
			hypothesesProposed: 0,
			probesExecuted: 0,
			llmUsage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
			counts: { confirmed: 0, suspected: 0, falsePositivesFiltered: 0, compiledTemplates: 0 },
		},
		warnings: ["sample warning"],
	};
}

function createMockVerifyResult(): VerifyPipelineResult {
	return {
		graph: {
			target: "http://127.0.0.1:8080",
			generatedAt: 1796947200000,
			services: [],
			endpoints: [],
			technologies: [],
			authContexts: [],
		},
		findings: [
			{
				id: "f1",
				title: "Confirmed Check",
				severity: "medium",
				status: "Confirmed",
				category: "xss",
				endpointUrl: "http://127.0.0.1:8080/",
				description: "ok",
				source: "heuristic",
				detectedAt: 1796947200000,
			},
		],
		warnings: ["verify warning"],
	};
}



describe("CLI runner", () => {
	it("routes help, version, models, and invalid commands with expected exit codes", async () => {
		expect(await runCli(["--help"])).toBe(0);
		expect(await runCli(["--version"])).toBe(0);
		expect(await runCli(["models"], {
			fetchLlmModelsFn: () => Promise.resolve({
				configured: true,
				reachable: true,
				baseUrl: "http://localhost:11434",
				model: "llama3",
				availableModels: ["llama3"],
				statusCode: 200,
				message: "Reachable",
			}),
		})).toBe(0);
		expect(await runCli(["models"], {
			fetchLlmModelsFn: () => Promise.resolve({
				configured: true,
				reachable: false,
				baseUrl: "http://localhost:11434",
				message: "Connection failed",
			}),
		})).toBe(1);
		expect(await runCli(["unknown-cmd"])).toBe(1);
	});

	it("runs the update command and scan --update template before scanning", async () => {
		let updateCalls = 0;
		const okUpdate = await runCli(["update", "--templates", "--no-color"], {
			updateNucleiTemplatesFn: () => {
				updateCalls++;
				return Promise.resolve([]);
			},
		});
		expect(okUpdate).toBe(0);
		expect(updateCalls).toBe(1);

		const warnUpdate = await runCli(["update", "--templates", "-q", "--no-color"], {
			updateNucleiTemplatesFn: () => Promise.resolve(["nuclei template bootstrap failed: offline"]),
		});
		expect(warnUpdate).toBe(1);

		let scanRan = false;
		const scanUpdate = await runCli(["scan", "-t", "http://127.0.0.1:8080", "--update", "template", "--no-ai", "--no-color", "-q"], {
			updateNucleiTemplatesFn: () => {
				updateCalls++;
				return Promise.resolve([]);
			},
			runScanFn: () => {
				scanRan = true;
				return Promise.resolve(createMockScanResult());
			},
		});
		expect(scanUpdate).toBe(0);
		expect(updateCalls).toBe(2);
		expect(scanRan).toBe(true);
	});

	it("prints an update notice when a newer version is available and suppresses it when quiet", async () => {
		const logs: string[] = [];
		const logSpy = spyOn(console, "log").mockImplementation((...args: unknown[]) => {
			logs.push(args.map(String).join(" "));
		});
		try {
			await runCli(["scan", "-t", "http://127.0.0.1:8080", "--no-ai", "--no-color"], {
				runScanFn: () => Promise.resolve(createMockScanResult()),
				checkForUpdateFn: () => Promise.resolve("9.9.9"),
			});
			expect(logs.some((l) => l.includes("A new version is available") && l.includes("v9.9.9"))).toBe(true);

			logs.length = 0;
			await runCli(["scan", "-t", "http://127.0.0.1:8080", "--no-ai", "--no-color", "-q"], {
				runScanFn: () => Promise.resolve(createMockScanResult()),
				checkForUpdateFn: () => Promise.resolve("9.9.9"),
			});
			expect(logs.some((l) => l.includes("A new version is available"))).toBe(false);
		} finally {
			logSpy.mockRestore();
		}
	});

	it("scan --ping-only prints discovered hosts and skips the scan pipeline", async () => {
		const logs: string[] = [];
		const logSpy = spyOn(console, "log").mockImplementation((...args: unknown[]) => {
			logs.push(args.map(String).join(" "));
		});
		let scanRan = false;
		try {
			const code = await runCli(["scan", "-t", "192.168.56.0/24", "--ping-only", "--no-ai", "--no-color"], {
				discoverHostsFn: (config) => {
					expect(config.targetCidr).toBe("192.168.56.0/24");
					return Promise.resolve({ hosts: ["192.168.56.114", "192.168.56.115"], warnings: [] });
				},
				runScanFn: () => {
					scanRan = true;
					return Promise.resolve(createMockScanResult());
				},
			});
			expect(code).toBe(0);
			expect(scanRan).toBe(false);
			expect(logs).toContain("192.168.56.114");
			expect(logs).toContain("192.168.56.115");
			expect(logs.some((l) => l.includes("[DONE]") && l.includes("Hosts=2"))).toBe(true);
		} finally {
			logSpy.mockRestore();
		}
	});

	it("overwrites live stage indicators in TTY mode, prints separate lines in non-TTY mode, and suppresses them in quiet mode", async () => {
		const logs: string[] = [];
		const warns: string[] = [];
		const writes: string[] = [];
		const logSpy = spyOn(console, "log").mockImplementation((...args: unknown[]) => {
			logs.push(args.map(String).join(" "));
		});
		const warnSpy = spyOn(console, "warn").mockImplementation((...args: unknown[]) => {
			warns.push(args.map(String).join(" "));
		});
		const errSpy = spyOn(console, "error").mockImplementation(() => undefined);

		try {
			const docOk = await runCli(["doctor"], {
				runDoctorFn: () => Promise.resolve({
					binaries: [{ name: "nmap", available: true, path: "/usr/bin/nmap" }],
					llm: { configured: false, reachable: false, message: "not set" },
					allBinariesAvailable: true,
				}),
			});
			expect(docOk).toBe(0);

			logs.length = 0;
			writes.length = 0;
			const scanTty = await runCli(["scan", "--target", "http://127.0.0.1:8080", "--no-ai", "--no-color"], {
				isTTY: true,
				spinnerIntervalMs: 10,
				writeOut: (chunk) => writes.push(chunk),
				runScanFn: async (_cfg, deps) => {
					deps?.onHostsStart?.();
					await Bun.sleep(25);
					deps?.onHostsDiscovered?.(["192.168.56.100", "192.168.56.114"]);
					deps?.onStageStart?.("Recon");
					deps?.onStageComplete?.("Recon", "hosts=1 (skipped=1), services=1, endpoints=0");
					return createMockScanResult();
				},
			});
			expect(scanTty).toBe(0);
			expect(writes[0]).toBe("- Hosts   running...");
			expect(writes.some((w) => w.includes("\\ Hosts   running...") || w.includes("| Hosts   running..."))).toBe(true);
			expect(writes.some((w) => w.startsWith("\r\x1b[2K") && /^✔ Hosts {3}192\.168\.56\.100, 192\.168\.56\.114 \(2 alive\) \(\d+(?:\.\d)?m?s\)\n$/.test(w.slice(5)))).toBe(true);
			expect(writes).toContain("- Recon   running...");
			expect(writes.some((w) => w.startsWith("\r\x1b[2K") && /^✔ Recon {3}hosts=1 \(skipped=1\), services=1, endpoints=0 \(\d+(?:\.\d)?m?s\)\n$/.test(w.slice(5)))).toBe(true);
			expect(logs.some((l) => l.includes("8080/tcp http"))).toBe(false);
			expect(logs.some((l) => l.includes("sample warning"))).toBe(true);
			expect(logs.some((l) => l.includes("[DONE]"))).toBe(true);
			expect(logs.every((l) => l === Bun.stripANSI(l))).toBe(true);

			logs.length = 0;
			const scanShowAll = await runCli(["scan", "--target", "http://127.0.0.1:8080", "--no-ai", "--no-color", "--show-all"], {
				isTTY: false,
				writeOut: () => undefined,
				runScanFn: () => Promise.resolve(createMockScanResult()),
			});
			expect(scanShowAll).toBe(0);
			expect(logs.some((l) => l.includes("8080/tcp http"))).toBe(true);

			writes.length = 0;
			const scanTtyFail = await runCli(["scan", "--target", "http://127.0.0.1:8080", "--no-ai", "--no-color"], {
				isTTY: true,
				writeOut: (chunk) => writes.push(chunk),
				runScanFn: (_cfg, deps) => {
					deps?.onStageStart?.("Recon");
					return Promise.reject(new Error("boom"));
				},
			});
			expect(scanTtyFail).toBe(1);
			expect(writes).toEqual(["- Recon   running...", "\n"]);

			logs.length = 0;
			writes.length = 0;
			const scanNonTty = await runCli(["scan", "--target", "http://127.0.0.1:8080", "--no-ai", "--no-color"], {
				isTTY: false,
				writeOut: (chunk) => writes.push(chunk),
				runScanFn: (_cfg, deps) => {
					deps?.onHostsStart?.();
					deps?.onHostsDiscovered?.([]);
					deps?.onStageStart?.("Recon");
					deps?.onStageComplete?.("Recon", "services=1, endpoints=0");
					return Promise.resolve(createMockScanResult());
				},
			});
			expect(scanNonTty).toBe(0);
			expect(writes).toHaveLength(4);
			expect(writes[0]).toBe("- Hosts   running...\n");
			expect(writes[1]).toMatch(/^✔ Hosts {3}none \(0 alive\) \(\d+(?:\.\d)?m?s\)\n$/);
			expect(writes[2]).toBe("- Recon   running...\n");
			expect(writes[3]).toMatch(/^✔ Recon {3}services=1, endpoints=0 \(\d+(?:\.\d)?m?s\)\n$/);

			logs.length = 0;
			warns.length = 0;
			const scanQuiet = await runCli(["scan", "--target", "http://127.0.0.1:8080", "--no-ai", "-q", "--no-color"], {
				runScanFn: (_cfg, deps) => {
					expect(deps?.onStageStart).toBeUndefined();
					expect(deps?.onStageComplete).toBeUndefined();
					return Promise.resolve(createMockScanResult());
				},
			});
			expect(scanQuiet).toBe(0);
			expect(logs.some((l) => l.includes("Starting scan"))).toBe(false);
			expect(logs.some((l) => l.includes("8080/tcp"))).toBe(false);
			expect(logs.some((l) => l.includes("[DONE]"))).toBe(true);
			expect(warns.some((w) => w.includes("[WARN] sample warning"))).toBe(true);

			logs.length = 0;
			writes.length = 0;
			const verifyDefault = await runCli(["verify", "--target", "http://127.0.0.1:8080", "--no-color"], {
				isTTY: true,
				writeOut: (chunk) => writes.push(chunk),
				runVerifyFn: (_cfg, deps) => {
					deps?.onStageStart?.("Verify");
					deps?.onStageComplete?.("Verify", "probes=1, findings=1");
					return Promise.resolve(createMockVerifyResult());
				},
			});
			expect(verifyDefault).toBe(0);
			expect(writes).toHaveLength(2);
			expect(writes[0]).toBe("- Verify  running...");
			expect(writes[1]?.startsWith("\r\x1b[2K")).toBe(true);
			expect(writes[1]?.slice(5)).toMatch(/^✔ Verify {2}probes=1, findings=1 \(\d+(?:\.\d)?m?s\)\n$/);
			expect(logs.some((l) => l.includes("[CONFIRMED]"))).toBe(true);
			expect(logs.some((l) => l.includes("[DONE] Findings=1 (Confirmed=1)"))).toBe(true);

			logs.length = 0;
			const verifyBypass = await runCli(["verify", "--target", "http://127.0.0.1:8080", "--no-probe-policy", "--no-color"], {
				isTTY: false,
				writeOut: () => undefined,
				runVerifyFn: (cfg) => {
					expect(cfg.scope.relaxPolicy).toBe(true);
					return Promise.resolve(createMockVerifyResult());
				},
			});
			expect(verifyBypass).toBe(0);
			expect(logs.some((l) => l.includes("--no-probe-policy") && l.includes("DISABLED"))).toBe(true);

			logs.length = 0;
			warns.length = 0;
			const verifyQuiet = await runCli(["verify", "--target", "http://127.0.0.1:8080", "-q", "--no-color"], {
				runVerifyFn: (_cfg, deps) => {
					expect(deps?.onStageStart).toBeUndefined();
					expect(deps?.onStageComplete).toBeUndefined();
					return Promise.resolve(createMockVerifyResult());
				},
			});
			expect(verifyQuiet).toBe(0);
			expect(logs.some((l) => l.includes("Verifying"))).toBe(false);
			expect(logs.some((l) => l.includes("[CONFIRMED]"))).toBe(false);
			expect(logs.some((l) => l.includes("[DONE]"))).toBe(true);
			expect(warns.some((w) => w.includes("[WARN] verify warning"))).toBe(true);

			const graphDir = join(tmpdir(), `difflux-runner-graph-${Date.now()}`);
			try {
				const savedGraph = buildAttackSurfaceGraph({ target: "http://127.0.0.1:8080/" });
				const graphPath = await writeAttackSurfaceGraph(savedGraph, graphDir);

				logs.length = 0;
				const cacheConfigs: (ScanConfig["cache"])[] = [];
				for (const extra of [[], ["--cache-ttl", "60000"], ["--no-cache"], ["--cache-ttl", "0"]]) {
					expect(await runCli(["scan", "-t", "http://127.0.0.1:8080", "-o", graphDir, "--no-ai", "--no-color", ...extra], {
						runScanFn: (cfg) => {
							cacheConfigs.push(cfg.cache);
							return Promise.resolve(createMockScanResult());
						},
					})).toBe(0);
				}
				expect(cacheConfigs).toEqual([
					{ dir: join(graphDir, "cache"), ttlMs: 3_600_000, toolVersion: pkg.version },
					{ dir: join(graphDir, "cache"), ttlMs: 60_000, toolVersion: pkg.version },
					undefined,
					undefined,
				]);
				expect(logs.some((l) => l.includes(`cache=${join(graphDir, "cache")} (ttl=1m 0.0s)`))).toBe(true);
				expect(logs.some((l) => l.includes("cache=off"))).toBe(true);

				logs.length = 0;
				let receivedVerifyGraph = false;
				const verifyGraphExit = await runCli(["verify", "--graph", graphPath, "--no-ai", "--no-color"], {
					runVerifyFn: (cfg, deps) => {
						expect(cfg.target).toBe("127.0.0.1:8080");
						receivedVerifyGraph = Boolean(deps?.preloadedGraph);
						return Promise.resolve({
							...createMockVerifyResult(),
							compiledTemplates: ["./out/templates/t.yaml"],
							reportPaths: ["./out/report.md", "./out/report.json"],
						});
					},
				});
				expect(verifyGraphExit).toBe(0);
				expect(receivedVerifyGraph).toBe(true);
				expect(logs.some((l) => l.includes("using graph"))).toBe(true);
				expect(logs.some((l) => l.includes("Reports=./out/report.md, ./out/report.json"))).toBe(true);

				const mismatchExit = await runCli(["verify", "--graph", graphPath, "-t", "http://10.0.0.99", "--no-ai"], {});
				expect(mismatchExit).toBe(1);

				const mockScan = createMockScanResult();
				const written = await writeScanReports({ graph: mockScan.graph, findings: mockScan.findings, metrics: mockScan.metrics, warnings: mockScan.warnings }, graphDir);
				const archivedRunId = written.archiveDir.split("/").pop()!;
				logs.length = 0;
				await rm(join(graphDir, "report.md"));
				const reportExit = await runCli(["report", "-o", graphDir, "--show-all", "--no-color"], {});
				expect(reportExit).toBe(0);
				expect(await Bun.file(join(graphDir, "report.md")).exists()).toBe(true);
				expect(logs.some((l) => l.includes(`Reports=${join(graphDir, "report.md")}, ${join(graphDir, "report.json")}`))).toBe(true);
				expect(logs.some((l) => l.includes("8080/tcp"))).toBe(true);
				expect(logs.some((l) => l.includes("[DONE] Confirmed=0"))).toBe(true);

				logs.length = 0;
				const listExit = await runCli(["report", "--list", "-o", graphDir, "--no-color"], {});
				expect(listExit).toBe(0);
				expect(logs.some((l) => l.includes(archivedRunId))).toBe(true);

				logs.length = 0;
				const diffExit = await runCli(["report", "--diff", archivedRunId, "-o", graphDir, "--no-color"], {});
				expect(diffExit).toBe(0);
				expect(logs.some((l) => l.includes(`Diff: ${archivedRunId} -> latest`))).toBe(true);
			} finally {
				await rm(graphDir, { recursive: true, force: true });
			}
		} finally {
			logSpy.mockRestore();
			warnSpy.mockRestore();
			errSpy.mockRestore();
		}
	});
});
