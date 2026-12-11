import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	runCli,
} from "@/cli/index.ts";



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

	it("routes doctor, scan, and verify subcommands with injected handlers", async () => {
		const docOk = await runCli(["doctor"], {
			runDoctorFn: () => Promise.resolve({
				binaries: [{ name: "nmap", available: true, path: "/usr/bin/nmap" }],
				llm: { configured: false, reachable: false, message: "not set" },
				allBinariesAvailable: true,
			}),
		});
		expect(docOk).toBe(0);

		const verifyCode = await runCli(["verify", "--target", "http://127.0.0.1:8080"], {
			runVerifyFn: () => Promise.resolve({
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
						detectedAt: "2026-12-11T00:00:00.000Z",
					},
				],
				warnings: ["verify warning"],
			}),
		});
		expect(verifyCode).toBe(0);

		const scanCode = await runCli(["scan", "--target", "http://127.0.0.1:8080", "--no-ai"], {
			runScanFn: () => Promise.resolve({
				graph: {
					target: "http://127.0.0.1:8080",
					generatedAt: "2026-12-11T00:00:00.000Z",
					services: [],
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
					startedAt: "2026-12-11T00:00:00.000Z",
					finishedAt: "2026-12-11T00:00:01.000Z",
					totalDurationMs: 100,
					stages: [],
					hypothesesProposed: 0,
					probesExecuted: 0,
					llmUsage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
					counts: { confirmed: 0, suspected: 0, falsePositivesFiltered: 0, compiledTemplates: 0 },
				},
				warnings: ["sample warning"],
			}),
		});
		expect(scanCode).toBe(0);
	});
});
