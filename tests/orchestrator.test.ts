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
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	runScanPipeline,
	runVerifyPipeline,
	type ScanMetrics,
} from "@/orchestrator/index.ts";
import {
	type SubprocessRunner,
} from "@/scanners/index.ts";
import {
	type ScanConfig,
} from "@/types/index.ts";



const TEMP_OUT = join(tmpdir(), `difflux-fsm-test-${Date.now()}`);

let server: ReturnType<typeof Bun.serve>;
let baseUrl: string;
let baseConfig: ScanConfig;



beforeAll(() => {
	server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch(req) {
			const url = new URL(req.url);

			if (url.pathname === "/search") {
				const q = url.searchParams.get("q") ?? "";
				return new Response(`<html><body><p>Query: ${q}</p></body></html>`, {
					status: 200,
					headers: { "Content-Type": "text/html" },
				});
			}

			if (url.pathname === "/auth/token" && req.method === "POST") {
				return new Response(JSON.stringify({ token: "fsm_tok_1" }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			}

			if (url.pathname === "/api/admin") {
				if (req.headers.get("authorization") === "Bearer fsm_tok_1") {
					return new Response(JSON.stringify({ status: "ADMIN_OK" }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				}
				return new Response(JSON.stringify({ error: "forbidden" }), { status: 403 });
			}

			return new Response("OK", { status: 200 });
		},
	});

	baseUrl = `http://127.0.0.1:${server.port}`;
	baseConfig = {
		target: baseUrl,
		scope: {
			rawTarget: baseUrl,
			allowedHosts: ["127.0.0.1"],
			allowedCidrs: ["127.0.0.1/32"],
			allowedPorts: [server.port!],
			allowSubdomains: false,
		},
		noAi: true,
		outputDir: TEMP_OUT,
		cookies: [],
		headers: {},
		concurrency: 3,
		timeoutMs: 5000,
	};
});

afterAll(async () => {
	await server.stop(true);
	await rm(TEMP_OUT, { recursive: true, force: true });
});

function createMockSubprocessRunner(): SubprocessRunner {
	return (cmd) => {
		const bin = cmd[0];
		if (bin === "nmap") {
			const xml = `<?xml version="1.0"?><nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="${server.port}"><state state="open"/><service name="http" product="nginx"/></port></ports></host></nmaprun>`;
			return Promise.resolve({ exitCode: 0, stdout: xml, stderr: "", timedOut: false });
		}
		if (bin === "katana") {
			const jsonl = JSON.stringify({
				request: { method: "GET", endpoint: `${baseUrl}/search?q=hello` },
				response: { status_code: 200, headers: { "content-type": "text/html" } },
			});
			return Promise.resolve({ exitCode: 0, stdout: jsonl, stderr: "", timedOut: false });
		}
		if (bin === "nuclei" && cmd.includes("-validate")) {
			return Promise.resolve({ exitCode: 0, stdout: "ok", stderr: "", timedOut: false });
		}
		return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
	};
}



describe("FSM scan orchestrator", () => {
	it("runs Recon -> Graph -> Scan -> Verify -> Compile -> Report in deterministic mode and writes metrics.json", async () => {
		const outDir = join(TEMP_OUT, "deterministic");
		const result = await runScanPipeline(
			{ ...baseConfig, outputDir: outDir },
			{ runCmd: createMockSubprocessRunner() },
		);

		expect(result.metrics.mode).toBe("deterministic");
		expect(result.metrics.stages.map((s) => s.stage)).toEqual([
			"Recon",
			"Graph",
			"Scan",
			"Verify",
			"Compile",
			"Report",
		]);
		expect(result.metrics.counts.confirmed).toBeGreaterThanOrEqual(1);
		expect(result.compiledTemplates.length).toBeGreaterThanOrEqual(1);
		expect(await Bun.file(result.metricsPath).exists()).toBe(true);

		const savedMetrics = await Bun.file(result.metricsPath).json() as ScanMetrics;
		expect(savedMetrics.counts.compiledTemplates).toBe(result.compiledTemplates.length);

		const jsonReportPath = result.reportPaths.find((p) => p.endsWith("report.json"));
		expect(jsonReportPath).toBeDefined();
		const savedReport = await Bun.file(jsonReportPath!).json() as { metrics: ScanMetrics };
		expect(savedReport.metrics).toEqual(savedMetrics);
	});

	it("runs AI-hybrid mode, updates AuthContext, and records LLM token usage in metrics", async () => {
		const outDir = join(TEMP_OUT, "hybrid");
		const llmBody = JSON.stringify({
			choices: [
				{
					message: {
						content: JSON.stringify({
							hypotheses: [
								{
									title: "Token-to-Admin Verification",
									category: "auth",
									severity: "high",
									targetEndpoint: `${baseUrl}/api/admin`,
									rationale: "Check token exchange into admin endpoint.",
									steps: [
										{
											name: "get-token",
											method: "POST",
											url: `${baseUrl}/auth/token`,
											extract: [{ name: "authToken", from: "body", pattern: "\"token\":\"([^\"]+)\"" }],
										},
										{
											name: "call-admin",
											method: "GET",
											url: `${baseUrl}/api/admin`,
											headers: { Authorization: "Bearer {{authToken}}" },
										},
									],
									expectedIndicators: ["ADMIN_OK"],
								},
								{
									title: "Out-of-Scope Blocked Hypothesis",
									category: "ssrf",
									severity: "high",
									targetEndpoint: "https://evil.example.com/internal",
									rationale: "Should be blocked before HTTP execution.",
									steps: [{ name: "blocked", method: "GET", url: "https://evil.example.com/internal" }],
									expectedIndicators: [],
								},
							],
						}),
					},
				},
			],
			usage: { prompt_tokens: 100, completion_tokens: 50, total_tokens: 150 },
		});

		const result = await runScanPipeline(
			{
				...baseConfig,
				noAi: false,
				outputDir: outDir,
				llm: { baseUrl: "http://mock-llm.local", model: "mock-model" },
			},
			{
				runCmd: createMockSubprocessRunner(),
				llmFetchFn: () => Promise.resolve(new Response(llmBody, { status: 200 })),
			},
		);

		expect(result.metrics.mode).toBe("ai-hybrid");
		expect(result.metrics.llmUsage.totalTokens).toBe(150);
		expect(result.metrics.hypothesesProposed).toBe(2);
		expect(result.graph.authContexts).toHaveLength(1);
		expect(result.findings.some((f) => f.source === "ai-chain" && f.status === "Confirmed")).toBe(true);
	});

	it("supports verify pipeline both with a template path and direct heuristic probing", async () => {
		let capturedCmd: string[] = [];
		const tplRes = await runVerifyPipeline(baseConfig, "./poc.yaml", {
			runCmd: (cmd) => {
				capturedCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(capturedCmd).toContain("-t");
		expect(capturedCmd).toContain("./poc.yaml");
		expect(tplRes.findings).toEqual([]);

		const directRes = await runVerifyPipeline({
			...baseConfig,
			target: `${baseUrl}/search?q=test`,
		});
		expect(directRes.findings.some((f) => f.status === "Confirmed")).toBe(true);
	});
});
