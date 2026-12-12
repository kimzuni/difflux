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
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";

import {
	buildHeadersWithCookies,
	buildSeedEndpoint,
	runVerifyPipeline,
} from "@/orchestrator/index.ts";
import {
	type ScanConfig,
} from "@/types/index.ts";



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
			if (url.pathname === "/profile") {
				const tag = url.searchParams.get("tag") ?? "guest";
				return new Response(`<html><body><span>${tag}</span></body></html>`, {
					status: 200,
					headers: { "Content-Type": "text/html" },
				});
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
		outputDir: "./out",
		cookies: [],
		headers: {},
		concurrency: 2,
		timeoutMs: 5000,
	};
});

afterAll(async () => {
	await server.stop(true);
});



describe("verify pipeline and helpers", () => {
	it("builds merged Cookie headers and seed endpoints directly", () => {
		const merged = buildHeadersWithCookies({
			...baseConfig,
			headers: { "X-Env": "test" },
			cookies: ["a=1", "b=2"],
		});
		expect(merged).toEqual({ "X-Env": "test", "Cookie": "a=1; b=2" });

		const preserved = buildHeadersWithCookies({
			...baseConfig,
			headers: { cookie: "explicit=1" },
			cookies: ["ignored=2"],
		});
		expect(preserved).toEqual({ cookie: "explicit=1" });

		const seed = buildSeedEndpoint("http://127.0.0.1:8080/items?id=1&id=2&sort=asc");
		expect(seed.path).toBe("/items");
		expect(seed.queryParams).toEqual(["id", "sort"]);
		expect(seed.source).toBe("manual");
	});

	it("supports verify pipeline both with a template path and direct heuristic probing", async () => {
		let capturedCmd: string[] = [];
		const started: string[] = [];
		const stages: string[] = [];
		const tplRes = await runVerifyPipeline(baseConfig, "./poc.yaml", {
			runCmd: (cmd) => {
				capturedCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
			onStageStart: (stage) => started.push(stage),
			onStageComplete: (stage) => stages.push(stage),
		});
		expect(capturedCmd).toContain("-t");
		expect(capturedCmd).toContain("./poc.yaml");
		expect(tplRes.findings).toEqual([]);
		expect(tplRes.graph.endpoints).toHaveLength(1);

		const directRes = await runVerifyPipeline({
			...baseConfig,
			target: `${baseUrl}/search?q=test`,
			cookies: ["sid=abc"],
			headers: { "X-Test": "1" },
		}, undefined, {
			onStageStart: (stage) => started.push(stage),
			onStageComplete: (stage) => stages.push(stage),
		});
		expect(directRes.findings.some((f) => f.status === "Confirmed")).toBe(true);
		expect(directRes.graph.target).toContain("/search?q=test");
		expect(started).toEqual(["Verify", "Verify"]);
		expect(stages).toEqual(["Verify", "Verify"]);
	});

	it("runs LLM planner in default verify mode when configured and captures verification evidence", async () => {
		const probePayload = "dfx<b>canary</b>";
		const debugLines: string[] = [];
		const res = await runVerifyPipeline(
			{
				...baseConfig,
				target: `${baseUrl}/profile`,
				noAi: false,
				llm: { baseUrl: "http://mock-llm.local", model: "test-model" },
			},
			undefined,
			{
				llmFetchFn: () => Promise.resolve(new Response(JSON.stringify({
					choices: [{
						message: {
							content: JSON.stringify({
								hypotheses: [{
									title: "Reflected canary check on profile",
									category: "xss",
									severity: "medium",
									targetEndpoint: `${baseUrl}/profile`,
									parameter: "tag",
									rationale: "Check unencoded canary reflection on tag parameter",
									steps: [{
										name: "probe-canary",
										method: "GET",
										url: `${baseUrl}/profile?tag=${encodeURIComponent(probePayload)}`,
									}],
									expectedIndicators: [probePayload],
								}],
							}),
						},
					}],
					usage: { prompt_tokens: 20, completion_tokens: 10, total_tokens: 30 },
				}), { status: 200, headers: { "content-type": "application/json" } })),
				debugLog: (stage, message, durationMs) => debugLines.push(`[${stage}] ${message}${durationMs === undefined ? "" : " (timed)"}`),
			},
		);

		expect(debugLines.some((l) => l.startsWith("[Verify] Heuristics completed: probes=") && l.endsWith("(timed)"))).toBe(true);
		expect(debugLines).toContain("[Verify] LLM request (1/2) -> POST http://mock-llm.local/v1/chat/completions (model=test-model, messages=2, timeout=120000ms)");
		expect(debugLines.some((l) => /^\[Verify\] LLM request \(1\/2\) <- HTTP 200 \(model=test-model, inputTokens=20, outputTokens=10, rate=[\d.]+ tokens\/s\) \(timed\)$/.test(l))).toBe(true);
		expect(debugLines).toContain("[Verify] LLM plan parsed: hypotheses=1");
		expect(debugLines.some((l) => l.startsWith("[Verify] LLM planner completed: hypotheses=1, probes=1") && l.endsWith("(timed)"))).toBe(true);
		expect(debugLines.some((l) => l.startsWith("[Verify] Post-filter completed: checked="))).toBe(true);

		const aiFinding = res.findings.find((f) => f.source === "ai-chain");
		expect(aiFinding).toBeDefined();
		expect(aiFinding?.status).toBe("Confirmed");
		expect(aiFinding?.evidence?.baselineRequest?.url).toBe(`${baseUrl}/profile`);
		expect(aiFinding?.evidence?.verdict?.status).toBe("Confirmed");
		expect(aiFinding?.evidence?.verdict?.reason).toBeTruthy();
		expect(aiFinding?.evidence?.curlCommand).toContain("curl ");
	});

	it("verifies a preloaded graph without running Recon or Nuclei, supports AI-hybrid and CIDR targets, and writes reports", async () => {
		const outDir = join(tmpdir(), `difflux-verify-graph-${Date.now()}`);
		try {
			const preloadedGraph = buildAttackSurfaceGraph({
				target: baseUrl,
				endpoints: [
					{
						id: `GET:${baseUrl}/search`,
						url: `${baseUrl}/search?q=test`,
						method: "GET",
						path: "/search",
						queryParams: ["q"],
						formFields: [],
						headers: {},
						statusCode: 200,
						authRequired: false,
						attackSurfaceScore: 5,
						tags: [],
						source: "katana",
					},
				],
			});

			const commands: string[][] = [];
			const graphStages: string[] = [];
			const res = await runVerifyPipeline(
				{
					...baseConfig,
					outputDir: outDir,
					noAi: false,
					llm: { baseUrl: "http://mock-llm.local", model: "test-model" },
				},
				undefined,
				{
					preloadedGraph,
					onStageStart: (stage) => graphStages.push(`start:${stage}`),
					onStageComplete: (stage, summary) => graphStages.push(`done:${stage}:${summary}`),
					runCmd: (cmd) => {
						commands.push(cmd);
						if (cmd.includes("-validate")) {
							return Promise.resolve({ exitCode: 0, stdout: "ok", stderr: "", timedOut: false });
						}
						return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
					},
					llmFetchFn: () => Promise.resolve(new Response(JSON.stringify({
						choices: [{ message: { content: JSON.stringify({ hypotheses: [] }) } }],
						usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
					}), { status: 200, headers: { "content-type": "application/json" } })),
				},
			);

			expect(commands.some((c) => c[0] === "nmap" || c[0] === "ffuf" || c[0] === "katana")).toBe(false);
			expect(commands.some((c) => c[0] === "nuclei" && !c.includes("-validate"))).toBe(false);
			expect(res.findings.some((f) => f.status === "Confirmed")).toBe(true);
			expect(res.compiledTemplates?.length).toBeGreaterThanOrEqual(1);
			expect(res.reportPaths).toHaveLength(2);
			expect(await Bun.file(join(outDir, "graph.json")).exists()).toBe(true);
			expect(await Bun.file(join(outDir, "report.md")).exists()).toBe(true);

			const cidrRes = await runVerifyPipeline(
				{
					...baseConfig,
					target: "127.0.0.0/24",
					targetCidr: "127.0.0.0/24",
					scope: { rawTarget: "127.0.0.0/24", allowedHosts: [], allowedCidrs: ["127.0.0.0/24"], allowedPorts: [], allowSubdomains: false },
					outputDir: join(outDir, "cidr"),
					noAi: true,
				},
				undefined,
				{
					preloadedGraph: buildAttackSurfaceGraph({ target: "127.0.0.0/24", endpoints: [] }),
					runCmd: () => Promise.reject(new Error("compile fail")),
				},
			);
			expect(cidrRes.findings).toEqual([]);
			expect(cidrRes.compiledTemplates).toEqual([]);

			const errDir = join(outDir, "compile-err");
			await Bun.write(join(errDir, "templates"), "file-blocking-mkdir");
			const compileErrRes = await runVerifyPipeline(
				{ ...baseConfig, outputDir: errDir, noAi: true },
				undefined,
				{
					preloadedGraph,
					runCmd: () => Promise.resolve({ exitCode: 0, stdout: "ok", stderr: "", timedOut: false }),
				},
			);
			expect(compileErrRes.warnings.some((w) => w.includes("Template compilation failed"))).toBe(true);
		} finally {
			await rm(outDir, { recursive: true, force: true });
		}
	});
});
